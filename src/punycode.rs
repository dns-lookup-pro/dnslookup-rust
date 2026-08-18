//! Punycode encoding (RFC 3492), for internationalized domain names.
//!
//! Implemented here rather than pulled from a crate so this one has no
//! dependencies. It covers the conversion itself plus lowercasing; it does not
//! implement the full UTS 46 mapping table or the IDNA 2008 bidi and contextual
//! rules. For a lookup SDK that is the right trade: names that would fail those
//! checks are rejected by the label validation in
//! [`crate::domain::normalize`], and a name that encodes here encodes
//! identically in every other DNS Lookup Pro implementation.

const BASE: u32 = 36;
const T_MIN: u32 = 1;
const T_MAX: u32 = 26;
const SKEW: u32 = 38;
const DAMP: u32 = 700;
const INITIAL_BIAS: u32 = 72;
const INITIAL_N: u32 = 128;
const PREFIX: &str = "xn--";

/// Converts every non-ASCII label of an already-lowercased name to its A-label
/// form. Returns `None` when the name cannot be encoded.
pub(crate) fn to_ascii(name: &str) -> Option<String> {
    let mut labels = Vec::new();

    for label in name.split('.') {
        if label.is_ascii() {
            labels.push(label.to_string());
            continue;
        }

        let encoded = encode(label)?;

        // An A-label is still bounded by the 63-byte label limit, and the prefix
        // counts toward it.
        if PREFIX.len() + encoded.len() > 63 {
            return None;
        }

        labels.push(format!("{PREFIX}{encoded}"));
    }

    Some(labels.join("."))
}

/// The RFC 3492 encoding procedure for one label.
fn encode(label: &str) -> Option<String> {
    let input: Vec<u32> = label.chars().map(u32::from).collect();
    let mut output = String::with_capacity(label.len());

    // Basic (ASCII) code points are copied out first, followed by the delimiter
    // when there were any.
    let basic_count = input.iter().filter(|point| **point < INITIAL_N).count();

    for point in input.iter().filter(|point| **point < INITIAL_N) {
        output.push(char::from_u32(*point)?);
    }

    if basic_count > 0 {
        output.push('-');
    }

    let mut handled = basic_count;
    let mut n = INITIAL_N;
    let mut delta: u32 = 0;
    let mut bias = INITIAL_BIAS;

    while handled < input.len() {
        // The smallest code point still to be encoded sets the next round.
        let next = *input.iter().filter(|point| **point >= n).min()?;

        delta = delta.checked_add((next - n).checked_mul(u32::try_from(handled + 1).ok()?)?)?;
        n = next;

        for point in &input {
            if *point < n {
                delta = delta.checked_add(1)?;
                continue;
            }

            if *point != n {
                continue;
            }

            let mut q = delta;
            let mut k = BASE;

            loop {
                let t = k.saturating_sub(bias).clamp(T_MIN, T_MAX);

                if q < t {
                    break;
                }

                output.push(digit(t + (q - t) % (BASE - t))?);
                q = (q - t) / (BASE - t);
                k += BASE;
            }

            output.push(digit(q)?);
            bias = adapt(
                delta,
                u32::try_from(handled + 1).ok()?,
                handled == basic_count,
            );
            delta = 0;
            handled += 1;
        }

        delta = delta.checked_add(1)?;
        n = n.checked_add(1)?;
    }

    Some(output)
}

fn adapt(delta: u32, num_points: u32, first_time: bool) -> u32 {
    let mut delta = if first_time { delta / DAMP } else { delta / 2 };

    delta += delta / num_points;

    let mut k = 0;

    while delta > ((BASE - T_MIN) * T_MAX) / 2 {
        delta /= BASE - T_MIN;
        k += BASE;
    }

    k + ((BASE - T_MIN + 1) * delta) / (delta + SKEW)
}

/// Maps 0..35 to a-z0-9.
fn digit(value: u32) -> Option<char> {
    if value < 26 {
        char::from_u32(b'a' as u32 + value)
    } else if value < 36 {
        char::from_u32(b'0' as u32 + value - 26)
    } else {
        None
    }
}
