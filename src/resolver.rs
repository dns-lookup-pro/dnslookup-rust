//! Somewhere to send a query (SPEC.md §3.13, §7.2).
//!
//! The default is 1.1.1.1 rather than the host's configured resolver. Identical
//! behavior across environments matters more here than matching host
//! configuration, and TTL and propagation semantics are only meaningful against a
//! known server. [`Resolver::system`] is the explicit opt-in for host
//! configuration.

use std::fmt;
use std::net::{SocketAddr, ToSocketAddrs};

use crate::error::{DnsError, ErrorCode, Result};
use crate::ip;

/// The address a zero-configuration client queries.
pub const DEFAULT_ADDRESS: &str = "1.1.1.1";

/// The port a resolver is queried on unless one is given.
pub const DEFAULT_PORT: u16 = 53;

/// The public resolvers this crate knows by name.
pub const PRESETS: [(&str, &str); 5] = [
    ("cloudflare", "1.1.1.1"),
    ("google", "8.8.8.8"),
    ("quad9", "9.9.9.9"),
    ("opendns", "208.67.222.222"),
    ("adguard", "94.140.14.14"),
];

/// The same resolvers over IPv6.
pub const PRESETS_V6: [(&str, &str); 5] = [
    ("cloudflare", "2606:4700:4700::1111"),
    ("google", "2001:4860:4860::8888"),
    ("quad9", "2620:fe::fe"),
    ("opendns", "2620:119:35::35"),
    ("adguard", "2a10:50c0::ad1:ff"),
];

/// The five public resolvers [`crate::Client::propagation`] queries, in
/// reporting order.
pub const PROPAGATION_SET: [&str; 5] = ["cloudflare", "google", "quad9", "opendns", "adguard"];

/// An address, a port, and the preset it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolver {
    /// The address, in canonical text.
    pub address: String,
    /// The port, 53 unless one was given.
    pub port: u16,
    /// The preset name when one was used.
    pub preset: Option<String>,
}

impl Default for Resolver {
    fn default() -> Self {
        Self {
            address: DEFAULT_ADDRESS.to_string(),
            port: DEFAULT_PORT,
            preset: Some("cloudflare".to_string()),
        }
    }
}

impl Resolver {
    /// Looks up one of [`PRESETS`] by name, case-insensitively.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ResolverFailure`] for an unknown preset name.
    pub fn preset(name: &str) -> Result<Self> {
        let key = name.trim().to_ascii_lowercase();

        PRESETS
            .iter()
            .find(|(preset, _)| *preset == key)
            .map(|(preset, address)| Self {
                address: (*address).to_string(),
                port: DEFAULT_PORT,
                preset: Some((*preset).to_string()),
            })
            .ok_or_else(|| {
                let known: Vec<&str> = PRESETS.iter().map(|(preset, _)| *preset).collect();

                DnsError::new(
                    ErrorCode::ResolverFailure,
                    format!(
                        "Unknown resolver preset \"{name}\". Known presets: {}, system.",
                        known.join(", ")
                    ),
                )
            })
    }

    /// Parses a preset name, an IP literal, an `ip:port` pair, an `[ipv6]:port`
    /// pair, or `system`.
    ///
    /// Without brackets every colon belongs to the address — `::1` is a resolver,
    /// not a host and port.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ResolverFailure`] when the value names no resolver
    /// this crate can reach without first resolving it.
    pub fn parse(value: &str) -> Result<Self> {
        let input = value.trim();

        if input.is_empty() {
            return Err(DnsError::resolver_failure(
                "A resolver cannot be an empty string.",
            ));
        }

        if input.eq_ignore_ascii_case("system") {
            return Ok(Self::system());
        }

        if PRESETS
            .iter()
            .any(|(preset, _)| preset.eq_ignore_ascii_case(input))
        {
            return Self::preset(input);
        }

        let (address, port) = split(input)?;

        let parsed = ip::parse(&address).map_err(|_| {
            DnsError::resolver_failure(format!(
                "Resolver \"{value}\" is not a preset name, an IP address, or an ip:port pair. \
                 Hostnames are not supported — a resolver must be reachable without first \
                 resolving it."
            ))
        })?;

        Ok(Self {
            address: parsed.canonical,
            port,
            preset: None,
        })
    }

    /// The host's configured resolver, falling back to the default when it cannot
    /// be discovered.
    pub fn system() -> Self {
        for address in discover() {
            if let Ok(parsed) = ip::parse(&address) {
                return Self {
                    address: parsed.canonical,
                    port: DEFAULT_PORT,
                    preset: None,
                };
            }
        }

        Self {
            address: DEFAULT_ADDRESS.to_string(),
            port: DEFAULT_PORT,
            preset: None,
        }
    }

    /// Whether this resolver is addressed over IPv6.
    pub fn is_v6(&self) -> bool {
        self.address.contains(':')
    }

    /// How the resolver is reported in a response — always an address, never the
    /// literal `system`.
    pub fn label(&self) -> String {
        if self.port == DEFAULT_PORT {
            return self.address.clone();
        }

        if self.is_v6() {
            format!("[{}]:{}", self.address, self.port)
        } else {
            format!("{}:{}", self.address, self.port)
        }
    }

    /// The socket address to send to.
    pub(crate) fn socket_addr(&self) -> Result<SocketAddr> {
        let host = if self.is_v6() {
            format!("[{}]:{}", self.address, self.port)
        } else {
            format!("{}:{}", self.address, self.port)
        };

        host.to_socket_addrs()
            .ok()
            .and_then(|mut addrs| addrs.next())
            .ok_or_else(|| {
                DnsError::resolver_failure(format!("Cannot address the resolver {host}."))
                    .with_resolver(self.label())
            })
    }
}

impl fmt::Display for Resolver {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.label())
    }
}

fn split(input: &str) -> Result<(String, u16)> {
    if let Some(rest) = input.strip_prefix('[') {
        let close = rest.find(']').ok_or_else(|| {
            DnsError::resolver_failure(format!("Resolver \"{input}\" has an unclosed bracket."))
        })?;

        let address = rest[..close].to_string();
        let remainder = &rest[close + 1..];

        if remainder.is_empty() {
            return Ok((address, DEFAULT_PORT));
        }

        let port = remainder.strip_prefix(':').ok_or_else(|| {
            DnsError::resolver_failure(format!(
                "Resolver \"{input}\" has trailing characters after the address."
            ))
        })?;

        return Ok((address, parse_port(port, input)?));
    }

    // Exactly one colon means ip:port. Two or more means an IPv6 literal, which
    // needs brackets before a port can be attached.
    if input.matches(':').count() == 1 {
        let (address, port) = input.split_once(':').unwrap_or((input, ""));

        return Ok((address.to_string(), parse_port(port, input)?));
    }

    Ok((input.to_string(), DEFAULT_PORT))
}

fn parse_port(value: &str, input: &str) -> Result<u16> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(DnsError::resolver_failure(format!(
            "Resolver \"{input}\" has a non-numeric port."
        )));
    }

    let port: u32 = value.parse().map_err(|_| {
        DnsError::resolver_failure(format!("Resolver \"{input}\" has a port outside 1-65535."))
    })?;

    if !(1..=65535).contains(&port) {
        return Err(DnsError::resolver_failure(format!(
            "Resolver \"{input}\" has a port outside 1-65535."
        )));
    }

    Ok(port as u16)
}

/// The host's nameservers, or an empty list when they cannot be read.
///
/// On POSIX this is `/etc/resolv.conf`. Windows has no equivalent file and no
/// standard-library API for the adapter configuration, so `ipconfig` is read
/// instead — only when a caller explicitly asks for the system resolver.
fn discover() -> Vec<String> {
    #[cfg(windows)]
    {
        discover_windows()
    }

    #[cfg(not(windows))]
    {
        discover_resolv_conf()
    }
}

#[cfg(not(windows))]
fn discover_resolv_conf() -> Vec<String> {
    let Ok(config) = std::fs::read_to_string("/etc/resolv.conf") else {
        return Vec::new();
    };

    config
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim_start();
            let rest = trimmed.strip_prefix("nameserver")?;

            Some(strip_zone(rest.trim()))
        })
        .filter(|address| !address.is_empty())
        .collect()
}

#[cfg(windows)]
fn discover_windows() -> Vec<String> {
    // An absolute path, not the bare name: a bare name is resolved through PATH,
    // so an `ipconfig.exe` planted in any earlier PATH entry would run instead of
    // the real one. A library inherits whatever PATH its host process has, so it
    // cannot assume PATH is trustworthy.
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| String::from(r"C:\Windows"));
    let ipconfig = std::path::Path::new(&root)
        .join("System32")
        .join("ipconfig.exe");

    let Ok(output) = std::process::Command::new(ipconfig).arg("/all").output() else {
        return Vec::new();
    };

    let text = String::from_utf8_lossy(&output.stdout);
    let mut addresses = Vec::new();
    let mut collecting = false;

    for line in text.lines() {
        let lower = line.to_ascii_lowercase();

        if lower.trim_start().starts_with("dns servers") {
            collecting = true;

            if let Some((_, value)) = line.split_once(':') {
                let candidate = strip_zone(value.trim());

                if !candidate.is_empty() {
                    addresses.push(candidate);
                }
            }

            continue;
        }

        // Continuation lines are indented and carry only an address.
        if collecting && line.starts_with("      ") {
            let candidate = strip_zone(line.trim());

            if !candidate.is_empty()
                && candidate
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() || byte == b'.' || byte == b':')
            {
                addresses.push(candidate);
                continue;
            }
        }

        collecting = false;
    }

    addresses
}

/// Drops the interface suffix from a link-local IPv6 nameserver; the socket layer
/// here cannot use it, and the address alone is what we want.
fn strip_zone(address: &str) -> String {
    address
        .trim()
        .split('%')
        .next()
        .unwrap_or_default()
        .to_string()
}
