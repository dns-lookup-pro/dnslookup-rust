//! Sending one query and reading one reply.
//!
//! Retries, TCP fallback and packet validation are the client's job — a transport
//! is a single exchange, which keeps it trivial to substitute in tests with a
//! canned reply.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use crate::error::{DnsError, Result};
use crate::resolver::Resolver;

/// Enough for any UDP reply; a larger answer arrives truncated and is refetched
/// over TCP.
const UDP_BUFFER: usize = 65535;

/// What the client needs from a transport.
///
/// `Ok(None)` means the exchange timed out — a normal outcome the client retries,
/// not a failure.
pub trait Transport: Send + Sync {
    /// Sends one query and waits for one reply.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorCode::ResolverFailure`] when the socket itself
    /// cannot be used.
    fn send(
        &self,
        resolver: &Resolver,
        query: &[u8],
        timeout: Duration,
        tcp: bool,
    ) -> Result<Option<Vec<u8>>>;

    /// Runs every exchange concurrently against a single shared deadline.
    ///
    /// Only [`crate::Client::propagation`] needs this. The default implementation
    /// falls back to sequential exchanges, so a custom transport does not have to
    /// implement it.
    fn send_many(
        &self,
        exchanges: &[(String, Resolver, Vec<u8>)],
        timeout: Duration,
    ) -> HashMap<String, Option<Vec<u8>>> {
        exchanges
            .iter()
            .map(|(key, resolver, query)| {
                let reply = self.send(resolver, query, timeout, false).ok().flatten();

                (key.clone(), reply)
            })
            .collect()
    }
}

/// The default transport: UDP with a TCP fallback, on standard sockets.
///
/// Timeouts are enforced against a monotonic deadline rather than a socket option
/// alone, so a server that dribbles bytes cannot stretch a five-second lookup into
/// an unbounded one.
#[derive(Debug, Default, Clone, Copy)]
pub struct StdTransport;

impl Transport for StdTransport {
    fn send(
        &self,
        resolver: &Resolver,
        query: &[u8],
        timeout: Duration,
        tcp: bool,
    ) -> Result<Option<Vec<u8>>> {
        if tcp {
            self.exchange_tcp(resolver, query, timeout)
        } else {
            self.exchange_udp(resolver, query, timeout)
        }
    }

    fn send_many(
        &self,
        exchanges: &[(String, Resolver, Vec<u8>)],
        timeout: Duration,
    ) -> HashMap<String, Option<Vec<u8>>> {
        // One thread per resolver: five sockets is not worth an event loop, and
        // the alternative — five sequential timeouts — is what makes a
        // propagation check feel broken when a resolver is down.
        std::thread::scope(|scope| {
            let handles: Vec<_> = exchanges
                .iter()
                .map(|(key, resolver, query)| {
                    let key = key.clone();

                    scope.spawn(move || {
                        let reply = self.exchange_udp(resolver, query, timeout).ok().flatten();

                        (key, reply)
                    })
                })
                .collect();

            handles
                .into_iter()
                .filter_map(|handle| handle.join().ok())
                .collect()
        })
    }
}

impl StdTransport {
    fn exchange_udp(
        &self,
        resolver: &Resolver,
        query: &[u8],
        timeout: Duration,
    ) -> Result<Option<Vec<u8>>> {
        let deadline = Instant::now() + timeout;
        let target = resolver.socket_addr()?;

        let bind: SocketAddr = if resolver.is_v6() {
            (Ipv6Addr::UNSPECIFIED, 0).into()
        } else {
            (Ipv4Addr::UNSPECIFIED, 0).into()
        };

        let socket = UdpSocket::bind(bind).map_err(|cause| {
            DnsError::resolver_failure(format!(
                "Cannot open a UDP socket for {}: {cause}.",
                resolver.label()
            ))
            .with_resolver(resolver.label())
        })?;

        socket.send_to(query, target).map_err(|cause| {
            DnsError::resolver_failure(format!(
                "Cannot send a query to {}: {cause}.",
                resolver.label()
            ))
            .with_resolver(resolver.label())
        })?;

        let remaining = deadline.saturating_duration_since(Instant::now());

        if remaining.is_zero() {
            return Ok(None);
        }

        socket.set_read_timeout(Some(remaining)).map_err(|cause| {
            DnsError::resolver_failure(format!("Cannot set a socket timeout: {cause}."))
        })?;

        let mut buffer = vec![0u8; UDP_BUFFER];

        match socket.recv(&mut buffer) {
            Ok(read) => {
                buffer.truncate(read);

                Ok(Some(buffer))
            }
            Err(cause) if is_timeout(&cause) => Ok(None),
            Err(cause) => Err(DnsError::resolver_failure(format!(
                "Cannot read the reply from {}: {cause}.",
                resolver.label()
            ))
            .with_resolver(resolver.label())),
        }
    }

    fn exchange_tcp(
        &self,
        resolver: &Resolver,
        query: &[u8],
        timeout: Duration,
    ) -> Result<Option<Vec<u8>>> {
        let deadline = Instant::now() + timeout;
        let target = resolver.socket_addr()?;

        let mut stream = match TcpStream::connect_timeout(&target, timeout) {
            Ok(stream) => stream,
            Err(cause) if is_timeout(&cause) => return Ok(None),
            Err(cause) => {
                return Err(DnsError::resolver_failure(format!(
                    "Cannot open a TCP socket to {}: {cause}.",
                    resolver.label()
                ))
                .with_resolver(resolver.label()))
            }
        };

        let remaining = deadline.saturating_duration_since(Instant::now());

        if remaining.is_zero() {
            return Ok(None);
        }

        let _ = stream.set_read_timeout(Some(remaining));
        let _ = stream.set_write_timeout(Some(remaining));

        // RFC 1035 §4.2.2: a TCP message is preceded by its two-byte length.
        let length = u16::try_from(query.len())
            .map_err(|_| DnsError::resolver_failure("The query is too large to send over TCP."))?;

        let mut framed = Vec::with_capacity(query.len() + 2);
        framed.extend_from_slice(&length.to_be_bytes());
        framed.extend_from_slice(query);

        match stream.write_all(&framed) {
            Ok(()) => {}
            Err(cause) if is_timeout(&cause) => return Ok(None),
            Err(cause) => {
                return Err(DnsError::resolver_failure(format!(
                    "Cannot send a query to {}: {cause}.",
                    resolver.label()
                ))
                .with_resolver(resolver.label()))
            }
        }

        let mut header = [0u8; 2];

        match stream.read_exact(&mut header) {
            Ok(()) => {}
            Err(cause) if is_timeout(&cause) => return Ok(None),
            Err(_) => {
                return Err(DnsError::resolver_failure(
                    "The resolver closed the TCP connection before replying.",
                )
                .with_resolver(resolver.label()))
            }
        }

        let expected = usize::from(u16::from_be_bytes(header));

        if expected == 0 {
            return Err(DnsError::resolver_failure(
                "The resolver announced a zero-length TCP reply.",
            )
            .with_resolver(resolver.label()));
        }

        let mut reply = vec![0u8; expected];

        match stream.read_exact(&mut reply) {
            Ok(()) => Ok(Some(reply)),
            Err(cause) if is_timeout(&cause) => Ok(None),
            Err(_) => Err(DnsError::resolver_failure(
                "The resolver closed the TCP connection mid-reply.",
            )
            .with_resolver(resolver.label())),
        }
    }
}

fn is_timeout(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    )
}
