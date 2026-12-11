//! Privacy-safe display of peer endpoints in logs and errors.
//!
//! Chainwatch must never persist or log a peer's IP address or TCP port. Logs keep the peer
//! identity (a public node ID) and an error category; the endpoint itself is redacted.

use std::{fmt, io, net::SocketAddr};

/// Redacts a socket address, keeping only a coarse family marker.
///
/// Displays `[redacted endpoint]` for IPv4 and `[redacted endpoint v6]` for IPv6, so an operator
/// can still tell the two apart without learning any address or port.
#[derive(Clone, Copy)]
pub struct RedactedEndpoint(SocketAddr);

impl fmt::Debug for RedactedEndpoint {
    // Delegate to Display: `tracing`'s `?field` must not reveal the address either.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl RedactedEndpoint {
    /// Wraps an address for redacted display.
    pub const fn new(addr: SocketAddr) -> Self {
        Self(addr)
    }
}

impl fmt::Display for RedactedEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            SocketAddr::V4(_) => f.write_str("[redacted endpoint]"),
            SocketAddr::V6(_) => f.write_str("[redacted endpoint v6]"),
        }
    }
}

/// Returns true if `text` contains no raw IP address or `ip:port` endpoint.
///
/// Used by tests to prove that protected log paths did not leak an endpoint.
pub fn contains_endpoint(text: &str, addrs: &[SocketAddr]) -> bool {
    addrs.iter().any(|addr| {
        let ip = addr.ip().to_string();
        let port = addr.port().to_string();
        text.contains(&ip) || text.contains(&format!(":{port}"))
    })
}

/// Scrubs endpoint-looking text from an error message.
///
/// Keeps everything else, so an operator still sees the failing operation and errno category.
pub fn scrub_endpoints(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for token in text.split_inclusive(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')')) {
        if looks_like_endpoint(token) {
            out.push_str("[redacted endpoint]");
            // Preserve the token's trailing separator characters.
            out.extend(token.chars().skip_while(|c| !c.is_whitespace() && !matches!(c, ',' | ';' | '(' | ')')));
        } else {
            out.push_str(token);
        }
    }
    out
}

fn looks_like_endpoint(token: &str) -> bool {
    let trimmed = token.trim_matches(|c: char| !c.is_ascii_hexdigit() && c != '.' && c != ':' && c != '[' && c != ']');
    if trimmed.is_empty() {
        return false
    }
    // IPv4[:port] or [IPv6][:port]
    trimmed.parse::<SocketAddr>().is_ok() ||
        trimmed.parse::<std::net::IpAddr>().is_ok() ||
        trimmed.trim_matches(|c: char| c != '[' && c != ']').parse::<std::net::Ipv6Addr>().is_ok()
}

/// Rebuilds an I/O error with its kind preserved and endpoint text scrubbed.
///
/// The original error is deliberately not retained, so `Error::source()` cannot expose it.
pub fn sanitize_io_error(err: &io::Error) -> io::Error {
    io::Error::new(err.kind(), scrub_endpoints(&err.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_display_is_redacted() {
        let v4: SocketAddr = "203.0.113.7:30303".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::1]:30303".parse().unwrap();
        assert_eq!(RedactedEndpoint::new(v4).to_string(), "[redacted endpoint]");
        assert_eq!(RedactedEndpoint::new(v6).to_string(), "[redacted endpoint v6]");
        for addr in [v4, v6] {
            let shown = RedactedEndpoint::new(addr).to_string();
            assert!(!contains_endpoint(&shown, &[addr]), "redacted output must not carry {addr}");
            // Debug, as used by `?field`, must be redacted too, including when nested.
            let debug = format!("{:?}", RedactedEndpoint::new(addr));
            assert!(!contains_endpoint(&debug, &[addr]), "debug leaked {addr}: {debug}");
            let nested = format!("{:?}", Some((RedactedEndpoint::new(addr), 1u8)));
            assert!(!contains_endpoint(&nested, &[addr]), "nested debug leaked {addr}: {nested}");
        }
    }

    #[test]
    fn io_error_endpoints_are_scrubbed() {
        let raw = io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "connect to 203.0.113.7:30303 failed; peer [2001:db8::1]:30303",
        );
        let clean = sanitize_io_error(&raw);
        for addr in ["203.0.113.7:30303", "2001:db8::1"] {
            assert!(!clean.to_string().contains(addr), "leaked {addr}: {clean}");
            assert!(!format!("{clean:?}").contains(addr));
        }
        assert!(clean.to_string().contains("Connection refused") || clean.to_string().contains("connect"));
        use std::error::Error as _;
        assert!(clean.source().is_none(), "sanitized error must not expose the original");
        assert_eq!(clean.kind(), io::ErrorKind::ConnectionRefused);
    }

    #[test]
    fn detector_catches_raw_endpoints() {
        let addr: SocketAddr = "203.0.113.7:30303".parse().unwrap();
        assert!(contains_endpoint(&format!("connected to {addr}"), &[addr]));
        assert!(contains_endpoint("ip 203.0.113.7", &[addr]));
        assert!(!contains_endpoint("peer 0xabc disconnected", &[addr]));
    }
}
