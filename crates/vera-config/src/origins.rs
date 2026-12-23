//! Browser origins allowed to call the node's JSON-RPC across origins.

use serde::{Deserialize, Serialize};

/// Entry that admits every origin when it is the list's only entry.
pub const ANY_ORIGIN: &str = "*";

/// Browser origins whose pages may call the RPC listener directly.
///
/// Each entry is an origin exactly as a browser sends it in the `Origin`
/// header: a lowercase scheme, `://`, a lowercase host and an optional port,
/// with no path, query, user information or trailing slash, and without the
/// scheme's default port (`https://app.example`, `http://localhost:5173`).
/// `null` is refused: opaque origins (sandboxed frames, `file:` pages) all
/// send it, so admitting it would admit all of them.
///
/// `"*"` is accepted only as the only entry and admits every origin. That is
/// safe for this listener because every answer is public and verified by the
/// client, and the node never allows credentials.
///
/// An empty list, the default, keeps cross-origin calls refused.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<String>", into = "Vec<String>")]
pub struct AllowedOrigins(Vec<String>);

/// An `allowed_origins` entry the node cannot match against a browser's `Origin`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("allowed origin {entry:?} {reason}")]
pub struct OriginError {
    /// The refused entry.
    pub entry: String,
    /// Why it is refused.
    pub reason: &'static str,
}

impl AllowedOrigins {
    /// Validate a list of origins.
    pub fn new<I, S>(entries: I) -> Result<Self, OriginError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let entries: Vec<String> = entries.into_iter().map(Into::into).collect();
        if entries.len() > 1
            && let Some(any) = entries.iter().find(|entry| *entry == ANY_ORIGIN)
        {
            return Err(OriginError {
                entry: any.clone(),
                reason: "must be the only entry",
            });
        }
        for entry in &entries {
            if entry != ANY_ORIGIN {
                check(entry).map_err(|reason| OriginError {
                    entry: entry.clone(),
                    reason,
                })?;
            }
        }
        Ok(Self(entries))
    }

    /// The validated entries, in the order given.
    #[must_use]
    pub fn entries(&self) -> &[String] {
        &self.0
    }

    /// True when no origin is allowed.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// True when the list admits every origin.
    #[must_use]
    pub fn is_any(&self) -> bool {
        matches!(self.0.as_slice(), [only] if only == ANY_ORIGIN)
    }
}

impl TryFrom<Vec<String>> for AllowedOrigins {
    type Error = OriginError;

    fn try_from(entries: Vec<String>) -> Result<Self, Self::Error> {
        Self::new(entries)
    }
}

impl From<AllowedOrigins> for Vec<String> {
    fn from(origins: AllowedOrigins) -> Self {
        origins.0
    }
}

fn check(entry: &str) -> Result<(), &'static str> {
    if entry.is_empty() {
        return Err("is empty");
    }
    if entry == "null" {
        return Err("is the opaque origin, which every sandboxed or file page sends");
    }
    let (scheme, rest) = entry
        .split_once("://")
        .ok_or("needs a scheme followed by ://")?;
    let mut scheme_chars = scheme.chars();
    if !scheme_chars.next().is_some_and(|c| c.is_ascii_lowercase())
        || !scheme_chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "+-.".contains(c))
    {
        return Err("has a scheme that is not lowercase letters, digits, +, - or .");
    }
    if rest.contains('/') {
        return Err("has a path or a trailing slash; an origin ends after the host or port");
    }
    if rest.contains(['?', '#']) {
        return Err("has a query or fragment");
    }
    if rest.contains('@') {
        return Err("has user information");
    }
    let (host, port) = split_port(rest)?;
    check_host(host)?;
    if let Some(port) = port {
        let number: u16 = port
            .parse()
            .ok()
            .filter(|_| !port.starts_with('0') && port.bytes().all(|byte| byte.is_ascii_digit()))
            .ok_or("has a port that is not a number from 1 to 65535 without leading zeros")?;
        if matches!((scheme, number), ("http", 80) | ("https", 443)) {
            return Err("names the scheme's default port, which browsers leave out");
        }
    }
    Ok(())
}

fn split_port(rest: &str) -> Result<(&str, Option<&str>), &'static str> {
    if rest.starts_with('[') {
        let end = rest.find(']').ok_or("has an unclosed IPv6 address")?;
        let (host, after) = rest.split_at(end + 1);
        return match after {
            "" => Ok((host, None)),
            _ => after
                .strip_prefix(':')
                .map(|port| (host, Some(port)))
                .ok_or("has text after the IPv6 address"),
        };
    }
    Ok(match rest.rsplit_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (rest, None),
    })
}

fn check_host(host: &str) -> Result<(), &'static str> {
    if host.is_empty() {
        return Err("has no host");
    }
    if let Some(address) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        return match address.parse::<std::net::Ipv6Addr>() {
            Ok(parsed) if parsed.to_string() == address => Ok(()),
            _ => Err("has an IPv6 address that is not in its compressed lowercase form"),
        };
    }
    if host
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.')
    {
        Ok(())
    } else {
        Err("has a host that is not lowercase letters, digits, - or .")
    }
}

#[cfg(test)]
#[path = "origins_tests.rs"]
mod tests;
