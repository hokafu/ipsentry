//! Canonical byte strings covered by signatures.
//!
//! Fields are joined by newlines, so every text field is checked for control
//! characters: otherwise two different messages could share one encoding.

use std::net::IpAddr;

use crate::{WireError, crypto};

pub struct Checkin<'a> {
    pub audience: &'a str,
    pub host_id: &'a str,
    pub ts_ms: u64,
    /// The address the registry last echoed, or `None` when not pinning.
    /// Never the source of the recorded IP.
    pub ip: Option<IpAddr>,
    /// Empty means any port. Order and duplicates do not affect the encoding.
    pub ports: &'a [u16],
    pub chain_hash: &'a [u8; 32],
    /// Hash of the token the host will present next time.
    pub next_chain_hash: &'a [u8; 32],
}

impl Checkin<'_> {
    pub fn canonical(&self) -> Result<Vec<u8>, WireError> {
        let ip = self
            .ip
            .map(|ip| ip.to_canonical().to_string())
            .unwrap_or_default();
        Ok(format!(
            "ipsentry-checkin-v1\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            text("audience", self.audience)?,
            text("host_id", self.host_id)?,
            self.ts_ms,
            ip,
            ports_csv(self.ports),
            crypto::encode(self.chain_hash),
            crypto::encode(self.next_chain_hash),
        )
        .into_bytes())
    }
}

pub struct Deregister<'a> {
    pub audience: &'a str,
    pub host_id: &'a str,
    pub ts_ms: u64,
    pub chain_hash: &'a [u8; 32],
    /// Hash of the token the host will present next time.
    pub next_chain_hash: &'a [u8; 32],
}

impl Deregister<'_> {
    pub fn canonical(&self) -> Result<Vec<u8>, WireError> {
        Ok(format!(
            "ipsentry-deregister-v1\n{}\n{}\n{}\n{}\n{}",
            text("audience", self.audience)?,
            text("host_id", self.host_id)?,
            self.ts_ms,
            crypto::encode(self.chain_hash),
            crypto::encode(self.next_chain_hash),
        )
        .into_bytes())
    }
}

pub struct Enroll<'a> {
    pub audience: &'a str,
    pub token_id: &'a str,
    pub name: &'a str,
    pub pubkey: &'a [u8; 32],
    /// Hash of the first chain token.
    pub chain_hash: &'a [u8; 32],
}

impl Enroll<'_> {
    pub fn canonical(&self) -> Result<Vec<u8>, WireError> {
        Ok(format!(
            "ipsentry-enroll-v1\n{}\n{}\n{}\n{}\n{}",
            text("audience", self.audience)?,
            text("token_id", self.token_id)?,
            text("name", self.name)?,
            crypto::encode(self.pubkey),
            crypto::encode(self.chain_hash),
        )
        .into_bytes())
    }
}

/// Accepts non-empty text without control characters.
pub fn text<'a>(field: &'static str, value: &'a str) -> Result<&'a str, WireError> {
    if value.is_empty() || value.chars().any(char::is_control) {
        return Err(WireError::InvalidField(field));
    }
    Ok(value)
}

/// Sorted, deduplicated, comma-joined ports; empty means any port.
pub fn ports_csv(ports: &[u16]) -> String {
    let mut ports = ports.to_vec();
    ports.sort_unstable();
    ports.dedup();
    ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn checkin<'a>(ip: Option<&str>, ports: &'a [u16]) -> Checkin<'a> {
        Checkin {
            audience: "https://ipsentry.example",
            host_id: "01J",
            ts_ms: 1765500000123,
            ip: ip.map(|ip| ip.parse().unwrap()),
            ports,
            chain_hash: &[0; 32],
            next_chain_hash: &[0xff; 32],
        }
    }

    #[test]
    fn checkin_encoding_is_fixed() {
        let expected = "ipsentry-checkin-v1\nhttps://ipsentry.example\n01J\n1765500000123\n\
                        203.0.113.7\n22,443\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n\
                        __________________________________________8";
        let actual = checkin(Some("203.0.113.7"), &[443, 22, 443]).canonical();
        assert_eq!(actual.unwrap(), expected.as_bytes());
    }

    #[test]
    fn absent_ip_and_ports_are_empty_lines() {
        let bytes = checkin(None, &[]).canonical().unwrap();
        assert!(String::from_utf8(bytes).unwrap().contains("123\n\n\nAAAA"));
    }

    #[test]
    fn mapped_ipv4_matches_plain_ipv4() {
        assert_eq!(
            checkin(Some("::ffff:203.0.113.7"), &[]).canonical(),
            checkin(Some("203.0.113.7"), &[]).canonical(),
        );
    }

    #[test]
    fn newline_and_empty_fields_are_rejected() {
        for name in ["", "a\nb", "a\rb"] {
            let enroll = Enroll {
                audience: "a",
                token_id: "t",
                name,
                pubkey: &[0; 32],
                chain_hash: &[0; 32],
            };
            assert_eq!(enroll.canonical(), Err(WireError::InvalidField("name")));
        }
    }
}
