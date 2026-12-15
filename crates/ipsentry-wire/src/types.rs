//! JSON bodies. Types carrying secrets deliberately do not implement `Debug`,
//! so they cannot be logged by accident.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
pub struct CheckinRequest {
    pub host_id: String,
    pub ts_ms: u64,
    #[serde(default)]
    pub ip: Option<IpAddr>,
    /// Empty means any port.
    #[serde(default)]
    pub ports: Vec<u16>,
    pub chain: String,
    pub next_chain_hash: String,
    pub sig: String,
}

#[derive(Serialize, Deserialize)]
pub struct CheckinResponse {
    pub observed_ip: IpAddr,
}

#[derive(Serialize, Deserialize)]
pub struct DeregisterRequest {
    pub host_id: String,
    pub ts_ms: u64,
    pub chain: String,
    pub next_chain_hash: String,
    pub sig: String,
}

#[derive(Serialize, Deserialize)]
pub struct EnrollRequest {
    pub token: String,
    pub name: String,
    pub pubkey: String,
    pub chain_hash: String,
    pub sig: String,
}

#[derive(Serialize, Deserialize)]
pub struct EnrollResponse {
    pub host_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub host: String,
    pub ip: IpAddr,
    /// `None` means any port.
    pub ports: Option<Vec<u16>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase")]
pub enum Change {
    Set(Entry),
    Remove { host: String },
}

#[derive(Debug, Serialize, Deserialize)]
pub struct StateResponse {
    pub rev: u64,
    pub entries: Vec<Entry>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ChangesResponse {
    pub rev: u64,
    pub changes: Vec<Change>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn change_json_matches_the_documented_format() {
        let set = r#"{"op":"set","host":"laptop","ip":"198.51.100.4","ports":null}"#;
        let remove = r#"{"op":"remove","host":"ci-3"}"#;
        for json in [set, remove] {
            let change: Change = serde_json::from_str(json).unwrap();
            assert_eq!(serde_json::to_string(&change).unwrap(), json);
        }
    }
}
