//! Keeper keys: read-only credentials for the private listener.
//!
//! Format: `ips_keeper_<key_id>_<secret>`. Only a SHA-256 of the whole key is
//! stored, so a copy of the database does not reveal usable keys. The secret
//! has 256 bits of entropy, so a fast hash is enough.

use ipsentry_wire::{WireError, crypto};
use rusqlite::{OptionalExtension, params};

use crate::store::{Store, hex};

const PREFIX: &str = "ips_keeper_";

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    /// Malformed, unknown, revoked or wrong key; callers cannot tell which.
    #[error("invalid keeper key")]
    Unauthorized,
    #[error(transparent)]
    Wire(#[from] WireError),
    #[error(transparent)]
    Database(#[from] rusqlite::Error),
}

impl Store {
    /// Creates a keeper key and returns it. It cannot be shown again.
    pub fn issue_keeper_key(&self, description: &str, now_ms: i64) -> Result<String, KeyError> {
        let key_id = hex(&crypto::random_secret()?[..8]);
        let key = format!(
            "{PREFIX}{key_id}_{}",
            crypto::encode(&crypto::random_secret()?)
        );
        self.connection().execute(
            "INSERT INTO keeper_keys (key_id, key_hash, description, created_ms)
             VALUES (?1, ?2, ?3, ?4)",
            params![key_id, crypto::sha256(key.as_bytes()), description, now_ms],
        )?;
        Ok(key)
    }

    /// Returns the key's ID if the key is valid and enabled.
    pub fn check_keeper_key(&self, key: &str) -> Result<String, KeyError> {
        let key_id = key
            .strip_prefix(PREFIX)
            .and_then(|rest| rest.split_once('_'))
            .map(|(key_id, _)| key_id)
            .ok_or(KeyError::Unauthorized)?;
        let stored: [u8; 32] = self
            .connection()
            .query_row(
                "SELECT key_hash FROM keeper_keys WHERE key_id = ?1 AND enabled",
                [key_id],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(KeyError::Unauthorized)?;
        if crypto::hash_eq(&stored, &crypto::sha256(key.as_bytes())) {
            Ok(key_id.to_owned())
        } else {
            Err(KeyError::Unauthorized)
        }
    }

    /// Returns whether a key with this ID existed.
    pub fn revoke_keeper_key(&self, key_id: &str) -> rusqlite::Result<bool> {
        let sql = "UPDATE keeper_keys SET enabled = 0 WHERE key_id = ?1";
        Ok(self.connection().execute(sql, [key_id])? > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_765_500_000_000;

    #[test]
    fn issued_keys_work_until_revoked() {
        let store = Store::in_memory().unwrap();
        let key = store.issue_keeper_key("vps firewall", NOW).unwrap();
        let key_id = store.check_keeper_key(&key).unwrap();
        assert!(key.starts_with(&format!("{PREFIX}{key_id}_")));

        assert!(store.revoke_keeper_key(&key_id).unwrap());
        let revoked = store.check_keeper_key(&key);
        assert!(matches!(revoked, Err(KeyError::Unauthorized)));
    }

    #[test]
    fn wrong_or_malformed_keys_are_rejected() {
        let store = Store::in_memory().unwrap();
        let key = store.issue_keeper_key("vps firewall", NOW).unwrap();
        let mut wrong_secret = key.clone();
        wrong_secret.pop();
        wrong_secret.push(if key.ends_with('A') { 'B' } else { 'A' });

        for candidate in [
            wrong_secret.as_str(),
            "",
            "ips_keeper_",
            "ips_keeper_nounderscore",
            &key.replacen(PREFIX, "ips_enroll_", 1),
        ] {
            let result = store.check_keeper_key(candidate);
            assert!(matches!(result, Err(KeyError::Unauthorized)), "{candidate}");
        }
    }
}
