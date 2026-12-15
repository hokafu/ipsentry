//! What keepers read: the full state, or the changes since a revision.

use std::{error::Error, net::IpAddr};

use ipsentry_wire::types::{Change, ChangesResponse, Entry, StateResponse};
use rusqlite::{Row, Transaction, types::Type};

use crate::store::Store;

/// Most changes returned at once. A keeper that gets a full page asks again.
pub const PAGE: usize = 10_000;

#[derive(Debug, thiserror::Error)]
pub enum ChangesError {
    /// The keeper's revision is no longer covered by the event log, or is from
    /// a different database. It must fetch the full state.
    #[error("revision is too old or unknown; fetch the full state")]
    Gone,
    #[error(transparent)]
    Database(#[from] rusqlite::Error),
}

impl Store {
    /// All live entries, and the revision they are current as of.
    pub fn state(&mut self, now_ms: i64) -> rusqlite::Result<StateResponse> {
        let tx = self.read()?;
        let rev = current_rev(&tx)?;
        let mut query = tx.prepare(
            "SELECT name, ip, ports FROM host_state JOIN hosts USING (host_id)
             WHERE expires_ms > ?1 ORDER BY name",
        )?;
        let entries = query
            .query_map([now_ms], |row| entry(row, 0, 1, 2))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(StateResponse {
            rev: rev as u64,
            entries,
        })
    }

    /// Changes after revision `since`, oldest first, at most [`PAGE`].
    pub fn changes(&mut self, since: u64) -> Result<ChangesResponse, ChangesError> {
        let tx = self.read()?;
        let current = current_rev(&tx)?;
        let since = i64::try_from(since).map_err(|_| ChangesError::Gone)?;
        if since > current {
            return Err(ChangesError::Gone);
        }
        let oldest: Option<i64> =
            tx.query_row("SELECT MIN(rev) FROM events", [], |row| row.get(0))?;
        let covered = match oldest {
            Some(oldest) => since + 1 >= oldest,
            None => since == current,
        };
        if !covered {
            return Err(ChangesError::Gone);
        }

        let mut query = tx.prepare(
            "SELECT rev, host, op, ip, ports FROM events WHERE rev > ?1 ORDER BY rev LIMIT ?2",
        )?;
        let mut rev = since;
        let changes = query
            .query_map((since, PAGE as i64), |row| {
                rev = row.get(0)?;
                let op: String = row.get(2)?;
                match op.as_str() {
                    "set" => Ok(Change::Set(entry(row, 1, 3, 4)?)),
                    _ => Ok(Change::Remove { host: row.get(1)? }),
                }
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok(ChangesResponse {
            rev: rev as u64,
            changes,
        })
    }
}

/// The last revision ever assigned, even if its event has been pruned.
fn current_rev(tx: &Transaction) -> rusqlite::Result<i64> {
    tx.query_row(
        "SELECT COALESCE((SELECT seq FROM sqlite_sequence WHERE name = 'events'), 0)",
        [],
        |row| row.get(0),
    )
}

fn entry(row: &Row, host: usize, ip: usize, ports: usize) -> rusqlite::Result<Entry> {
    let invalid = |column, error: Box<dyn Error + Send + Sync>| {
        rusqlite::Error::FromSqlConversionFailure(column, Type::Text, error)
    };
    let ip_text: String = row.get(ip)?;
    let ip_addr: IpAddr = ip_text
        .parse()
        .map_err(|error| invalid(ip, Box::new(error)))?;
    let ports_text: String = row.get(ports)?;
    let ports = if ports_text.is_empty() {
        None
    } else {
        let parsed: Result<Vec<u16>, _> = ports_text.split(',').map(str::parse).collect();
        Some(parsed.map_err(|error| invalid(ports, Box::new(error)))?)
    };
    Ok(Entry {
        host: row.get(host)?,
        ip: ip_addr,
        ports,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store;

    const NOW: i64 = 1_765_500_000_000;
    const TTL: i64 = 300_000;

    fn host(store: &Store, name: &str) -> String {
        store.add_host(name, &[1; 32], &[2; 32], NOW).unwrap()
    }

    fn set(store: &mut Store, host_id: &str, ip: &str, ports: &str) {
        let tx = store.write().unwrap();
        let ip = ip.parse().unwrap();
        store::set_entry(&tx, host_id, ip, ports, NOW + TTL, NOW).unwrap();
        tx.commit().unwrap();
    }

    fn entry(host: &str, ip: &str, ports: Option<Vec<u16>>) -> Entry {
        Entry {
            host: host.into(),
            ip: ip.parse().unwrap(),
            ports,
        }
    }

    #[test]
    fn state_lists_live_entries_with_their_revision() {
        let mut store = Store::in_memory().unwrap();
        let empty = store.state(NOW).unwrap();
        assert_eq!((empty.rev, empty.entries), (0, vec![]));

        let laptop = host(&store, "laptop");
        let office = host(&store, "office");
        set(&mut store, &office, "198.51.100.4", "22,443");
        set(&mut store, &laptop, "2001:db8::7", "");

        let state = store.state(NOW).unwrap();
        assert_eq!(state.rev, 2);
        assert_eq!(
            state.entries,
            [
                entry("laptop", "2001:db8::7", None),
                entry("office", "198.51.100.4", Some(vec![22, 443])),
            ]
        );
        assert!(store.state(NOW + TTL).unwrap().entries.is_empty());
    }

    #[test]
    fn changes_follow_sets_and_expiry() {
        let mut store = Store::in_memory().unwrap();
        let laptop = host(&store, "laptop");
        set(&mut store, &laptop, "203.0.113.7", "");

        let first = store.changes(0).unwrap();
        let expected = Change::Set(entry("laptop", "203.0.113.7", None));
        assert_eq!((first.rev, first.changes), (1, vec![expected]));
        let none = store.changes(1).unwrap();
        assert_eq!((none.rev, none.changes), (1, vec![]));

        store.expire(NOW + TTL).unwrap();
        let removed = store.changes(1).unwrap();
        let expected = Change::Remove {
            host: "laptop".into(),
        };
        assert_eq!((removed.rev, removed.changes), (2, vec![expected]));
    }

    #[test]
    fn keepers_outside_the_event_log_must_resync() {
        let mut store = Store::in_memory().unwrap();
        let laptop = host(&store, "laptop");
        set(&mut store, &laptop, "203.0.113.7", "");
        set(&mut store, &laptop, "198.51.100.4", "");
        assert!(matches!(store.changes(3), Err(ChangesError::Gone)));

        store.prune_events(NOW + 1).unwrap();
        assert!(matches!(store.changes(0), Err(ChangesError::Gone)));
        assert!(store.changes(2).unwrap().changes.is_empty());

        set(&mut store, &laptop, "192.0.2.9", "");
        assert_eq!(store.changes(2).unwrap().changes.len(), 1);
    }
}
