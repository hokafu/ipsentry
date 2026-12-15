//! SQLite storage. Every change to an entry also appends an event, in the same
//! transaction, so keepers following the event log never miss one.

use std::{net::IpAddr, path::Path};

use ipsentry_wire::{WireError, crypto, message};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

pub struct Store {
    conn: Connection,
}

#[derive(Debug, thiserror::Error)]
pub enum AddHostError {
    #[error(transparent)]
    Wire(#[from] WireError),
    #[error(transparent)]
    Database(#[from] rusqlite::Error),
}

impl Store {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        Self::init(conn)
    }

    pub fn in_memory() -> rusqlite::Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> rusqlite::Result<Self> {
        conn.pragma_update(None, "foreign_keys", true)?;
        conn.execute_batch(include_str!("schema.sql"))?;
        Ok(Self { conn })
    }

    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    /// A consistent snapshot for reads that span several queries.
    pub(crate) fn read(&mut self) -> rusqlite::Result<Transaction<'_>> {
        self.conn.transaction()
    }

    /// Takes the write lock up front, so what a transaction reads cannot
    /// change before it writes.
    pub(crate) fn write(&mut self) -> rusqlite::Result<Transaction<'_>> {
        self.conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
    }

    /// Registers a host and returns its new ID.
    pub fn add_host(
        &self,
        name: &str,
        pubkey: &[u8; 32],
        chain_hash: &[u8; 32],
        now_ms: i64,
    ) -> Result<String, AddHostError> {
        message::text("name", name)?;
        let host_id = hex(&crypto::random_secret()?[..16]);
        self.conn.execute(
            "INSERT INTO hosts (host_id, name, pubkey, chain_cur, chain_rotated_ms, created_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
            params![host_id, name, pubkey, chain_hash, now_ms],
        )?;
        Ok(host_id)
    }

    /// Drops events older than `before_ms`. Keepers that fall further behind
    /// than this get `Gone` and fetch the full state instead.
    pub fn prune_events(&self, before_ms: i64) -> rusqlite::Result<usize> {
        self.conn
            .execute("DELETE FROM events WHERE at_ms < ?1", [before_ms])
    }

    /// Removes expired entries and returns how many there were.
    pub fn expire(&mut self, now_ms: i64) -> rusqlite::Result<usize> {
        let tx = self.write()?;
        tx.execute(
            "INSERT INTO events (host, op, at_ms)
             SELECT name, 'remove', ?1 FROM host_state JOIN hosts USING (host_id)
             WHERE expires_ms <= ?1",
            [now_ms],
        )?;
        let removed = tx.execute("DELETE FROM host_state WHERE expires_ms <= ?1", [now_ms])?;
        tx.commit()?;
        Ok(removed)
    }
}

/// Records a host's address, adding an event only if something changed.
pub(crate) fn set_entry(
    tx: &Transaction,
    host_id: &str,
    ip: IpAddr,
    ports: &str,
    expires_ms: i64,
    now_ms: i64,
) -> rusqlite::Result<()> {
    let ip = ip.to_string();
    let current: Option<(String, String)> = tx
        .query_row(
            "SELECT ip, ports FROM host_state WHERE host_id = ?1",
            [host_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    tx.execute(
        "INSERT INTO host_state (host_id, ip, ports, expires_ms) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (host_id) DO UPDATE
         SET ip = excluded.ip, ports = excluded.ports, expires_ms = excluded.expires_ms",
        params![host_id, ip, ports, expires_ms],
    )?;
    let unchanged = current.is_some_and(|(old_ip, old_ports)| old_ip == ip && old_ports == ports);
    if !unchanged {
        tx.execute(
            "INSERT INTO events (host, op, ip, ports, at_ms)
             SELECT name, 'set', ?2, ?3, ?4 FROM hosts WHERE host_id = ?1",
            params![host_id, ip, ports, now_ms],
        )?;
    }
    Ok(())
}

pub(crate) fn remove_entry(tx: &Transaction, host_id: &str, now_ms: i64) -> rusqlite::Result<()> {
    if tx.execute("DELETE FROM host_state WHERE host_id = ?1", [host_id])? > 0 {
        tx.execute(
            "INSERT INTO events (host, op, at_ms)
             SELECT name, 'remove', ?2 FROM hosts WHERE host_id = ?1",
            params![host_id, now_ms],
        )?;
    }
    Ok(())
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
