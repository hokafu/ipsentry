//! Decides whether a check-in is accepted, and what it changes.

use std::net::IpAddr;

use ipsentry_wire::{
    WireError, crypto,
    message::{self, Checkin, Deregister},
    types::{CheckinRequest, DeregisterRequest},
};
use rusqlite::{OptionalExtension, Transaction, params};

use crate::store::{self, Store};

pub struct Policy {
    /// This registry's public origin; signatures made for another are rejected.
    pub audience: String,
    pub ttl_ms: i64,
    pub max_skew_ms: i64,
    pub max_chain_age_ms: i64,
}

#[derive(Debug, thiserror::Error)]
pub enum CheckinError {
    #[error("malformed request")]
    Malformed,
    /// Unknown host, disabled host or bad signature; callers cannot tell which.
    #[error("unauthorized")]
    Unauthorized,
    #[error("host is locked")]
    Locked,
    #[error("timestamp is too far from registry time")]
    ClockSkew,
    #[error("timestamp was already used")]
    Replay,
    #[error("signed address differs from the observed address {0}")]
    IpMismatch(IpAddr),
    #[error("chain token is too old, enroll again")]
    ReenrollRequired,
    #[error(transparent)]
    Database(#[from] rusqlite::Error),
}

impl From<WireError> for CheckinError {
    fn from(error: WireError) -> Self {
        match error {
            WireError::BadSignature => Self::Unauthorized,
            _ => Self::Malformed,
        }
    }
}

/// Records `peer`, the address the connection came from, as the host's IP.
/// Returns that address for the beacon's information.
pub fn checkin(
    store: &mut Store,
    policy: &Policy,
    request: &CheckinRequest,
    peer: IpAddr,
    now_ms: i64,
) -> Result<IpAddr, CheckinError> {
    let peer = peer.to_canonical();
    let chain = Chain::decode(&request.chain, &request.next_chain_hash)?;
    let message = Checkin {
        audience: &policy.audience,
        host_id: &request.host_id,
        ts_ms: request.ts_ms,
        ip: request.ip,
        ports: &request.ports,
        chain_hash: &chain.hash,
        next_chain_hash: &chain.next_hash,
    }
    .canonical()?;
    authenticate(store, &request.host_id, &message, &request.sig)?;

    let ts_ms = check_clock(policy, request.ts_ms, now_ms)?;
    if request.ip.is_some_and(|ip| ip.to_canonical() != peer) {
        return Err(CheckinError::IpMismatch(peer));
    }

    let tx = store.write()?;
    let tx = advance(tx, policy, &request.host_id, ts_ms, &chain, now_ms)?;
    store::set_entry(
        &tx,
        &request.host_id,
        peer,
        &message::ports_csv(&request.ports),
        now_ms + policy.ttl_ms,
        now_ms,
    )?;
    tx.commit()?;
    Ok(peer)
}

/// Removes the host's entry without waiting for it to expire.
pub fn deregister(
    store: &mut Store,
    policy: &Policy,
    request: &DeregisterRequest,
    now_ms: i64,
) -> Result<(), CheckinError> {
    let chain = Chain::decode(&request.chain, &request.next_chain_hash)?;
    let message = Deregister {
        audience: &policy.audience,
        host_id: &request.host_id,
        ts_ms: request.ts_ms,
        chain_hash: &chain.hash,
        next_chain_hash: &chain.next_hash,
    }
    .canonical()?;
    authenticate(store, &request.host_id, &message, &request.sig)?;

    let ts_ms = check_clock(policy, request.ts_ms, now_ms)?;
    let tx = store.write()?;
    let tx = advance(tx, policy, &request.host_id, ts_ms, &chain, now_ms)?;
    store::remove_entry(&tx, &request.host_id, now_ms)?;
    tx.commit()?;
    Ok(())
}

struct Chain {
    hash: [u8; 32],
    next_hash: [u8; 32],
}

impl Chain {
    fn decode(token: &str, next_hash: &str) -> Result<Self, CheckinError> {
        let chain = Self {
            hash: crypto::sha256(&crypto::decode::<32>(token)?),
            next_hash: crypto::decode(next_hash)?,
        };
        // Reusing a token would stop the chain from rotating.
        if chain.hash == chain.next_hash {
            return Err(CheckinError::Malformed);
        }
        Ok(chain)
    }
}

/// Read-only: nothing is written for a request that fails here.
fn authenticate(
    store: &Store,
    host_id: &str,
    message: &[u8],
    signature: &str,
) -> Result<(), CheckinError> {
    let pubkey: [u8; 32] = store
        .connection()
        .query_row(
            "SELECT pubkey FROM hosts WHERE host_id = ?1 AND enabled",
            [host_id],
            |row| row.get(0),
        )
        .optional()?
        .ok_or(CheckinError::Unauthorized)?;
    Ok(crypto::verify(&pubkey, message, signature)?)
}

fn check_clock(policy: &Policy, ts_ms: u64, now_ms: i64) -> Result<i64, CheckinError> {
    let ts_ms = i64::try_from(ts_ms).map_err(|_| CheckinError::ClockSkew)?;
    if ts_ms.abs_diff(now_ms) > policy.max_skew_ms.unsigned_abs() {
        return Err(CheckinError::ClockSkew);
    }
    Ok(ts_ms)
}

/// Checks the timestamp and chain token, then moves both forward.
///
/// The host chooses its next token and signs the hash of it. So a host that
/// never saw our answer retries with the same pair, while anyone else using the
/// same token has a different next one. That second case means the credentials
/// were copied, and locks the host.
fn advance<'a>(
    tx: Transaction<'a>,
    policy: &Policy,
    host_id: &str,
    ts_ms: i64,
    chain: &Chain,
    now_ms: i64,
) -> Result<Transaction<'a>, CheckinError> {
    struct Row {
        enabled: bool,
        locked: bool,
        last_ts_ms: i64,
        current: [u8; 32],
        previous: Option<[u8; 32]>,
        rotated_ms: i64,
    }
    let row = tx
        .query_row(
            "SELECT enabled, locked_ms IS NOT NULL, last_ts_ms,
                    chain_cur, chain_prev, chain_rotated_ms
             FROM hosts WHERE host_id = ?1",
            [host_id],
            |row| {
                Ok(Row {
                    enabled: row.get(0)?,
                    locked: row.get(1)?,
                    last_ts_ms: row.get(2)?,
                    current: row.get(3)?,
                    previous: row.get(4)?,
                    rotated_ms: row.get(5)?,
                })
            },
        )
        .optional()?
        .ok_or(CheckinError::Unauthorized)?;
    if !row.enabled {
        return Err(CheckinError::Unauthorized);
    }
    if row.locked {
        return Err(CheckinError::Locked);
    }
    if ts_ms <= row.last_ts_ms {
        return Err(CheckinError::Replay);
    }

    let rotates = crypto::hash_eq(&chain.hash, &row.current);
    let retries = row
        .previous
        .is_some_and(|previous| crypto::hash_eq(&chain.hash, &previous))
        && crypto::hash_eq(&chain.next_hash, &row.current);
    if !rotates && !retries {
        tx.execute(
            "UPDATE hosts SET locked_ms = ?2 WHERE host_id = ?1",
            params![host_id, now_ms],
        )?;
        store::remove_entry(&tx, host_id, now_ms)?;
        tx.commit()?;
        return Err(CheckinError::Locked);
    }
    if now_ms - row.rotated_ms > policy.max_chain_age_ms {
        return Err(CheckinError::ReenrollRequired);
    }

    if rotates {
        tx.execute(
            "UPDATE hosts SET last_ts_ms = ?2, chain_prev = chain_cur, chain_cur = ?3,
                              chain_rotated_ms = ?4
             WHERE host_id = ?1",
            params![host_id, ts_ms, chain.next_hash, now_ms],
        )?;
    } else {
        tx.execute(
            "UPDATE hosts SET last_ts_ms = ?2 WHERE host_id = ?1",
            params![host_id, ts_ms],
        )?;
    }
    Ok(tx)
}

#[cfg(test)]
mod tests;
