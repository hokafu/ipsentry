//! IPSentry registry: beacons check in with it and keepers poll it.
//! So far: storage, check-ins, keeper queries and keeper keys; no networking.

pub mod auth;
pub mod checkin;
pub mod poll;
pub mod store;
