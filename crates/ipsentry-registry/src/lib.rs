//! IPSentry registry: beacons check in with it and keepers poll it.
//! So far: storage and check-in handling, no networking.

pub mod checkin;
pub mod store;
