use super::*;

const NOW: i64 = 1_765_500_000_000;
const MINUTE: i64 = 60_000;
const DAY: i64 = 24 * 60 * MINUTE;

fn policy() -> Policy {
    Policy {
        audience: "https://ipsentry.example".into(),
        ttl_ms: 5 * MINUTE,
        max_skew_ms: MINUTE,
        max_chain_age_ms: 30 * DAY,
    }
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

/// Cloning a beacon models an attacker copying its files.
#[derive(Clone)]
struct Beacon {
    seed: [u8; 32],
    host_id: String,
    token: [u8; 32],
    next: [u8; 32],
}

impl Beacon {
    fn enroll(store: &Store) -> Self {
        let mut beacon = Self {
            seed: crypto::random_secret().unwrap(),
            host_id: String::new(),
            token: crypto::random_secret().unwrap(),
            next: crypto::random_secret().unwrap(),
        };
        let pubkey = crypto::public_key(&beacon.seed);
        beacon.host_id = store
            .add_host("laptop", &pubkey, &crypto::sha256(&beacon.token), NOW)
            .unwrap();
        beacon
    }

    fn request(&self, ts_ms: i64) -> CheckinRequest {
        self.request_with(ts_ms, None, &policy().audience)
    }

    fn request_with(&self, ts_ms: i64, ip: Option<IpAddr>, audience: &str) -> CheckinRequest {
        let ts_ms = ts_ms as u64;
        let next_chain_hash = crypto::sha256(&self.next);
        let message = Checkin {
            audience,
            host_id: &self.host_id,
            ts_ms,
            ip,
            ports: &[22],
            chain_hash: &crypto::sha256(&self.token),
            next_chain_hash: &next_chain_hash,
        };
        CheckinRequest {
            host_id: self.host_id.clone(),
            ts_ms,
            ip,
            ports: vec![22],
            chain: crypto::encode(&self.token),
            next_chain_hash: crypto::encode(&next_chain_hash),
            sig: crypto::sign(&self.seed, &message.canonical().unwrap()),
        }
    }

    fn deregister_request(&self, ts_ms: i64) -> DeregisterRequest {
        let ts_ms = ts_ms as u64;
        let next_chain_hash = crypto::sha256(&self.next);
        let message = Deregister {
            audience: &policy().audience,
            host_id: &self.host_id,
            ts_ms,
            chain_hash: &crypto::sha256(&self.token),
            next_chain_hash: &next_chain_hash,
        };
        DeregisterRequest {
            host_id: self.host_id.clone(),
            ts_ms,
            chain: crypto::encode(&self.token),
            next_chain_hash: crypto::encode(&next_chain_hash),
            sig: crypto::sign(&self.seed, &message.canonical().unwrap()),
        }
    }

    /// Sends a check-in and, if it was accepted, moves on to the next token.
    fn checkin(&mut self, store: &mut Store, from: &str, now: i64) -> Result<IpAddr, CheckinError> {
        let result = checkin(store, &policy(), &self.request(now), ip(from), now);
        if result.is_ok() {
            self.received_answer();
        }
        result
    }

    fn received_answer(&mut self) {
        self.token = self.next;
        self.next = crypto::random_secret().unwrap();
    }
}

fn setup() -> (Store, Beacon) {
    let store = Store::in_memory().unwrap();
    let beacon = Beacon::enroll(&store);
    (store, beacon)
}

fn events(store: &Store) -> Vec<(String, Option<String>)> {
    let mut query = store
        .connection()
        .prepare("SELECT op, ip FROM events ORDER BY rev")
        .unwrap();
    let rows = query
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap();
    rows.map(Result::unwrap).collect()
}

fn set(ip: &str) -> (String, Option<String>) {
    ("set".into(), Some(ip.into()))
}

fn remove() -> (String, Option<String>) {
    ("remove".into(), None)
}

#[test]
fn records_the_connection_address_and_only_logs_changes() {
    let (mut store, mut beacon) = setup();
    let observed = beacon.checkin(&mut store, "::ffff:203.0.113.7", NOW);
    assert_eq!(observed.unwrap(), ip("203.0.113.7"));
    beacon.checkin(&mut store, "203.0.113.7", NOW + 1).unwrap();
    beacon.checkin(&mut store, "198.51.100.4", NOW + 2).unwrap();
    assert_eq!(events(&store), [set("203.0.113.7"), set("198.51.100.4")]);
}

#[test]
fn forged_requests_are_unauthorized_and_change_nothing() {
    let (mut store, beacon) = setup();
    let mut other_ports = beacon.request(NOW);
    other_ports.ports = vec![];
    let mut unknown_host = beacon.request(NOW);
    unknown_host.host_id = "nobody".into();
    let mut wrong_key = beacon.clone();
    wrong_key.seed = [1; 32];
    let wrong_audience = beacon.request_with(NOW, None, "https://other.example");

    for request in [
        other_ports,
        unknown_host,
        wrong_key.request(NOW),
        wrong_audience,
    ] {
        let result = checkin(&mut store, &policy(), &request, ip("192.0.2.1"), NOW);
        assert!(matches!(result, Err(CheckinError::Unauthorized)));
    }
    assert!(events(&store).is_empty());
}

#[test]
fn disabled_host_is_unauthorized() {
    let (mut store, mut beacon) = setup();
    let sql = "UPDATE hosts SET enabled = 0";
    store.connection().execute(sql, []).unwrap();
    let result = beacon.checkin(&mut store, "192.0.2.1", NOW);
    assert!(matches!(result, Err(CheckinError::Unauthorized)));
}

#[test]
fn replayed_and_badly_timed_requests_are_rejected_without_locking() {
    let (mut store, mut beacon) = setup();
    let captured = beacon.request(NOW);
    beacon.checkin(&mut store, "203.0.113.7", NOW).unwrap();

    let replay = checkin(&mut store, &policy(), &captured, ip("192.0.2.1"), NOW);
    assert!(matches!(replay, Err(CheckinError::Replay)));
    for ts in [NOW - MINUTE - 1, NOW + MINUTE + 1] {
        let result = checkin(
            &mut store,
            &policy(),
            &beacon.request(ts),
            ip("192.0.2.1"),
            NOW,
        );
        assert!(matches!(result, Err(CheckinError::ClockSkew)));
    }
    beacon.checkin(&mut store, "203.0.113.7", NOW + 1).unwrap();
    assert_eq!(events(&store), [set("203.0.113.7")]);
}

#[test]
fn signed_address_must_match_the_connection() {
    let (mut store, beacon) = setup();
    let request = beacon.request_with(NOW, Some(ip("203.0.113.7")), &policy().audience);
    let result = checkin(&mut store, &policy(), &request, ip("192.0.2.1"), NOW);
    assert!(matches!(result, Err(CheckinError::IpMismatch(seen)) if seen == ip("192.0.2.1")));
    checkin(&mut store, &policy(), &request, ip("203.0.113.7"), NOW).unwrap();
}

#[test]
fn lost_answers_can_be_retried_from_new_addresses_days_later() {
    let (mut store, mut beacon) = setup();
    let mut send = |beacon: &Beacon, from, now| {
        checkin(&mut store, &policy(), &beacon.request(now), ip(from), now).unwrap()
    };
    send(&beacon, "203.0.113.7", NOW);
    send(&beacon, "198.51.100.4", NOW + 1);
    send(&beacon, "192.0.2.9", NOW + 3 * DAY);
    beacon.received_answer();
    send(&beacon, "192.0.2.9", NOW + 3 * DAY + 1);
}

#[test]
fn a_single_use_of_copied_credentials_is_caught_by_the_next_real_checkin() {
    let (mut store, mut beacon) = setup();
    let mut thief = beacon.clone();
    thief.next = crypto::random_secret().unwrap();

    thief.checkin(&mut store, "192.0.2.66", NOW).unwrap();
    let real = beacon.checkin(&mut store, "203.0.113.7", NOW + 1);
    assert!(matches!(real, Err(CheckinError::Locked)));
    assert_eq!(events(&store), [set("192.0.2.66"), remove()]);

    let again = thief.checkin(&mut store, "192.0.2.66", NOW + 2);
    assert!(matches!(again, Err(CheckinError::Locked)));
}

#[test]
fn a_stolen_key_without_the_token_is_never_accepted() {
    let (mut store, beacon) = setup();
    let mut thief = beacon.clone();
    thief.token = [9; 32];
    let result = thief.checkin(&mut store, "192.0.2.66", NOW);
    assert!(matches!(result, Err(CheckinError::Locked)));
    assert!(events(&store).is_empty());
}

#[test]
fn chain_expires_after_its_maximum_age() {
    let (mut store, mut beacon) = setup();
    let result = beacon.checkin(&mut store, "203.0.113.7", NOW + 30 * DAY + 1);
    assert!(matches!(result, Err(CheckinError::ReenrollRequired)));
}

#[test]
fn entries_expire_and_deregister_removes_them() {
    let (mut store, mut beacon) = setup();
    beacon.checkin(&mut store, "203.0.113.7", NOW).unwrap();
    assert_eq!(store.expire(NOW + 5 * MINUTE - 1).unwrap(), 0);
    assert_eq!(store.expire(NOW + 5 * MINUTE).unwrap(), 1);

    let later = NOW + 6 * MINUTE;
    beacon.checkin(&mut store, "203.0.113.7", later).unwrap();
    let request = beacon.deregister_request(later + 1);
    deregister(&mut store, &policy(), &request, later + 1).unwrap();
    assert_eq!(
        events(&store),
        [set("203.0.113.7"), remove(), set("203.0.113.7"), remove()]
    );
}
