# IPSentry — remote firewall updater

Hosts with changing IPs check in; firewalls anywhere update themselves.

Hosted service: **ipsentry.org** · Open source, self-hostable.

## Use case

Host **X** allows hosts **Y, Z, …** by IP in its firewall. Y's public IP is dynamic — ISP DHCP, a commercial VPN exit (ProtonVPN, NordVPN), mobile, etc. — and changes without warning.

Today someone updates X's allowlist by hand, which causes two problems:

1. **Lockout** — Y's new IP isn't allowed until someone notices and adds it.
2. **Stale-entry exposure** — Y's *old* IP stays allowed. The ISP hands that address to someone else from the same DHCP range (or another VPN customer lands on it), and they inherit Y's access. Manual allowlists accumulate these silently.

### Components

```
 beacon ──check-in──▶ registry ◀──poll──  keeper ──▶ plugins
 (on Y)    signed     records IPs,        (near X)   nftables, Vultr,
                      expires old ones               DNS, …
```

| Component | Runs on | Does |
|---|---|---|
| **Beacon** | Each host with a changing IP (Y, Z) | Checks in on a timer, and immediately when it notices an IP change. Holds a signing key and chain token; listens on no port. |
| **Registry** | Any reachable host | Verifies check-ins and records the **source IP of the connection** — never an IP the beacon claims. Tracks old → new, expires entries when check-ins stop, serves changes to keepers. |
| **Keeper** | Next to each firewall (X), or anywhere with API access to it | Polls the registry with a read-only key and hands changes to its plugins. |
| **Plugins** | Inside the keeper | Apply the change: nftables, ufw, cloud firewalls (Vultr, AWS), DNS records. |

The components can share a box — for example registry and keeper on the VPS being protected — or each run elsewhere. The one rule: the registry's check-in port must never sit behind a firewall that its own keeper controls (see *Lockout rule*).

**Why both a timer and on-change check-ins:** on-change check-ins close the gap right after an IP change; timed check-ins keep the entry alive, so a host that goes offline drops out when its entry expires. Deciding old → new is the registry's job, since a beacon behind NAT or a VPN often cannot see its own public IP.

With IPSentry:

- **Y**'s beacon sends a signed "I'm here" check-in. The registry records the **source IP of that connection** — Y never states its own IP.
- **X**'s keeper polls with a read-only key and its plugins reconcile the firewall: add new IPs, remove changed or expired ones. No human in the loop.
- If Y stops checking in (offline, IP changed), its entry **expires after a short TTL** and X removes it — the stale-entry window shrinks from "until someone notices" to minutes.

The same applies to DNS: if Y's address is published as a hostname (e.g. `dynamic.domain.net` in a hosted DNS provider such as Vultr), a DNS plugin updates the record through the provider's API instead of someone editing it by hand.

### Example: cloud server locked to a home ISP IP

A VPS should accept SSH/admin traffic only from home, but the home ISP IP changes.

- **Y** = any always-on machine at home (or the router) running `ipsentry-beacon`. The observed IP is the home's public ISP address.
- **X** = the VPS. Two ways to enforce:
  - **Keeper on the VPS** with a host-firewall plugin (nftables, ufw). Nothing outside the VPS involved.
  - **Cloud provider firewall via API** (Vultr Firewall Groups, AWS security groups, Hetzner/DigitalOcean firewalls). The keeper runs anywhere; filtering happens before traffic reaches the VPS, and nothing is installed on it. The provider API key becomes part of the trust chain — scope and IP-restrict it.
- **Lockout rule — ipsentry must never sit behind the allowlist it controls.** If it did, Y's IP changes → Y's check-in is blocked → the allowlist is never updated → permanent lockout. When self-hosting ipsentry on the same VPS, its check-in port stays open to all (safe: it only accepts signed check-ins) and everything else is allowlisted. Or host ipsentry elsewhere.
- **The keeper vs. the cloud firewall:** not affected — cloud firewalls filter inbound traffic, and the keeper's connections to ipsentry and the provider API are outbound.
- **The keeper vs. API key IP restrictions:** this *can* lock out. If the provider API key is restricted by source IP (recommended, e.g. Vultr API access control) and the keeper runs on a dynamic IP, the next IP change cuts the keeper off from the API. **Run the keeper on a static-IP host** (e.g. the VPS itself) and restrict the key to that address — never on the dynamic side.
- **Transition gap:** after an IP change, access is down until Y's next check-in plus X's next poll (worst case ≈ check-in interval + poll interval). A network-change hook on Y plus a short poll interval reduces this to seconds.
- **Recovery:** keep the provider's web console as out-of-band access. The keeper never flushes rules when ipsentry is unreachable.
- **CGNAT caveat:** if the ISP uses carrier-grade NAT, the home IP is shared with other customers — same exposure as a VPN exit (see *Defense in depth*).

### Positioning

Deliberately **lightweight** compared to Tailscale, ZeroTier, or Cloudflare Access. Those require every client device to join their network — install their agent, enroll in their control plane, route traffic through their overlay — which often isn't possible or wanted (third-party machines, locked-down devices, beacons already on another VPN such as ProtonVPN, appliances). ipsentry asks only for a tiny beacon on Y and a keeper next to X: no overlay network, no tunnels, nothing in the data path. Traffic flows over the normal internet exactly as before — ipsentry only keeps X's IP allowlist correct. It fits anywhere the destination only understands IP allowlists: host firewalls, cloud security groups, appliance firewalls, DNS records.

Scales from one person with one laptop to a hosted service with hundreds of thousands of hosts checking in.

### What it does not do

- An allowed IP is not an identity. If Y's IP is shared (VPN exit, CGNAT), others on that IP pass X's firewall while Y's entry is live. ipsentry guarantees only that **nobody but Y can make Y's entry point anywhere**, and keeps the window short. Services behind X should still authenticate. Optional (IP, port) scoping — e.g. with a VPN provider's port forwarding — tightens this.
- It is not a VPN and does not route traffic.
- The beacon only checks in with the registry. A client updating a firewall or DNS provider directly (holding provider credentials itself) is a separate tool and out of scope.

### Defense in depth

ipsentry is the **outer layer**, not the only one. Services behind X keep their own authentication (SSH keys, HTTP auth, TLS client certs, application login). If ipsentry ever allows a wrong IP — shared VPN exit, stale entry, compromise — the attacker reaches a login prompt, not the service. What ipsentry removes is exposure: internet-wide scanning, brute-force attempts, and drive-by exploitation of unpatched services never reach X.

This sets the hardening level per deployment: the basic mode suits personal/homelab use with strong application auth behind it; pinned mode and chain-token enforcement are for high-value targets or where the service behind X has weak or no authentication.

## Core security properties

1. **Observed IP, never declared IP.** The registry never uses an IP from the payload as the recorded address. The registry binds the entry to the TCP peer address of the authenticated TLS connection. An attacker cannot complete a TLS handshake from a spoofed source, so they cannot assert someone else's IP.
2. **Only the key holder can check in.** Each host has an Ed25519 keypair generated locally; the private key never leaves it. Check-ins are signed; unsigned or mis-signed check-ins are rejected.
3. **Credentials are separated.** A host's signing key can only update its own entry. A keeper key can only *read*. No code path from read endpoints writes state.
4. **Tenants are isolated** (hosted service). Every read is scoped by the account derived from the credential — never from request parameters. X's keeper key can never see another account's hosts.
5. **Stale entries expire.** TTL expiry is what removes entries; nothing depends on a beacon remembering to deregister.

## Concepts

- **Account** — an owner (person or organization). Everything below belongs to exactly one account.
- **Host** — a machine running a beacon (Y, Z). Registry-assigned ID (ULID), account-unique name, Ed25519 public key.
- **Group** — optional label for hosts (e.g. `office-staff`, `ci-runners`). Lets one firewall allow a subset.
- **Keeper key** — read-only API key for a consumer (X). Scoped to its account, optionally to specific groups.
- **Plugin** — runs inside the keeper and applies state somewhere: a firewall (nftables, ufw, iptables, Windows Firewall, pfSense, AWS security groups, …) or DNS (RFC 2136, Cloudflare, …).

## Architecture

One Cargo workspace, one binary (`ipsentry`), three roles — registry, beacon, keeper — selected by subcommand and config, nginx-style. Cargo features choose which roles are compiled in, so a router build can be beacon-only.

```
ipsentry/
  Cargo.toml                # workspace; release profile: lto, strip, panic = "abort"
  crates/
    ipsentry-wire/          # shared by all roles (most security-critical)
      src/message.rs        # canonical signed messages (check-in, deregister, enroll)
      src/crypto.rs         # Ed25519 sign/verify, token generation, SHA-256, constant-time compare
      src/types.rs          # Entry, Change, API request/response types (serde)
    ipsentry-registry/
      src/listener.rs       # public and private listeners, TLS, separate routers
      src/public.rs         # /checkin, /deregister, /enroll — nothing else exists here
      src/private.rs        # /state, /changes, /manage
      src/checkin.rs  enroll.rs  poll.rs  manage.rs
      src/auth.rs           # key parsing + constant-time hash check
      src/sweeper.rs        # expiry → remove events (single task)
      src/storage/          # mod.rs (trait), sqlite.rs, postgres.rs
      migrations/           # sqlite/, postgres/
    ipsentry-beacon/
      src/agent.rs          # check-in loop, network-change trigger
      src/state.rs          # key + chain token on disk, atomic writes, 0600
    ipsentry-keeper/
      src/core.rs           # snapshot + incremental sync → plugins
      src/plugins/           # mod.rs (trait), nftables.rs, vultr_firewall.rs, vultr_dns.rs, rfc2136.rs
    ipsentry/               # the binary
      src/main.rs           # clap CLI: -c, -t, -s, -d, role subcommands, admin
      src/config.rs         # TOML load, include globs, validation (used by -t)
      src/daemon.rs         # signals, pidfile, logging, optional daemonize
      src/admin.rs          # `ipsentry admin …` — local DB on the registry host
      Cargo.toml            # features: registry, beacon, keeper, postgres, dns (default: all)
  packaging/
    etc/ipsentry/ipsentry.conf      # commented example config
    etc/ipsentry/conf.d/            # included fragments (plugins, listeners)
    systemd/ipsentry-registry.service  ipsentry-beacon.service  ipsentry-keeper.service
  contrib/fail2ban/         # filter.d/ipsentry.conf, jail.d/ipsentry.conf
  tests/
  README.md
```

### Stack

- **Language:** Rust (stable), single static binary per target (musl for Linux; cross-compiled for ARM/MIPS routers, Windows, macOS).
- **Runtime / HTTP:** `tokio`, `axum` (on `hyper`), TLS via `rustls` / `tokio-rustls` — no OpenSSL.
- **Crypto:** `ed25519-dalek`, `sha2`, `subtle` (constant-time compare), `rand` (`OsRng`), `base64`.
- **Storage:** `rusqlite` with bundled SQLite (POC, self-host). PostgreSQL for the hosted service comes later, behind a storage trait introduced at that point. Plain SQL, no ORM.
- **Config / CLI / logging:** `serde` + `toml`, `clap`, `tracing` + `tracing-subscriber` / `tracing-appender`.
- **Beacon / keeper HTTP:** `reqwest` with `rustls-tls`.
- **Other:** `ulid`, `ipnet`, `glob` (config includes), `thiserror` / `anyhow`; later `hickory-dns` (RFC 2136) and `ppp` (PROXY protocol v2).
- **Lints:** `#![forbid(unsafe_code)]` in all ipsentry crates; `cargo audit` and `cargo deny` in CI.

## Packaging and runtime (nginx model)

### Command line

```
ipsentry -c /etc/ipsentry/ipsentry.conf -t          # test config (syntax, files, permissions, TLS certs) and exit
ipsentry registry | beacon | keeper                 # run role in foreground (systemd default)
ipsentry registry -d                               # daemonize, write pidfile (non-systemd use)
ipsentry -s reload | stop  [role]                    # signal running daemon via pidfile (HUP / TERM)

ipsentry beacon keygen
ipsentry beacon enroll --token ips_enroll_… --name laptop
ipsentry beacon checkin --once                       # single check-in, cron-friendly

ipsentry admin host add|list|disable|unlock …        # registry host only, local DB
ipsentry admin enroll-token create --group staff --ttl 1h
ipsentry admin keeper-key create|revoke …
```

### Signals

| Signal | Effect |
|---|---|
| `HUP` (`-s reload`) | Re-read config and includes; reload TLS certs and plugin settings; no dropped connections, no state loss. Invalid config → keep running on the old one and log the error (like `nginx -s reload`). |
| `TERM` / `INT` (`-s stop`) | Graceful stop. Registry drains requests. Beacon optionally deregisters first (`deregister_on_stop`). Keeper finishes the current sync and **leaves firewall rules in place**. |

### Config (`/etc/ipsentry/ipsentry.conf`, TOML)

```toml
include = ["/etc/ipsentry/conf.d/*.conf"]

[log]
error_log  = "/var/log/ipsentry/error.log"    # auth_fail lines → fail2ban
access_log = "/var/log/ipsentry/access.log"

[registry]
audience = "https://ipsentry.example"
database = "/var/lib/ipsentry/ipsentry.db"
ttl      = "5m"

[registry.listen.public]                         # /checkin, /deregister, /enroll only
address  = "0.0.0.0:8443"
tls_cert = "/etc/ipsentry/tls/fullchain.pem"
tls_key  = "/etc/ipsentry/tls/privkey.pem"

[registry.listen.private]                        # /state, /changes, /manage only
address  = "0.0.0.0:9443"
allow    = ["198.51.100.10/32"]                # app-level allow list, in addition to the host firewall
tls_cert = "/etc/ipsentry/tls/fullchain.pem"
tls_key  = "/etc/ipsentry/tls/privkey.pem"

[beacon]
registry  = "https://ipsentry.example:8443"
state_dir = "/var/lib/ipsentry-beacon"        # private key + chain token, 0600
interval  = "150s"
ports     = []
deregister_on_stop = true

[keeper]
registry = "https://ipsentry.example:9443"
key_file = "/etc/ipsentry/keeper.key"
interval = "30s"

[[keeper.plugin]]
type  = "nftables"
table = "inet ipsentry"
set4  = "allow4"
set6  = "allow6"
```

A machine only needs the sections for the roles it runs.

### Process model

- **Registry:** one process on a multi-threaded tokio runtime. The main task (like nginx's master) owns config, signals, logging, and the sweeper; each listener runs its own accept loop with **its own router**. The public router physically has no poll/manage routes — separation doesn't rely on routing by port. Reload swaps config and TLS certs atomically (`ArcSwap`) without dropping connections.
- **Beacon / keeper:** a single process with a timer loop. No listening sockets.
- Foreground under systemd is the default (`Type=simple`, logs to journald as well as files). `-d` daemonizes with a pidfile for non-systemd hosts.

### Install layout

| Path | Owner / mode | Contents |
|---|---|---|
| `/etc/ipsentry/` | root, 0755 | `ipsentry.conf`, `conf.d/`, `tls/` |
| `/etc/ipsentry/keeper.key` | ipsentry, 0600 | keeper API key |
| `/var/lib/ipsentry/` | ipsentry, 0700 | registry database |
| `/var/lib/ipsentry-beacon/` | ipsentry, 0700 | beacon key + chain token |
| `/var/log/ipsentry/` | ipsentry, 0750 | error.log, access.log |
| `/run/ipsentry/` | ipsentry | pidfiles |

Dedicated `ipsentry` system user; systemd units carry the sandboxing from *Attack surface*. The keeper's nftables plugin needs `CAP_NET_ADMIN` — granted via `AmbientCapabilities` in its unit, not by running as root.

### Distribution

- **POC:** `cargo build --release` → copy the single `ipsentry` binary to `/usr/local/bin` and the `packaging/` files into place. Beacon-only build: `cargo build --release --no-default-features --features beacon`.
- **Later:** `.deb` / `.rpm` packages that create the user, directories, units and example config (like distro nginx packages); a container image for the registry; Windows/macOS beacon builds.

### POC scope

Registry (SQLite, single default account, public + private listeners, sweeper, chain token), `ipsentry admin`, beacon daemon, keeper with nftables plugin, `-t` / `-s`, systemd units, fail2ban config. Deferred past the POC: Postgres, management API and multi-account, pinned mode, DNS and Vultr plugins, packages.

### Load at scale

100k hosts checking in every 2.5 min ≈ 670 check-ins/s. Ed25519 verification is ~50µs, so cost is dominated by one indexed upsert per check-in — comfortable for a single Postgres instance. Replay protection uses a per-host counter rather than a nonce table (see below), so there is no unbounded write-heavy table.

## Data model

Shown in Postgres terms; the SQLite schema is equivalent.

```sql
accounts        (account_id PK, name, status, created_at)

hosts           (host_id PK,                -- ULID, registry-assigned
                 account_id FK, name,       -- UNIQUE (account_id, name)
                 group_id FK NULL,
                 pubkey BYTEA,              -- 32-byte Ed25519
                 enabled BOOL,
                 last_ts_ms BIGINT,         -- highest accepted check-in timestamp (replay guard)
                 chain_cur_hash BYTEA,      -- SHA-256 of the token expected next
                 chain_rotated_at,
                 chain_prev_hash BYTEA NULL,-- SHA-256 of the token last used (recognizes retries)
                 locked_at NULL, lock_reason NULL,   -- set on token-reuse detection
                 created_at)

host_state      (host_id PK FK, account_id,
                 ip INET,                   -- observed peer address, never beacon-supplied
                 ports INT[] NULL,          -- NULL = any port
                 checked_in_at, expires_at)

state_events    (rev BIGSERIAL PK, account_id, host_id,
                 op TEXT,                   -- 'set' | 'remove'
                 ip INET NULL, ports INT[] NULL, at)
                 -- retained ~24h; INDEX (account_id, rev)

groups          (group_id PK, account_id, name)

keeper_keys     (key_id PK, account_id,
                 group_ids NULL,            -- NULL = all hosts in account
                 key_hash, description, enabled, created_at, last_used_at)

enroll_tokens   (token_id PK, account_id, group_id NULL,
                 token_hash, expires_at, used_at NULL)

account_tokens  (token_id PK, account_id, token_hash, created_at, revoked_at)

audit_log       (account_id, at, actor, action, detail)
```

**Key format:** `ips_<kind>_<key_id>_<secret>`. The registry looks up by `key_id`, then compares SHA-256 of the full key in constant time. Secrets are 256-bit random, so a fast hash is appropriate. Plaintext is shown once at creation and never stored.

## Wire protocol

All endpoints HTTPS-only, JSON. `audience` = the registry's configured origin (e.g. `https://ipsentry.org`), included in every signed message so a signature for one deployment can't be replayed against another.

### `POST /api/v1/checkin` (Y → registry)

```json
{"host_id": "01J…", "ts_ms": 1765500000123, "ip": "203.0.113.7", "ports": [51820],
 "chain": "base64-32-bytes", "next_chain_hash": "base64-32-bytes", "sig": "base64"}
```

`ip` is **not** a claim the registry trusts: it is the observed IP the registry echoed last time, signed so keepers can verify entries end to end (pinned mode, see Threat model). It may be `""` when pinned mode is off. The recorded IP always comes from the connection.

Canonical signed message (fixed lines, not JSON):

```
ipsentry-checkin-v1
{audience}
{host_id}
{ts_ms}
{ip}
{ports_csv}
{chain_hash}
{next_chain_hash}
```

`ports_csv` = `""` or sorted, comma-joined ints. `chain_hash` = base64url SHA-256 of the chain token — the signature covers the token, but the signed message (which keepers see in pinned mode) never contains the token itself.

#### Two factors: key + rotating chain token

The host must hold **the private key and the current chain token**. Every accepted check-in rotates the token, and the host itself chooses the next one.

1. **Rotate on every success.** The host generates its next 256-bit token and saves it to disk *before* sending. The check-in presents the current token and a signed hash of the next one. On success the registry stores `prev = cur`, `cur = next_chain_hash`. It never learns a token before it is used. Enrollment registers the hash of the first token.
2. **Signed with everything else.** Both hashes are part of the signed message.
3. **Lost responses are safe.** A host that never saw the answer retries with the same token and the same next hash. The registry recognizes that exact pair (`prev`, `cur`) and accepts it without rotating. There is no time window, so a laptop closed mid-check-in recovers days later.
4. **Fork detection.** Any other token, or the last-used token with a *different* next hash, means two parties hold the credentials. The registry **locks the host**, removes its entry (emits `remove`), writes the audit log, and alerts the account. Even a single use by a thief is caught at the real host's next check-in.
5. **Recovery.** A locked host, or one whose `cur` is older than the maximum chain age (default 30 days, configurable), must re-enroll (admin action or new enrollment token) with a new key.

Because the chain is keyed by host and token hash, not by IP, it is unaffected by IP changing once, twice, or while offline.

#### Validation (fail closed)

1. Well-formed, size-limited body → else 400.
2. Host exists, is enabled and not locked, and the signature verifies → else **401** (one uniform response for unknown, disabled, or bad signature, so host IDs can't be enumerated). Locked → **423**.
3. `ts_ms` within ±60s of registry clock → else 400.
4. Per-host rate limit (minimum interval, e.g. 15s) → else 429.
5. If `ip` is non-empty it must equal the observed peer address → else **409 `ip_mismatch`** with the observed IP; no state change; the beacon re-signs with the new IP.
6. In **one transaction**:
   - `UPDATE hosts SET last_ts_ms = :ts WHERE host_id = :id AND last_ts_ms < :ts` — zero rows → replay/out-of-order → **409**. (Replaces a nonce table: strictly increasing timestamps per host, O(1).)
   - Chain check: `cur` → rotate; `prev` with next = `cur` → retry, accept without rotating; anything else → **lock** (step 4 above) → 423. A valid chain past its max age → 401 `reenroll_required`.
   - Upsert `host_state` with the TCP peer address (see Deployment), `expires_at = now + TTL`, and the signed check-in. If ip/ports changed, append a `set` event.
7. 200 with `observed_ip`.

Beacon-side, the current and next token are written to the state file atomically (temp file + rename, mode 0600) before the check-in is sent. After a success, next becomes current.

### `POST /api/v1/deregister` (Y → registry)

Same signing (`ipsentry-deregister-v1` header line) and validation, including the chain token. Deletes the entry immediately and emits `remove`. Optional; TTL is what security relies on.

### `POST /api/v1/enroll` (Y → registry, once)

```json
{"token": "ips_enroll_…", "name": "laptop", "pubkey": "base64", "chain_hash": "base64", "sig": "base64"}
```

`sig` is over `ipsentry-enroll-v1\n{audience}\n{token_id}\n{name}\n{pubkey}\n{chain_hash}` with the new private key (proof of possession). The token is single-use and short-lived (default 1h). Returns `host_id`. Neither the private key nor the first chain token leaves Y.

Public keys can also be registered directly through the management API or `ipsentry-admin`.

### `GET /api/v1/state` (X → registry)

`Authorization: Bearer ips_keeper_…`. Full snapshot of live entries in the key's scope:

```json
{"rev": 81234, "entries": [{"host": "laptop", "group": "staff", "ip": "203.0.113.7", "ports": null, "expires_at": "…"}]}
```

### `GET /api/v1/changes?since=<rev>` (X → registry)

Incremental sync. Returns events after `rev` within the key's scope:

```json
{"rev": 81240, "changes": [{"op": "set", "host": "laptop", "ip": "198.51.100.4", "ports": null},
                           {"op": "remove", "host": "ci-3"}]}
```

`410 Gone` if `since` is older than event retention → keeper re-fetches `/state`. With 100k hosts this keeps steady-state polling to a few bytes.

### Management API (`/api/v1/manage/…`)

Account-token authenticated. CRUD for hosts, groups, keeper keys, enrollment tokens; read audit log. The `ipsentry` CLI wraps it. Every query is filtered by the account bound to the token.

## TTL and expiry

- Default TTL 5 min; beacons check in every TTL/2 and on IP change. Both configurable, per account.
- The sweeper task runs every few seconds: deletes expired `host_state` rows and emits `remove` events, so incremental keepers see expiry. `/state` also filters `expires_at > now()` so correctness does not depend on the sweeper's timing.
- Event log pruned past retention.

## Beacon (`ipsentry-beacon`)

- `keygen` — writes private key (mode 0600), prints public key.
- `enroll --registry URL --token T --name laptop` — keygen + enroll in one step.
- `checkin [--once]` — sign and send; daemon mode checks in every TTL/2 and on IP change, logs echoed IP, saves the rotated chain token atomically.
- Secrets on disk: private key and chain token, both mode 0600, owned by a dedicated user. Treat the host as a credential holder: later options are TPM/hardware-backed keys (would require ECDSA P-256 where hardware lacks Ed25519).
- Optional: network-change hook (NetworkManager / networkd dispatcher) for an immediate check-in on link-up, layered on top of the timer.

## Keeper and plugins (`ipsentry-keeper`)

Core loop:

1. On start: `GET /state` → full reconcile.
2. Every 15–60s: `GET /changes?since=rev` → apply diffs. On `410`, resync from `/state`.
3. **On registry failure, leave existing rules untouched** — an unreachable ipsentry must not cause an outage. (Entries expire registry-side; once the keeper reconnects it receives the removals.)
4. Log every add/remove — this is security-relevant and must be auditable.

Plugin contract (`crates/ipsentry-keeper/src/plugins/mod.rs`):

```rust
#[async_trait]
pub trait Plugin: Send + Sync {
    /// Declared capacity; the core refuses to exceed it.
    fn max_entries(&self) -> Option<usize>;
    /// Full sync to exactly `desired`.
    async fn reconcile(&mut self, desired: &[Entry]) -> Result<()>;
    /// Incremental; default falls back to reconcile.
    async fn apply(&mut self, changes: &[Change], desired: &[Entry]) -> Result<()> {
        self.reconcile(desired).await
    }
}
```

Plugins never flush and rebuild — they add and remove only what changed.

**v1 plugins:**

- **nftables** — named sets per address family (`ipv4_addr`, `ipv6_addr`, and `… . inet_service` concatenations for port-scoped entries). All changes in one `nft -f` transaction. Handles 100k+ elements.
- **Vultr DNS** — updates an A/AAAA record (e.g. `dynamic.domain.net`) in Vultr-hosted DNS via the Vultr API v2 (`/v2/domains/{domain}/records`), replacing manual record edits. Writes only on change. Vultr API keys are account-wide (not DNS-scoped), so run this plugin on a trusted host and restrict the key with Vultr's API access-control IP list.
- **Vultr Firewall Groups** — manages inbound rules via API v2: `POST /v2/firewalls/{group}/rules` (ip_type, protocol, subnet, subnet_size, port) and `DELETE /v2/firewalls/{group}/rules/{rule}`. No update call, so an IP change is **add new, then delete old**. Rules are tagged in `notes` (`ipsentry:<host>`) so the plugin only ever touches its own rules. **Fail-open hazard:** an empty Vultr firewall group does not block traffic — the plugin must always keep a static baseline rule and refuse to delete the last rule. Same account-wide API key caveat as Vultr DNS.
- **RFC 2136 DNS** — maps a host to a hostname, sends A/AAAA updates signed with TSIG via `hickory-dns`. Writes only on change. On expiry: delete the record or leave it (configurable). Works with BIND, PowerDNS, Knot. Note: DNS records are public, so this publishes hosts' current IPs.

**Later plugins:** ufw, iptables/ipset, Windows Firewall, pfSense/OPNsense API, cloud provider firewalls (Vultr Firewall Groups, AWS security groups, Hetzner, DigitalOcean, GCP/Azure), Cloudflare/Route 53 DNS. Each is one file. Plugins for per-rule backends (ufw, plain iptables, cloud security groups) declare low `max_entries`.

## Deployment requirement

The security model depends on the peer address being the real beacon:

- **Self-host / single node:** the service terminates TLS itself on its own port. No HTTP reverse proxy in front; `X-Forwarded-For` is never read.
- **Hosted / multi-node:** an L4 load balancer passing the client address with **PROXY protocol v2**, accepted only from the load balancer's addresses. Still never trust `X-Forwarded-For`.

Where and how the service is exposed is decided per deployment and is out of scope here.

## Threat model

ipsentry feeds firewall rules, so anyone who controls what keepers receive controls who gets in.

### Attack surface

**The registry's public port is the primary attack surface.** Beacons are outbound-only — they listen on no port — and are assumed secure; their exposure is limited to the key and chain token on disk (covered under *Stolen host key*).

**Split listeners:**

| Listener | Endpoints | Exposure |
|---|---|---|
| Public | `/checkin`, `/deregister`, `/enroll` | Open to all (required — see lockout rule) |
| Private | `/state`, `/changes`, `/manage/*` | Allowlisted: keepers and admins sit on static, known hosts |

No keeper or management endpoint is reachable from the public listener at all — not just unauthorized, absent.

**Public listener hardening:**

- **Cheap rejects before any work:** request size cap (~2 KB), strict JSON schema, unknown fields ignored, per-source-IP rate limit — all before signature verification.
- **No writes before authentication:** the pre-signature path is a read-only public-key lookup (cacheable). Nothing is written until the signature verifies.
- **Uniform errors:** one 401 for unknown host, disabled host, or bad signature; no version banners or stack traces.
- **Slow-client resistance:** strict header/body/idle timeouts; async or threaded workers so slowloris-style connections can't exhaust the pool. Optionally a local TLS terminator (e.g. HAProxy) passing the peer address via PROXY protocol v2 — never `X-Forwarded-For`.
- **TLS 1.3 only**, modern ciphers, certificate auto-renewal.
- **Enrollment:** tokens are 256-bit, single-use, short-lived; failed attempts are rate-limited per source IP.
- **Repeat offenders — fail2ban model:** the registry writes one structured log line per failure (`ipsentry auth_fail src=<peer-ip> reason=<bad_sig|unknown_host|bad_enroll_token|malformed>`), using the real peer address (from the socket or PROXY protocol). The repo ships `contrib/fail2ban/` with a filter and jail that ban at the host firewall — cheaper than rejecting in the app.
  - Count only pre-auth failures (401, failed enrollment, malformed). Never count `409` replay/`ip_mismatch`, `429`, or `reenroll_required` — legitimate beacons produce those.
  - **Shared-IP caveat:** VPN exits and CGNAT put many users on one IP; a stranger failing repeatedly could get a legitimate host's IP banned. Use generous thresholds and short bans (e.g. 30 failures / 10 min → 15 min ban), and keep the ipsentry port ban separate from any SSH jail.
  - fail2ban's nftables table is independent of ipsentry's own nftables plugin sets, so they don't interfere.
- **Process isolation:** unprivileged user, systemd sandboxing (`NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`, restricted address families), database not network-exposed (SQLite file, or Postgres on localhost/private network only).
- **Small dependency set:** pure-Rust stack (rustls, no OpenSSL), `Cargo.lock` committed, `cargo audit` / `cargo deny` in CI, `#![forbid(unsafe_code)]`.

### Component risks

### 1. Compromised ipsentry registry (most serious)

In the basic design, a compromised registry could tell every keeper to allow attacker IPs. Mitigation — **end-to-end verifiable entries (pinned mode)**:

- The beacon learns its observed IP from the registry's echo, then signs a check-in that **includes that IP** (the `{ip}` line of the canonical message). The registry accepts it only if the signed IP equals the observed peer address — so the observed-IP property still holds.
- The registry stores and forwards the beacon's signed check-in unchanged.
- The keeper is configured with the **host public keys it trusts** (pinned locally, outside ipsentry) and verifies each entry's signature and freshness (`ts_ms` within TTL) before touching the firewall.

Result: a compromised registry cannot forge or alter entries — it can only withhold updates (which fail safe via TTL) or replay entries no older than the TTL. Pinned mode is optional for convenience setups and **recommended for anything important**. Trust then rests on the host keys, not the registry.

Additional safeguards on the keeper: cap on entries and changes per sync (refuse and alert on mass changes), port-scoped rules where possible, and an audit log of every change.

### 2. DNS spoofing / DNS-based rules

Firewalls that allow by hostname (e.g. pfSense aliases on `dynamic.domain.net`) trust whatever their resolver answers. A spoofed or poisoned response — or a compromised DNS provider account — opens the firewall to the attacker.

- Prefer the keeper's IP-based plugins for access control; treat DNS plugins as convenience/discovery.
- If allowing by hostname: use DNSSEC with a validating resolver, or resolve over DoT/DoH to a trusted resolver.
- The DNS provider's API key becomes part of the trust chain (Vultr keys are account-wide) — restrict it by source IP and keep it only on the host running the DNS plugin.

### 3. Stolen host key

A key alone is not enough: check-ins also need the current **chain token**, which rotates on every check-in (see Wire protocol). If an attacker copies both and uses them, the real host's next check-in **locks the host and alerts**. Until then the attacker's IP is allowed, which is normally at most TTL/2. If the real host is offline, nothing triggers detection until it returns. Someone holding only the key cannot get an IP allowed, but can force a lock.

Further mitigations: secrets mode 0600 under a dedicated user (TPM/hardware key later), immediate revoke via CLI/API, keeper-side alerting on unexpected IP changes (later: unusual ASN/country).

### 4. Stolen keeper key

Read-only: it reveals current IPs in its scope but cannot change anything. Revoke and reissue.

### 5. Shared IPs

Covered under *What it does not do*: others on the same VPN exit/CGNAT IP pass the firewall while the entry is live. Short TTL and port scoping reduce exposure; services behind X must still authenticate.

## Hosted service (ipsentry.org)

Same codebase, Postgres storage, plus:

- Account signup with email verification; passwords hashed with argon2id; TOTP 2FA.
- Small web dashboard over the management API.
- Per-account quotas (hosts, keeper keys, minimum check-in interval) and IP-based rate limiting on unauthenticated endpoints.
- Privacy: store only current state, a short event log, and the audit log; no long-term IP history. Publish the retention policy.
- Optional hosted DNS: `<host>.<account>.ipsentry.org` served by ipsentry's own authoritative DNS — a signed DynDNS. Needs abuse handling (phishing subdomains) before launch.

## Phases

0. **POC** — single command, CLI daemons, SQLite, nftables plugin (see *Packaging → POC scope*).
1. **Core** — registry (check-in, deregister, enroll, state, changes, management API), SQLite + Postgres storage, sweeper, `ipsentry-admin`, `ipsentry` CLI, beacon, keeper with nftables, RFC 2136 and Vultr DNS plugins, **pinned mode** (end-to-end signed entries), **rotating chain token** (second factor with theft detection). Fully usable self-hosted.
2. **Service** — signup, dashboard, 2FA, quotas, audit UI; more plugins (ufw, iptables, AWS SG, Cloudflare).
3. **Extras** — hosted DNS zone, long-poll or push for faster propagation, multi-region.

## Verification plan

Runs locally against `ipsentry registry` with SQLite (`cargo test` for unit/integration tests), then repeated against Postgres:

1. **Happy path** — enroll with a token, check in, confirm echoed IP; poll `/state` and see the entry.
2. **Observed-IP binding** — check in from two source addresses, confirm the recorded IP follows the connection; a signed `ip` that differs from the connection is rejected.
3. **Signature** — change `ports` without re-signing → 401, state unchanged. Unknown and disabled hosts → the same 401.
4. **Audience** — a check-in signed for another audience → 401.
5. **Replay** — resend an identical check-in → 409; older `ts_ms` → 409; outside the skew window → 400.
6. **Enrollment** — reuse a token → rejected; expired token → rejected; bad proof-of-possession signature → rejected.
7. **Tenant isolation** — account B's keeper key never sees account A's hosts in `/state` or `/changes`; a group-scoped key sees only its groups.
8. **Read-only keys** — keeper keys are rejected on check-in, enroll, and management endpoints.
9. **TTL expiry** — short TTL, check in, poll (present), wait, poll (absent) and `/changes` shows `remove`, without deregister.
10. **Incremental sync** — `/changes` from an old rev returns 410; keeper resyncs from `/state` and converges.
11. **Keeper** — nftables plugin in a scratch network namespace: add on new, remove on expiry, no change on registry outage. RFC 2136 plugin against a local BIND/Knot test zone.
12. **Pinned mode / compromised registry** — simulate a malicious registry that injects an entry, alters an IP, or replays an old entry; the keeper rejects all three and leaves the firewall unchanged. A signed IP that differs from the observed peer address is rejected by the registry.
13. **Chain token** — unknown token → host locked, entry removed, audit + alert; lost response → same pair accepted again, even from another IP days later; copied key + token used once → locked at the real host's next check-in.
14. **Load** — 100k simulated hosts against Postgres; confirm check-in latency and `/changes` cost.

## Open decisions

- Default TTL and minimum check-in interval for the hosted service.
- Whether the hosted service runs DNS plugins itself (holding customers' DNS provider credentials) or only ever offers the user-run keeper plus its own hosted zone. Current recommendation: never hold customer credentials.
- ~~License for the open-source core~~ — decided: AGPL-3.0-or-later.
