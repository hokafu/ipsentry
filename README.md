# IPSentry

```text
          .-.
         (@ @)
          \v/           .-.            ___ ____  ____             _
          / \          (@ @)          |_ _|  _ \/ ___|  ___ _ __ | |_ _ __ _   _
         /| |\          \v/            | || |_) \___ \ / _ \ '_ \| __| '__| | | |
         '| |'          / \            | ||  __/ ___) |  __/ | | | |_| |  | |_| |
          | |          /| |\          |___|_|   |____/ \___|_| |_|\__|_|   \__, |
          | |          '| |'                                               |___/
         /   \_         | |
  ______/       \~~___  | |            remote firewall updater
                       /   \_
                ______/       \~~___

 +--------+ check-in +----------+  poll  +--------+    +-----------+
 | beacon | -------> | registry | <----- | keeper | -> |  plugins  |
 | host Y |  signed  | records  |        | near X |    | nftables  |
 |        |          | expires  |        |        |    | cloud/DNS |
 +--------+          +----------+        +--------+    +-----------+
```

> **Work in progress — early development.** IPSentry does not run yet: there
> is no `ipsentry` program, no networking, and no beacon or keeper. Nothing here
> is ready to protect a real firewall. Interfaces, file formats and the wire
> protocol will change without notice.

A remote firewall updater: hosts with changing IPs check in, and firewalls
anywhere update themselves. The mascots are meerkats: a meerkat group posts sentinels that stand
watch and call out when something approaches.

- **Beacon** runs on a host with a dynamic IP and checks in on a timer and when
  its IP changes. Check-ins are signed.
- **Registry** records the address each check-in actually came from, never one
  the beacon claims, and expires entries when check-ins stop.
- **Keeper** polls the registry and passes changes to its **plugins**
  (nftables, cloud firewalls, DNS), which update the rules.

They can run on one box or on separate ones. See
[docs/design.md](docs/design.md) for the full design and threat model.

## Status

| Part | State |
|---|---|
| Wire format: signed check-in, deregister and enroll messages | Done, tested |
| Registry storage and check-in validation (observed IP, replay guard, rotating chain token) | Done, tested |
| Registry keeper keys and state / changes queries | Done, tested |
| Registry HTTP listeners and TLS | Not started |
| Enrollment | Not started |
| `ipsentry` command, config file, daemon mode | Not started |
| Beacon | Not started |
| Keeper and nftables plugin | Not started |
| Packaging (systemd units, .deb, fail2ban config) | Not started |

## Running it today

There is no program to run yet. What you can do is build the libraries and run
their tests.

Requirements: a recent stable Rust toolchain (`cargo`, `rustc`) and a C
compiler (`build-essential` on Debian/Ubuntu), because SQLite is compiled from
source.

```sh
git clone https://github.com/hokafu/ipsentry.git
cd ipsentry
git switch dev            # latest work; main is updated less often
cargo test --workspace
```

To build with no network access and only `target/` writable, using
nono:

```sh
scripts/nono-cargo.sh                 # downloads crates, then tests in the sandbox
scripts/nono-cargo.sh build --release
```

## Planned usage

Not implemented yet; this is the intended shape (see the design document):

```sh
ipsentry registry                                         # on a reachable host
ipsentry admin enroll-token create --ttl 1h               # on the registry host
ipsentry beacon enroll --token ips_enroll_… --name laptop # on each dynamic-IP host
ipsentry beacon                                           # checks in on a timer
ipsentry keeper                                           # next to the firewall
```

All roles are one binary, configured by `/etc/ipsentry/ipsentry.conf`.

## Branches

- `main`: stable; only receives merges from `dev`.
- `dev`: integration; feature branches merge here after they build and pass tests.
- `feature/<name>`, `fix/<name>`, `docs/<name>`: one change each, branched from `dev`.

## License

[AGPL-3.0-or-later](LICENSE). You may use, modify and run IPSentry, including as
a paid service, but if you offer a modified version over a network you must
make your changes available under the same license.

IPSentry is provided without warranty of any kind; see the license for details.
