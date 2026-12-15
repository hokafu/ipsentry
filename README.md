# IPSentry

```text
       _.---._
     ()/ o o \()       ___ ____  ____             _
       \  w  /        |_ _|  _ \/ ___|  ___ _ __ | |_ _ __ _   _
      .-`---`-.        | || |_) \___ \ / _ \ '_ \| __| '__| | | |
     /  (\ /)  \       | ||  __/ ___) |  __/ | | | |_| |  | |_| |
    |    | |    |     |___|_|   |____/ \___|_| |_|\__|_|   \__, |
    |           |                                          |___/
     \         /
  ____`._____.`____    remote firewall updater
 /     burrow      \

 +--------+ check-in +----------+  poll  +--------+    +-----------+
 | beacon | -------> | registry | <----- | keeper | -> |  plugins  |
 | host Y |  signed  | records  |        | near X |    | nftables  |
 |        |          | expires  |        |        |    | cloud/DNS |
 +--------+          +----------+        +--------+    +-----------+
A remote firewall updater: hosts with changing IPs check in, and firewalls
anywhere update themselves. The mascot is a prairie dog, the sentry at the
burrow entrance.

- **Beacon** runs on a host with a dynamic IP and checks in on a timer and when
  its IP changes. Check-ins are signed.
- **Registry** records the address each check-in actually came from, never one
  the beacon claims, and expires entries when check-ins stop.
- **Keeper** polls the registry and passes changes to its **plugins**
  (nftables, cloud firewalls, DNS), which update the rules.

They can run on one box or on separate ones.

**Status:** early development. The wire format and the registry's check-in
handling exist; networking, the beacon and the keeper are not written yet.

See [docs/design.md](docs/design.md) for the design and threat model.

## Building

Requires a recent stable Rust toolchain and a C compiler.

    cargo test --workspace

To compile with no network access and only `target/` writable, using nono:

    scripts/nono-cargo.sh test --workspace

## Branches

- `main`: stable; only receives merges from `dev`.
- `dev`: integration; feature branches merge here after they build and pass tests.
- `feature/<name>`, `fix/<name>`: one change each, branched from `dev`.

## License

[AGPL-3.0-or-later](LICENSE). You may use, modify and run IPSentry, including as
a paid service, but if you offer a modified version over a network you must
make your changes available under the same license.
