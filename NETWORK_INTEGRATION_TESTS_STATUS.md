# BoringTun Network Integration Tests - Status

_Updated 2026-12-07 (issue #2). The previous version of this file, dated
December 2025, said these tests could not execute. That is no longer true;
see [Status](#status)._

## The tests

`boringtun/src/device/integration_tests/mod.rs` holds nine `#[ignore]`d tests.
Each creates a real TUN device (`utun100+`), configures it with `ip`, and talks
WireGuard to a peer running in a Docker container (`vkrasnov/wireguard-test`,
WireGuard plus an nginx that answers with the peer's public key).

| Test | What it checks |
|---|---|
| `test_wireguard_get` / `test_wireguard_set` | UAPI socket get/set |
| `test_wg_start_ipv4` / `_non_connected` | IPv4 tunnel, connected and unconnected UDP sockets |
| `test_wg_start_ipv6` | IPv6 traffic over an IPv4 endpoint |
| `test_wg_start_ipv6_endpoint` / `_not_connected` | IPv6 endpoint (Linux only) |
| `test_wg_concurrent` / `test_wg_concurrent_v6` | concurrent peers, IPv4 and IPv6 |

The whole module is compiled out on macOS (`cfg(not(target_os = "macos"))`).

## Status

**All nine run and pass in CI** on GitHub's `ubuntu-latest` runner, in the
`integration-tests` job of `.github/workflows/on-push.yaml`. Measured on the
PR #5 merge commit `740ade2` (job 142027155528): `9 passed; 0 failed`, 41 s for
the whole module. Nothing hangs. That runner provides everything the tests need
(root, `/dev/net/tun`, a Docker daemon and an IPv6-capable kernel) with no
Docker-in-Docker or network-namespace setup.

Since #2, that job names the `device` feature explicitly and **fails unless all
nine tests report `ok`**. Before, it ran a bare `cargo test -- --ignored` and
compiled the suite only because `boringtun-cli` turns `device` on for the
workspace, so a change there would have left a green job that ran zero tests.

## Requirements to run them yourself

1. Linux, as root (TUN creation, `ip addr`/`ip route`, `/var/run/wireguard`).
2. `/dev/net/tun` and the `ip` command (`iproute2`).
3. A running Docker daemon, able to pull `vkrasnov/wireguard-test`.
4. **A kernel with IPv6, for the peer tests.** Since #11 the device itself
   starts IPv4-only when IPv6 sockets are unavailable (see
   `boringtun/src/device/dual_stack.rs`). Measured on 2026-12-07 in a sandbox
   with TUN, Docker and no IPv6: `test_wireguard_get` and `test_wireguard_set`
   pass there, while before #11 all nine failed at device creation with
   `Address family not supported by protocol` (os error 97). The other seven
   still need IPv6. The IPv6 ones need it directly. The IPv4 ones start peer
   containers that set IPv6 sysctls, and when a peer cannot start they fail
   slowly rather than promptly: `Peer::connect` makes 5 attempts before it
   panics, each bounded only by the kernel's SYN timeout (about 2 minutes at
   the default `tcp_syn_retries` of 6), so roughly 10 minutes per test.

```bash
sudo cargo test -p boringtun --features device --lib device::integration_tests -- --ignored
```

## `Dockerfile.test` / `run-tests.sh`

These remain a coverage harness. `run-tests.sh` runs the network suite with
`|| echo`, so failures there are reported as a warning, not a failure. To run
the network tests inside that image it must be started `--privileged` with
`/dev/net/tun`, on an IPv6-capable host, and it then starts its own `dockerd`
for the peer containers. The CI job above is the authoritative run.
