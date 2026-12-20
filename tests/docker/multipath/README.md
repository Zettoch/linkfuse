# Multipath simulation in Docker

This test checks the release gates of LinkFuse 0.8 for bonding, send twice and priority, without
a VM and without real lines. Two Docker networks play two internet lines between a client and
the tunnel server, and `tc` shapes each line on both sides (rate, delay, loss). It is the
offline check before the live test with the real lines; it does not replace that test.

It does not touch your PC's network or your files: the containers talk only on their own Docker
networks, and no port is published. A few things stay in Docker after a run; see "What stays
after a run".

## Run it

You need Docker (Docker Desktop on Windows works). From the source folder:

```bash
bash tests/docker/multipath/run.sh [--rounds <n>] [--seconds <n>] [--only <case>] [--fresh] [--keep]
     [--out <folder>]
```

On Windows, run it in Git Bash. The first run builds the server and the client in release mode
(a few minutes). Then each round takes about 7 minutes; the default is 3 rounds. At the end it
prints a PASS, FAIL or INFO line for each check and the folder with the logs. 7 gated checks run
once and 7 in each round, so a full run gives 28 PASS. The exit code is 0
when every gated check passed, 1 when one failed, and 2 when the test could not run.

- `--rounds <n>` runs every check `n` times (default 3, at most 10). Every round is reported,
  not only the best.
- `--seconds <n>` is how long each download is measured (default 20, 5 to 60), after 2 seconds
  of warm-up that are not counted.
- `--only <case>` runs one case in each round: `B0`, `C1`, `U1`, `C4`, `C2`, `C6`, `C3` or `C5`
  (and `B0` when the case compares with it). The checks before the rounds always run.
- `--fresh` deletes the cache volumes first (`linkfuse-mpsim-cargo`, `linkfuse-mpsim-target`).
- `--keep` leaves the containers running, to look inside.
- `--out <folder>` puts the logs and results there.

The client has tests of its own (its options, the plan, the echo stream, and a handshake and a
bonded download against the real server core on loopback). A plain `cargo test` does not run
the tests of examples; run them with:

```bash
cargo test -p linkfuse-server --examples
```

## What it does

Three containers, on three Docker networks:

- `linkfuse-mpsim-server`: the release `linkfuse-server` on the TUN device `lf0`, set up as the
  install script does (the user `linkfuse`, `/etc/linkfuse`, the device, NAT and the MSS
  clamp). The container has `NET_ADMIN` for that setup and for `tc`; the server itself runs as
  `linkfuse` with no capability at all (`setpriv`), and listens on UDP 443.
- `linkfuse-mpsim-client`: `crates/linkfuse-server/examples/sim_client.rs` on the TUN device
  `lfsim` (198.18.0.1), with one UDP socket per line. It does what the PC's tunnel client does
  for 0.8: the handshake, `PathActive`, keep-alives, `Hello`, the path plan, the download
  reports, the path scheduler for uploads and the reorder buffer for downloads, built from
  `linkfuse-wire` alone. iperf3 and the echo stream run here and go through `lfsim`.
- `linkfuse-mpsim-target`: the "internet" (198.51.100.20): `iperf3 -s`, and a UDP echo on
  port 7.

Line A (`linkfuse-mpsim-a`, 10.231.1.0/24) is the home line and the active path; line B
(`linkfuse-mpsim-b`, 10.231.2.0/24) is the second line. The server's internet side is
`linkfuse-mpsim-wan` (198.51.100.0/24). Each line is shaped on the client's side (uploads) and
on the server's side (downloads), with the same values:

- the rate: `tbf` at the root. Its bucket holds one packet, so it also splits the server's
  batched sends (UDP GSO) into single datagrams, which `netem` then handles one by one, as a
  real line does;
- the delay and the loss: `netem` under it. The delay is half the round trip each way; the loss
  is per direction;
- the queue: `netem`'s limit, set to the one-way delay plus 100 ms at the line's rate, in
  1,500-byte packets (175 packets at 20 Mbit/s and 5 ms, 200 at 20 Mbit/s and 20 ms, 50 at
  5 Mbit/s and 20 ms). netem's default of 1,000 packets would be 600 ms at 20 Mbit/s, far
  more than a real line buffers.

In C6, line B is a phone on mobile data with a daily cap. Its delay goes up and down all the time,
without a queue. `init.sh vary` gives `netem` a new delay every 100 ms: 15 ms each way plus 0 to
15 ms. The values are 120 in a row, measured on a real phone (higher ones are cut to 15 ms).
`netem`'s own jitter is random for each packet, so the lowest delay of 100 ms would hardly change.
And it would let packets pass each other. Here `netem` also has a rate (1 Gbit/s, far above the
line's), and then it keeps packets in order when the delay falls. Measured on this line: none of
49,997 UDP packets was out of order, and 38 % of the reports about the idle phone rose by more
than 5 ms (32 % on the real one). The queue has room for the extra 15 ms (650 packets).

A transfer without a result (iperf3 failed) is shown as `none` and fails its gate. C1, C2, C6 and U1
also show how often and how long line B was left out of bonding.

Each measurement starts a fresh server and a fresh client, so nothing carries over from the one
before. Downloads are one TCP stream (C6: also four): `iperf3 --reverse`, measured for
`--seconds` after 2 seconds of warm-up. The echo stream is game-like: 64 UDP packets a second of 100 to 200
bytes, each answered by the target; a packet counts as lost when its answer never comes (so a
loss either way counts).

Checks before the rounds:

- **S1** the server runs as `linkfuse`, with no capability (`CapEff`, `CapBnd` all zero).
- **S0** `sim_client self-test`: the handshake, the server's answer to `Hello` (all of 0.8's
  features), and a keep-alive answer on both lines, stamped by the server (priority on).

Each round (lines: A 20 Mbit/s and 10 ms round trip; B 20 Mbit/s and 40 ms):

The 10 and 40 ms are round trips on purpose. Bonding leaves a line out when its lowest round
trip of the last 10 seconds is more than twice the best one plus 20 ms. Line B is exactly at
that limit, so C1 also shows that a queue on it does not put it out. With 10 and 40 ms each way
(20 and 80 ms round trip), the rule would always leave line B out, and C1 could not pass.

- **B0** (gate) line A alone: one TCP download of at least 17 Mbit/s, priority on, no bonding.
  C2 and C4 compare with it. If it gives no result at all, the test ends with exit code 2: there
  is nothing to compare with.
- **C1** (gate, goal 1) bonding on, A + B: one TCP download of at least 32 Mbit/s.
- **U1** (recorded) the same for one TCP upload.
- **C4** (gate, goal 5) bonding off, A + B: the download keeps at least 95 % of B0's speed, and
  line B carries less than 1 % of the bytes (keep-alives only).
- **C2** (gate, goal 1) bonding on, line B at 5 Mbit/s: the download is at least B0's (bonding
  never makes a download slower than the best line).
- **C6** (gate) bonding on, line B a phone with 60 Mbit/s and 30 ms that takes only overflow (see
  above): four TCP downloads of at least 40 Mbit/s in all. One TCP download is recorded next to it.
  With a delay limit on the phone (the server had one there until 2026-12-20) the four ran at 60 to
  63 Mbit/s, without it at 65 to 68. So the gate finds a phone that hardly helps, not a small loss.
- **C3** (gate, goal 2) send twice for the echo stream, 5 % loss each way on line A: the
  stream loses less than 0.1 % of its packets over 30 seconds (1,920 packets: one lost packet
  passes, two fail). Its median round trip (p50) is at most 12 ms: line A's 10 ms plus 2. Every
  recorded run gave 10.3 or 10.4 ms, so the margin is five times what the tunnel and the containers add,
  and leaves room for a busy PC. A stream that waited for line B one way would show about 25 ms,
  both ways 40. Only p50 has a gate: about one packet in ten loses its copy on line A and does
  wait for line B (p95 is about 25 ms). The same stream without send twice is recorded next to it.
- **C5** (recorded) line A alone, priority on and then off: the echo stream's round-trip time
  idle, and during a full download (p50, p95, p99), and that download's speed. The gate for
  priority (goal 4) is the live test on the real line.

## How to read the numbers

- With every byte of overhead (the tunnel's 32 bytes, UDP, IP and Ethernet headers), one TCP
  stream gets at most about 92 % of a line's rate: 18.4 Mbit/s of 20, 36.9 of 20 + 20.
- The kernel is Docker's (on Windows, WSL2's), and the CPU is shared with whatever else runs.
  Numbers differ by a few percent from run to run: that is why each check runs several times.
- C5's stream has packets of 100 to 200 bytes. With the tunnel's rule, those over 160 bytes count
  as bulk and don't go first, so its p95 is worse than a real ping's.
- C5's "off" rise is the line's own queue filling up (about 100 ms here, by the queue limit
  above). With priority on, the server holds the download just under the line's speed while
  the delay rises.

## What it cannot check

- The Windows app: the client is `sim_client`, which follows the PC's code
  (`crates/linkfuse-tun/src/tunnel/`) but is not it. Links, the counting of caps, failover between
  sessions, rekeys (a run lasts at most 110 seconds), games, app lists and DNS are left out.
- Real lines: their delay varies (here only in C6), their queues differ, and loss comes in bursts.
- ARM: Docker runs amd64. The server's systemd unit and its hardening (the smoke test checks
  those).

## What stays after a run

The run removes its containers, its networks and its image at the end. These stay:

- The cache volumes, so the next run is faster: `linkfuse-mpsim-cargo` and
  `linkfuse-mpsim-target`. Delete them with `--fresh`, or:

  ```bash
  docker volume rm linkfuse-mpsim-cargo linkfuse-mpsim-target
  ```

- The pulled images `debian:bookworm-slim` and `rust:1.99.1-bookworm`, and Docker's build cache
  (`docker builder prune` deletes the cache).
- The logs folder (`--out`, or the temp folder that the run prints).
- Kernel modules that `tc`, nftables and the TUN devices load on demand (for example
  `sch_netem`, `sch_tbf`, `nf_tables`, `nft_masq`, `tun`). They stay loaded in Docker's Linux
  VM until it restarts (on Windows: `wsl --shutdown`, or restart Docker Desktop's VM).

No container is privileged. The client and server containers have `NET_ADMIN` in their own
network namespaces only, and the TUN device; `tc` changes only their own interfaces.
