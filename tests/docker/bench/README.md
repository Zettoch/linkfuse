# Tunnel server benchmark

A throughput test of the LinkFuse tunnel server core, without a VM and without a network. It
runs the server and a client on loopback inside one Docker container, and prints how many
packets and Mbit/s the server handles in each direction. Use it to compare one version of the
server with another: run it before a change and after it, on the same PC.

It is not a pass/fail test and it does not run in CI (CI machines are too uneven). The live
test on the real server is the gate.

## Run it

You need Docker (Docker Desktop on Windows works). From the source folder:

```bash
bash tests/docker/bench/run.sh [--seconds <n>] [--hello none|plain|priority] [--fresh]
```

On Windows, run it in Git Bash. The first run builds in release mode and takes a few minutes;
later runs take about 40 seconds (three runs of 10 seconds each, plus a short build check).

- `--seconds <n>` is how long each run measures (default 10, at most 600). Each run also has a
  1 second warm-up that is not counted.
- `--hello none|plain|priority` is what the client says after the handshake (default `none`).
  `none` is a 0.7 PC. `plain` is a 0.8 PC with traffic priority off, `priority` one with it
  on: then the server counts each download against the path's delay limit. The client sends
  no reports, so there is no limit; this shows only its cost. Compare `plain` and `priority`
  with the same build.
- `--fresh` deletes the cache volumes first (`linkfuse-bench-cargo`, `linkfuse-bench-target`).

The exit code is 0 when all three runs worked, 1 when one failed, and 2 when the benchmark
could not run (no Docker, Docker itself failed, it did not build, or it refused its options).

The benchmark has a few tests of its own (its options, the handshake). A plain `cargo test`
does not run the tests of examples; run them with:

```bash
cargo test -p linkfuse-server --examples
```

## What you see

```text
--- direction down
down: 729.2 Mbit/s, 64190 packets/s
--- direction up
up: 3673.6 Mbit/s, 323378 packets/s
--- direction both
down: 456.3 Mbit/s, 40171 packets/s
up: 913.4 Mbit/s, 80407 packets/s
```

Lines that start with `bench:` go to stderr. They show the rate at the sending end, so you can
see where packets were lost.

## What it does

`crates/linkfuse-server/examples/bench.rs` runs `linkfuse_server::run_threads` on two
threads, one per direction (each with a current-thread runtime, like the daemon), with an
in-memory packet device, and a client on loopback that does the same handshake as the PC.
Every inner packet is 1,420 bytes, the biggest the tunnel carries.

- **down** (from the internet to the PC): the device makes packets as fast as the server takes
  them. The server seals and sends them. The client counts what arrives, and opens one in 256
  to check that they are real.
- **up** (from the PC to the internet): three client threads seal and send packets as fast as
  they can. The device counts what the server writes to it.
- **both**: the two at the same time.

Counting is always at the receiving end, because UDP on loopback drops what the receiver
cannot take.

## How to read the numbers

- Only compare runs on the same PC, with the same Docker settings, and with little else
  running. Numbers differ by 5 to 10 percent from run to run.
- The server runs on two threads, so a PC with fewer cores than the client threads and the
  server need gives lower numbers.
- On loopback, sending a packet also does the receiving side's work in the sender's thread.
  So `down` is slower than `up` here. This is true of the test, not necessarily of a real
  network card.
- If the client sends about as many packets as the server wrote (the `bench: up:` line), the
  client is the limit, and a faster server will not show. Raise `SENDERS` in `bench.rs`.
- The kernel is Docker's (on Windows, WSL2's), the CPU is the PC's, and the TUN device is
  replaced by memory. So the system calls on the TUN device cost nothing here. The test
  measures the server's own work: the sockets, the encryption and the loop.
- It does not measure the Windows app, real links, or the network.

## What stays after a run

The container is removed at the end. The two cache volumes stay, so the next run is faster
(delete them with `--fresh` or `docker volume rm linkfuse-bench-cargo linkfuse-bench-target`),
and so does the pulled image `rust:1.99.1-bookworm`.
