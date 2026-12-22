# Server smoke test in Docker

This test installs the LinkFuse server the way docs/server.md says, in Docker, and sends real
tunnel traffic through it. Use it before you set up a real server. It does not touch your PC's
network or your files: the containers talk only on their own Docker network, and no port is
published. A few things stay in Docker after a run; see "What stays after a run".

## Run it

You need Docker (Docker Desktop on Windows works) and git. From the source folder:

```bash
bash tests/docker/server-smoke/run.sh
```

On Windows, run it in Git Bash. It takes a few minutes the first time (it installs Rust and
builds the server), and less than two minutes after that. At the end it prints a PASS/FAIL line
for each check and the folder with the logs. The exit code is 0 when every check passed.

Options:

- `--package <tar.gz>` installs from a server package (made by `scripts/package-server.sh`, or a
  download) instead of building the source. It then also checks that no compiler and no Rust is
  needed, that a package for another processor changes nothing, that another user's folder, a
  folder inside one, and a folder that others can write are refused, and that a package unpacked with sudo works.
- `--fresh` deletes the cache volumes first, so the install really installs Rust.
- `--keep` leaves the containers running, to look inside.
- `--out <folder>` puts the logs and results there.

## What it does

Three containers on the Docker network `linkfuse-smoke` (203.0.113.0/24, a documentation
range, so the server treats it as the internet; MTU 9000, as on Oracle's network cards):

- `linkfuse-smoke-server`: Ubuntu 26.04 with systemd, like a fresh cloud VM. It has only
  systemd, sudo, curl and ca-certificates, so the install script installs the rest itself. The
  source is copied in as the user `ubuntu`, who runs `sudo bash scripts/server-install.sh`.
- `linkfuse-smoke-target`: the "internet". It echoes UDP and TCP on port 7, answers ping, and
  records every packet it sees. It also owns 10.0.0.1, 192.168.1.1, 169.254.169.254,
  172.16.0.1 and 100.64.0.1, and the server routes them to it, like a cloud VM that can reach
  its metadata service and private networks.
- `linkfuse-smoke-client`: runs `crates/linkfuse-server/examples/smoke_client.rs`, a small
  tunnel client. It does the same handshake as the PC and sends hand-made IPv4 packets.

Layer A, the install:

- the script's output, the files in `/etc/linkfuse` and their owners and modes;
- the service waits for the PC's key (exit 78, no restart loop);
- after `set-client` and a restart it runs as `linkfuse` with only CAP_NET_BIND_SERVICE, no
  new privileges, a seccomp filter and its own mount namespace;
- UDP 443 listens; the nftables table and the iptables rules exist; `lf0` has 10.66.0.1/30
  and MTU 1420; the route to 198.18.0.0/30 uses `lf0`;
- `systemd-analyze security` gives at most 2.0 (the score is in the results);
- the sysctl files hold only keys local to the container, before and after the install;
- `/proc/sys` is read-only except `net`, and `net.ipv4.ip_forward` starts at 0, as on a fresh
  VM; `net.ipv4.ping_group_range` starts at "1 0" (no group may use ping sockets);
- after the install, `net.ipv4.ping_group_range` is exactly the group `linkfuse`, set by
  `/etc/sysctl.d/10-linkfuse-ping.conf`;
- `systemctl stop` removes `lf0`, the nftables table and the iptables rules;
- a broken config, or one that others could change, gives exit 78 and no restart loop;
- a second run of the script updates in place, and keeps the sysctl files as they are;
- a third run, with a ping range that allows some groups but not `linkfuse` ("0 0"), leaves
  the range as it is, writes no ping file and says so;
- `buffers.sh`: the parts of the script that set the ping range and raise the socket buffer
  limits, against a fake `sysctl` in a temp folder (a container can't change the real limits). It
  raises low limits and keeps them, changes nothing on a second run, raises a lowered limit alone,
  leaves a limit that an administrator's file sets and takes it out of its own file, and goes on
  when a write is refused. It needs no Docker and no root (CI runs it too):
  `bash tests/docker/server-smoke/buffers.sh`;
- `package-checks.sh` (run by CI, not by `run.sh`): the parts of the script that read a program's
  processor from its header, and that find a folder or file other users can change, with made-up
  users. It needs no Docker and no root, but real Unix permissions (not Git Bash):
  `bash tests/docker/server-smoke/package-checks.sh`;
- after a restart of the container (a reboot), the service starts by itself, and
  systemd-sysctl sets `net.ipv4.ip_forward` and `net.ipv4.ping_group_range` again (Docker
  starts them at 0 and "1 0" at every start);
- the uninstall commands from docs/server.md leave nothing behind.

Before the server starts, the test adds the iptables rules of Oracle's Ubuntu images (reject
everything but SSH), so Layer B also shows that the script's own rules open the way.

Layer B, the tunnel:

1. the handshake works and a keep-alive comes back on the same path;
2. UDP to the target comes back through the server's NAT;
3. ping to the target comes back;
4. a packet with a source outside 198.18.0.0/30 gets nothing back and never reaches `lf0`;
5. packets to never-tunnelled addresses (metadata, private, loopback, multicast) get nothing
   back, never reach `lf0`, and the target sees none of them;
6. a second path (another client port) works, and `PathActive` moves the answers to it;
7. garbage, an init with a bad mac1 and an init from an unknown key get no answer, and the
   server keeps working;
8. after `systemctl restart`, the client does the handshake again and traffic flows (the gap is
   in the results);
9. the TCP MSS is clamped to 1380 in both directions;
10. after a `Hello` that offers measuring, a `MeasureRequest` for the target gets a result with
    a round-trip time (the server's ping socket works; the target sees the echoes), and one for
    a never-tunnelled address gets nothing, and the target sees no ping to it. This runs again
    after the reboot.

## What it cannot check

- The real internet: no WAN, no real NAT or packet loss between the PC and the server.
- ARM: Docker runs the amd64 image. Oracle's A1 VMs are arm64.
- Oracle's Security List (the cloud firewall), and Oracle's own image.
- The Windows app: the client is a test client, not LinkFuse. Phone tethering and real links
  are not used.
- Speed: there is no throughput test.
- The kernel is Docker's (on Windows, WSL2's), not Ubuntu's.

## What stays after a run

The run removes its containers, its network and its two images at the end. These stay:

- The cache volumes, so the next run is faster: `linkfuse-smoke-cargo`,
  `linkfuse-smoke-rustup`, `linkfuse-smoke-target` (the server's Rust and build), and
  `linkfuse-smoke-client-cargo`, `linkfuse-smoke-client-target` (the test client's build).
  Delete them with:

  ```bash
  docker volume rm linkfuse-smoke-cargo linkfuse-smoke-rustup linkfuse-smoke-target \
      linkfuse-smoke-client-cargo linkfuse-smoke-client-target
  ```

- The pulled images `ubuntu:26.04` and `rust:1.99.1-bookworm`, and Docker's build cache
  (`docker builder prune` deletes the cache).
- The logs folder (`--out`, or the temp folder that the run prints).
- Kernel modules that nftables, iptables and the TUN device load on demand (for example
  `nf_tables`, `nft_masq`, `tun`, `xt_conntrack`). They stay loaded in Docker's Linux VM
  until it restarts (on Windows: `wsl --shutdown`, or restart Docker Desktop's VM). On native
  Linux there is no such VM: they load into the host's own kernel and stay until it restarts.

The server container is privileged and shares that kernel with all containers (and, on
Windows, with all WSL distros). On native Linux, that kernel is the host's own. So it must not
change global kernel settings. Its image turns off every sysctl file (`kernel.sysrq`,
`kernel.pid_max`, `vm.max_map_count` and so on); only
settings that are local to the container's network stay (`net.ipv4.ip_forward`, the reverse
path filter). Its first program, `init.sh`, makes every folder in `/proc/sys` except `net`
read-only before systemd starts, so nothing in the container can write a global setting
(systemd itself raises `fs.nr_open` and `fs.file-max` when it can). The image also turns off
the units for binfmt, kernel modules and the clock. Check A16 reads a list of global settings
from a plain container before and after the run, and fails when one changed. It compares only
the keys on its list, and only within one run: a change made before the run (for example by
an older version of this test) stays until Docker's VM restarts, and A16 cannot see it.
