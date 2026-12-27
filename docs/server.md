# LinkFuse server

The LinkFuse server runs on your own Linux machine, for example a free Oracle Cloud A1 VM. The
PC sends its traffic to the server through an encrypted tunnel over UDP port 443. The tunnel
uses the PC's best connection and moves to another when it fails. The server sends the traffic
on to the internet and sends the answers back.

What it does and does not do:

- It accepts one PC only: the one whose key you set.
- It never answers a packet that does not come from that PC. Port scans see nothing.
- It carries IPv4 only.
- It sends the PC's traffic to the internet only. It never forwards it to local, private or
  special addresses, such as the cloud's metadata service (169.254.169.254) or the cloud's
  private networks.
- It runs as the user `linkfuse`, with only the right to use port 443. systemd makes its
  network device before it starts, so the server cannot change the network settings.
- When the PC asks, it measures its own round-trip time to a game server with ping, so
  LinkFuse can pick the faster route for the game. It takes at most 4 measurements a second, three
  pings each, and never to local, private or special addresses. Many game servers don't answer ping; then the
  PC sends the game direct. The ping follows the machine's own routes, which may differ from
  the tunnel's, as tunnel traffic only goes out of the internet interface.
- It sends small packets (160 bytes or less) and listed games' packets to the PC before bulk
  traffic. See [Traffic priority](#traffic-priority).

The server is tested live on Ubuntu 26.04 on Oracle Cloud A1 (arm64). Other Linux machines with
systemd, nftables and iptables should work too.

The tunnel can be slower than a very fast home line. What an A1 VM with 2 OCPUs can do:

- **Live**, it sent about 320 Mbit/s to the PC (version 0.8.2), the tunnel's own overhead included.
  That is about 300 Mbit/s of downloads, and it filled the home line of the test, so the VM was not
  the limit. In tests of version 0.7, uploads reached about 95 to 100 Mbit/s.
- **LinkFuse's own code** is far from its limit: on that VM, without a network, version 0.8.2 did
  1,949 Mbit/s down and 1,517 up.
- **The limit is Linux's own network work** for each packet, and the CPU, which is shared with other
  VMs. From the load at 320 Mbit/s we worked out about 490 to 540 Mbit/s. We have **not measured
  that live**.

The server reads and sends packets in batches, uses two threads, one for each direction (from the PC
and to the PC), and on arm64 uses the fast NEON code for the encryption. Under full load it can take
both cores of a 2-OCPU VM from other programs on it. With *All except listed*, list the apps or
sites of large downloads in LinkFuse: they go direct, at full speed.

A full upload and a full download **at the same time** can be too much for such a VM. Packets then wait
before the server reads them, and your ping rises. Live, with versions 0.8.2 and 0.9, a ping of 20 ms
went to 30 to 75 ms, and in one run to 136. With only one of the two it stayed at 20 ms.

## Other servers

- **Any Linux VPS** works if it has KVM (or another full virtual machine, so it can make a TUN
  device), a public IPv4 address, and UDP port 443 open in its provider's firewall. Some
  container-based VPS plans (OpenVZ, LXC) can't make a TUN device.
- **A Linux PC (with systemd) at another place** (a friend's or family's house) works too, if
  its internet provider gives it a public IPv4 address (not carrier-grade NAT: the router's WAN
  address must be the same as the address that sites see), and the router forwards UDP port
  443 to it.
- LinkFuse takes the server's address as an IPv4 address and port (`ip:port`), not a host
  name. If the server's public address changes (common on home lines), enter the new address
  in LinkFuse again.

## Install

1. Make the VM. In Oracle Cloud, pick an Ubuntu image and the shape VM.Standard.A1.Flex.
2. Open UDP port 443 in Oracle's Security List. You do this in the Oracle Cloud console; the
   script cannot do it:
   1. Open Networking, then Virtual cloud networks, then your VM's network.
   2. Open the subnet of the VM, then its Security List (usually "Default Security List").
   3. Choose Add Ingress Rules.
   4. Source CIDR: `0.0.0.0/0`. IP Protocol: UDP. Source port range: leave empty.
      Destination port range: `443`.
   5. Save.
3. Log in to the VM with SSH.
4. Install the server, from a download (A) or from the source (B). Either way, work in a
   folder that belongs to your own user and that no other user can write (your home folder is
   fine). The script runs as root, so it refuses files that others could change, also a folder
   of yours inside another user's folder. At the end it prints the server's public key.

   **A. From a download** (no Rust needed; Ubuntu 22.04 or newer). Take the package for the VM's
   processor from the [Releases](https://github.com/Zettoch/linkfuse/releases) page: `uname -m`
   says `aarch64` on ARM (Oracle's A1) and `x86_64` on Intel or AMD. For 0.9.2 on ARM:

   ```bash
   curl -fLO https://github.com/Zettoch/linkfuse/releases/download/v0.9.2/linkfuse-server-0.9.2-linux-aarch64.tar.gz
   curl -fLO https://github.com/Zettoch/linkfuse/releases/download/v0.9.2/SHA256SUMS
   sha256sum --ignore-missing -c SHA256SUMS &&
       tar -xzf linkfuse-server-0.9.2-linux-aarch64.tar.gz &&
       cd linkfuse-server-0.9.2-linux-aarch64 &&
       sudo bash server-install.sh
   ```

   `sha256sum` must say `OK`; otherwise the next steps don't run. To also check that GitHub built the file from this repository, run
   `gh attestation verify <file> --repo Zettoch/linkfuse` where the
   [GitHub CLI](https://cli.github.com) is installed. The script first checks a
   copy of the program that only root can change, and runs it once: a package for another
   processor (or an older system) stops with a message, and the server you have stays as it is.
   The arm64 package uses the fast NEON code of ChaCha20 (the encryption); the release build
   checks that.

   **B. From the source.** Put the LinkFuse source on the VM. No key or account is needed:

   ```bash
   git clone https://github.com/Zettoch/linkfuse
   ```

   Or copy the folder from your PC with `scp`. Don't put it under `/tmp`: Cargo reads settings
   from every folder above the source, and any user can add some there, so the script refuses it.
   In the source folder, run:

   ```bash
   sudo bash scripts/server-install.sh
   ```

   The first run installs Rust and builds the server. This takes several minutes.

   On an arm64 server the build uses the NEON code of ChaCha20 (the encryption), which is much
   faster than the plain code. The source turns this on in `.cargo/config.toml`, so run the
   script from the source folder and do not set `RUSTFLAGS`. To check that this code encrypts
   correctly on your server, run `~/.cargo/bin/cargo test -p linkfuse-wire aead_` in the
   source folder, as your own user (not with `sudo`). These tests compare the encryption with
   known answers. All of them must pass.

The script also does this:

- creates the user `linkfuse` and the folder `/etc/linkfuse`;
- makes the server's key `/etc/linkfuse/server.key` (only the `linkfuse` user can read it) and
  the config `/etc/linkfuse/server.toml`;
- turns on IPv4 forwarding (`/etc/sysctl.d/90-linkfuse.conf`). It warns when the iptables
  FORWARD chain does not stop other forwarded traffic;
- lets the group `linkfuse` use ping sockets (`net.ipv4.ping_group_range`), but only when no
  group may use them yet. Then it sets the range to that one group, in
  `/etc/sysctl.d/10-linkfuse-ping.conf`. On Ubuntu every group may already use them, so it
  writes nothing. A range that leaves the group out is kept as it is; the script says so, and
  the server can't measure for the PC until you add the group yourself: put a range that holds
  both, for example `net.ipv4.ping_group_range = 0 2147483647` (every group), in the sysctl file
  that sets it, and run `sudo sysctl --system`. The server's log says so too, once. The server
  also runs without it: if the machine refuses the setting, the script says so and goes on;
- raises the socket buffer limits `net.core.rmem_max` and `wmem_max` to 4 MiB when they are
  lower, in `/etc/sysctl.d/10-linkfuse-buffers.conf`. The server asks for 4 MiB buffers on its
  socket: with the kernel's default (about 208 KiB) a fast upload lost packets before the
  server could read them. A higher limit is kept. So is one that another sysctl file of yours
  sets, and one the machine doesn't let it change (in a container): when such a limit is lower,
  the script says so. A limit it raised before stays in its file, and a new run raises it again
  if it was lowered since. When another sysctl file of yours sets a limit, the script takes it
  out of its own file, so yours counts at the next start too, and removes its file when nothing
  is left in it. Put your own values in another file: when the script's file was changed by hand,
  the script leaves it as it is and says so. If the limits are lower, the server's log says so when it starts;
- writes the NAT, TCP MSS and filter rules to `/etc/linkfuse/nftables.conf`. Only traffic
  from the tunnel is sent on, only to the internet interface and never to local or private
  addresses, and only answers come back;
- writes `/etc/linkfuse/iptables.sh`, which opens UDP port 443 in iptables and lets tunnel
  traffic through (Oracle's Ubuntu images block everything but SSH). Nothing else in iptables
  is changed or saved;
- installs and enables the service `linkfuse-server`. When the service starts, it loads both
  rule sets and makes the tunnel device `lf0`. When it stops, it removes them again. The
  server reads `lf0` with offload when the kernel allows it: one read can then hold up to 256
  packets of one download. The server splits them and checks each packet on its own. The
  service sets that limit of 256 on `lf0` (`gso_max_segs`). If an older kernel can't, longer
  runs are dropped, and the log warns about it once a minute at most.

The script stops with an error when the config file uses other settings than the defaults
(see Settings).

If you turn on the `nftables` service later, it clears all nftables rules when it starts,
including the LinkFuse rules. Restart LinkFuse after it: `sudo systemctl restart
linkfuse-server`. The server itself still refuses local and private addresses.

## Pair the PC

1. In LinkFuse on the PC (*Settings → Tunnel*, or `linkfuse server pair`), enter the server's
   address and the server's public key.
2. Copy the PC's public key from LinkFuse.
3. On the server, run:

   ```bash
   sudo linkfuse-server set-client <the PC's public key>
   sudo systemctl restart linkfuse-server
   ```

To see the server's public key again: `sudo linkfuse-server public-key`.

Keep the server's public key private. It is not a secret, but only someone who knows it can
make the server do any work at all. Do not post it publicly. If it gets out, make a new key
(see below).

To check the server: `systemctl status linkfuse-server` and `journalctl -u linkfuse-server`.
The service does not start before the PC's key is set.

## Settings

`/etc/linkfuse/server.toml`:

| Setting | Default | Meaning |
|---|---|---|
| `listen` | `"0.0.0.0:443"` | The UDP address and port. IPv4 only. |
| `key_file` | `"/etc/linkfuse/server.key"` | The server's private key. |
| `client_key` | not set | The PC's public key. Set it with `set-client`. |
| `tun_name` | `"lf0"` | The tunnel's network device. |
| `tun_address` | `"10.66.0.1/30"` | The server's address on that device. |

The firewall rules and the service use port 443, the key file `/etc/linkfuse/server.key`,
the device `lf0` and the address `10.66.0.1/30`. Keep these defaults: the install script
refuses a config with other values. You may change the address part of `listen` (for
example to one of the VM's addresses), but not the port. To see the settings in effect:
`sudo linkfuse-server check-config`.

Only root may change the config file and its folder: it decides which PC may connect. The
server does not start when others could change them, or when either is a link.

Restart the service after a change: `sudo systemctl restart linkfuse-server`.

## Traffic priority

There is nothing to set on the server. The PC decides, with `priority` under `[tunnel]` in its
`linkfuse.toml` (on by default).

- **Order.** Small packets and listed games go to the PC before bulk traffic. A 0.7 PC doesn't
  say which packets are a game's, so for it only small packets go first.
- **Holding downloads.** With priority on, a PC of 0.8 or newer reports 10 times a second how much
  longer packets take on their way to it while a download comes. When that time rises by more than
  5 ms in two reports in a row, the server sends downloads on that line a little slower than the line
  can carry. The queue then waits in the server, where small packets can pass it, and not in the
  line, where they can't. From 0.9 a short burst may pass whole, as each picture of a video call is
  one: only what keeps waiting for 0.1 s is dropped.
- **Holding uploads.** The PC does the same with uploads when both are 0.9: the server then reports how
  much longer the PC's packets take.
- **Never too slow.** Neither goes below 2 Mbit/s, or below half the best speed of the last 10
  seconds if that is more. If slowing down doesn't help, or no report comes for a second, it stops
  holding for a while.

## Make a new key

```bash
sudo linkfuse-server init --force
sudo systemctl restart linkfuse-server
```

The new key file keeps the owner of the old one. Then enter the new public key in LinkFuse on
the PC. The old public key no longer works.

## Update

From a download: unpack the new package and run its script, as in [Install](#install) (A).
From the source: get the new source into the same folder (for example `git pull`), then run the
script again:

```bash
sudo bash scripts/server-install.sh
```

It reinstalls the server (from the source, it rebuilds it first) and restarts it. You can move
from the source to a package, or back, the same way. Check the version with
`linkfuse-server version` (0.8.1 and newer). The key and the config are kept, so you
don't pair the PC again.

**From 0.8 to 0.9.** Update the server first, then the PC. Versions 0.8 and 0.9 work together, so
nothing breaks in between. The server alone already stops calls and streams from losing packets
after a short delay. A low ping during a big upload, and the better bonding of downloads, start once
both are 0.9. There are no new settings in `server.toml`.

**From 0.9 to 0.9.2.** Update the server first, then the PC. They work together in between. The server's
part: a big download no longer keeps a long queue on a busy server, and two ways in which a paired PC with
a changed program could make the server work much harder are closed. 0.9.1 changed nothing on the server.

**From 0.8.2 to 0.8.3.** The server has no changes and needs no update.

**From 0.8.1 to 0.8.2.** Worth it if you use bonding: when a connection dies, bonded uploads now
stay in order. The install script also checks more, and may refuse a folder it took before (see
[Install](#install)). You can update the PC or the server first.

**From 0.8.0 to 0.8.1.** Only the way to install is new, and the command `linkfuse-server
version`. The server needs no update, but a package is the easier way from now on.

**From 0.7 to 0.8.** You can update the PC or the server first: each version works with the other
as 0.7 did. Bonding, *Send twice*, measuring a game's routes and traffic priority start once both
are 0.8. A 0.8 PC with a 0.7 server says "Update your server to use bonding and send twice." The
script also sets two things that 0.7 didn't have, the ping permission and the socket buffer
limits (see [Install](#install)), so run the script; a new program alone is not enough. There are
no new settings in `server.toml`.

If the VM's internet interface changes, run the script again too. It removes the iptables
rules for the old interface and writes them for the new one. If the script stops with an error
after that, the server's port stays closed until the script runs to its end: fix the cause and
run it again.

## Uninstall

Stopping the service removes its nftables and iptables rules and the device `lf0`.

```bash
sudo systemctl disable --now linkfuse-server
sudo rm /etc/systemd/system/linkfuse-server.service
sudo systemctl daemon-reload
sudo rm /usr/local/bin/linkfuse-server /etc/sysctl.d/90-linkfuse.conf
sudo rm -f /etc/sysctl.d/10-linkfuse-ping.conf /etc/sysctl.d/10-linkfuse-buffers.conf
```

The ping setting (`net.ipv4.ping_group_range`) and the buffer limits, if the script set them, go
back to the system's own at the next restart. Turn off IPv4 forwarding only if nothing else on
the machine needs it (for example Docker or another VPN):

```bash
sudo sysctl -w net.ipv4.ip_forward=0
```

Delete the key and the config (this cannot be undone), and the user:

```bash
sudo rm -r /etc/linkfuse
sudo userdel linkfuse
```

Last, remove the UDP 443 rule from the Security List in the Oracle Cloud console.
