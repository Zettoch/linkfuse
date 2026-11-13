# LinkFuse server

The LinkFuse server runs on your own Linux machine, for example a free Oracle Cloud A1 VM. The
PC sends its traffic to the server through an encrypted tunnel over UDP port 443. The tunnel can
use all of the PC's connections at once. The server sends the traffic on to the internet and
sends the answers back.

What it does and does not do:

- It accepts one PC only: the one whose key you set.
- It never answers a packet that does not come from that PC. Port scans see nothing.
- It carries IPv4 only.
- It runs as the user `linkfuse`, with only the rights to make its network device and to use
  port 443.

The server is tested in design for Ubuntu on Oracle Cloud A1 (arm64). Other Linux machines with
systemd, nftables and iptables should work too.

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
4. Put the LinkFuse source on the VM. For example with git (the repository is private, so use
   a GitHub token or an SSH key), or copy the folder with `scp`.
5. In the source folder, run:

   ```bash
   sudo bash scripts/server-install.sh
   ```

   The first run installs Rust and builds the server. This takes several minutes. At the end
   the script prints the server's public key.

The script also does this:

- creates the user `linkfuse` and the folder `/etc/linkfuse`;
- makes the server's key `/etc/linkfuse/server.key` (only the `linkfuse` user can read it) and
  the config `/etc/linkfuse/server.toml`;
- turns on IPv4 forwarding (`/etc/sysctl.d/90-linkfuse.conf`);
- writes the NAT and TCP MSS rules to `/etc/linkfuse/nftables.conf`. The service loads them
  when it starts and removes them when it stops. Only traffic from the tunnel is sent on, only
  to the internet interface, and only answers come back;
- opens UDP port 443 in iptables and lets tunnel traffic through, and saves the rules with
  `netfilter-persistent` (Oracle's Ubuntu images block everything but SSH);
- installs and enables the service `linkfuse-server`.

## Pair the PC

1. In LinkFuse on the PC, enter the server's address and the server's public key.
2. Copy the PC's public key from LinkFuse.
3. On the server, run:

   ```bash
   sudo linkfuse-server set-client <the PC's public key>
   sudo systemctl restart linkfuse-server
   ```

To see the server's public key again: `sudo linkfuse-server public-key`.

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

The firewall rules use port 443 and the device name `lf0`. If you change `listen` or
`tun_name`, change `PORT` or `TUN_NAME` in the script too and run it again.

Restart the service after a change: `sudo systemctl restart linkfuse-server`.

## Make a new key

```bash
sudo linkfuse-server init --force
sudo chown linkfuse:linkfuse /etc/linkfuse/server.key
sudo systemctl restart linkfuse-server
```

Then enter the new public key in LinkFuse on the PC.

## Update

Get the new source into the same folder (for example `git pull`), then run the script again:

```bash
sudo bash scripts/server-install.sh
```

It rebuilds and reinstalls the server and restarts it. The key and the config are kept.

If the VM's internet interface changes, run the script again too.

## Uninstall

```bash
sudo systemctl disable --now linkfuse-server
sudo rm /etc/systemd/system/linkfuse-server.service
sudo systemctl daemon-reload
sudo rm /usr/local/bin/linkfuse-server /etc/sysctl.d/90-linkfuse.conf
sudo sysctl -w net.ipv4.ip_forward=0
```

Remove the iptables rules. `<wan>` is the internet interface the script printed (for example
`enp0s6`):

```bash
sudo iptables -D INPUT -p udp --dport 443 -j ACCEPT
sudo iptables -D FORWARD -i lf0 -o <wan> -s 198.18.0.0/30 -j ACCEPT
sudo iptables -D FORWARD -i <wan> -o lf0 -d 198.18.0.0/30 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
sudo netfilter-persistent save
```

Delete the key and the config (this cannot be undone), and the user:

```bash
sudo rm -r /etc/linkfuse
sudo userdel linkfuse
```

Last, remove the UDP 443 rule from the Security List in the Oracle Cloud console.
