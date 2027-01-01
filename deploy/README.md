# scrip deployment

## NixOS

The repo is a flake with a NixOS module. Add the input and enable the service:

```nix
inputs.scrip.url = "github:AcidDemon/scrip";
```

```nix
imports = [ scrip.nixosModules.default ];
services.scrip = {
  enable = true;
  openFirewall = true; # intake port
  settings.base_url = "https://paste.example.com";
};
```

`settings` is the scrip.toml content; every key is optional. The module ships
the same hardened unit as `scrip.service` below, and
`services.scrip.nftables.enable = true` installs the anti-abuse ruleset plus
the boot-time ban export. Everything below is for non-Nix hosts.

## Debian

Download the `.deb` from the GitHub releases page, then:

```bash
apt install ./scrip_*.deb
$EDITOR /etc/scrip/scrip.toml   # set base_url
systemctl start scrip-firewall scrip
```

The package installs the units, nftables ruleset, and scrip user; everything
below is the manual equivalent.

## Manual installation

Install the binary:
```bash
install -m 755 target/release/scrip /usr/bin/
```

Create the scrip user (systemd's `StateDirectory=scrip` in the unit creates
and owns `/var/lib/scrip` for you, no manual `mkdir`/`chown` needed):
```bash
useradd -r -d /var/lib/scrip -s /usr/sbin/nologin scrip
mkdir -p /etc/scrip
```

Install the systemd units and the nftables ruleset:
```bash
install -m 644 scrip.service scrip-firewall.service /etc/systemd/system/
install -D -m 644 nftables-scrip.conf /etc/nftables.d/scrip.conf
systemctl daemon-reload
systemctl enable scrip-firewall scrip
```

`scrip-firewall` loads the base ruleset and then the ban export on every boot,
before scrip starts. It runs as root: `nft` needs `CAP_NET_ADMIN`, and the
export reads the database at `db_path`. Each export replaces the contents of
`scrip_bans4` and `scrip_bans6`, so a reload resyncs them. Reloading the base
ruleset deletes and recreates the table, so the export has to run after it.
Timed auto-bans carry a kernel timeout
and expire on their own. This ruleset is scrip-scoped only; a default-drop
base firewall or cloud security group remains the operator's job.

scrip pulls the firewall unit in with `Wants=`, not `Requires=`: if the nft
layer fails to load, scrip still starts and enforces bans and rate limits
in-process. Check
`systemctl status scrip-firewall` after boot if you rely on it.

## Running in a container

The root `Containerfile` builds a static musl executable in Alpine, then
copies it into `scratch`. The runtime has no shell, package manager, shared
libraries, or separate frontend files. It runs as UID/GID `65532:65532` and
stores state in `/var/lib/scrip`. The release tarballs still target glibc;
do not copy those executables into `scratch`.

Build from the repository root with either engine:

```sh
podman build --format oci -f Containerfile -t localhost/scrip:dev .
# Or:
docker build -f Containerfile -t localhost/scrip:dev .
```

The build uses `Cargo.lock`, strips symbols, and rejects executables that
need a dynamic loader or shared libraries. `.dockerignore` admits only
compilation inputs. Update the pinned builder when Rust or musl receives
security fixes; bundled SQLite and Rust dependencies also need rebuilds.

The release workflow publishes native `linux/amd64` and `linux/arm64` images
to `ghcr.io/aciddemon/scrip` under the Git tag, such as `v0.1.0`. After a
release has published its image, use that version instead of
`localhost/scrip:dev` below. `latest` follows stable releases only; pin a
version or digest for deployments that must not change unexpectedly.

On Linux, with a reverse proxy running on the host:

```sh
cp deploy/scrip.toml.example scrip.toml
chmod 644 scrip.toml
$EDITOR scrip.toml # Set base_url to the public HTTPS URL.

podman run -d --name scrip \
  --network=host \
  --read-only \
  --cap-drop=ALL \
  --security-opt=no-new-privileges \
  --ulimit core=0 \
  --stop-timeout=45 \
  -v scrip-data:/var/lib/scrip \
  -v "$PWD/scrip.toml:/etc/scrip/scrip.toml:ro,Z" \
  localhost/scrip:dev
```

Replace `podman` with `docker` to run the same image with Docker. `:Z` labels
the config mount for private SELinux access; use `:z` when sharing that file
with other containers. The image contains no site-specific configuration. The mounted
TOML file controls HTTP binding and all other settings; command-line
overrides remain available after `run`.

The named volume is initialized for the image's non-root user. A bind mount is
not: the directory has to belong to container UID 65532 before the first
start, or scrip exits with `unable to open database file`. Rootless Podman
maps that UID into your subuid range, so chown it from inside that mapping:

```sh
mkdir -p ./data
podman unshare chown 65532:65532 ./data
```

Under rootful Docker it is a plain `sudo chown 65532:65532 ./data`. Mount the
directory, not just `scrip.db`: SQLite also needs its WAL and SHM files. Keep this volume across
upgrades. Back up through SQLite using external tools, or stop the container
before copying the whole volume; do not copy a live database file alone.

Host networking preserves the existing loopback proxy setup but removes
network isolation. A proxy in the same network namespace, such as a Podman
pod, can also connect over loopback. A separate proxy on a bridge network
connects from its bridge address, which is not trusted by default: scrip
ignores its `X-Forwarded-For`, so readers share the proxy's limits and bans.
Give the proxy a fixed address on that network and add it to the default list,
for example `trusted_proxies = ["127.0.0.0/8", "::1/128", "10.89.0.2/32"]`.
List that one address rather than the whole bridge subnet, because any
container in a listed network can name its own client address. Plain port
publishing also requires `listen_http = ["0.0.0.0:8080"]`; verify that the
chosen TCP forwarding mode preserves client source IPs. Do not expose a
bridged proxy deployment until the proxy's address is in `trusted_proxies`.

TLS and nftables stay outside the application container. Application bans
and rate limits still work without nftables; no `NET_ADMIN` capability is
needed. Set host firewall rules and runtime resource limits for your load.

Logs, health checks, and administrative commands need no container shell:

```sh
podman logs scrip
curl -fsS http://127.0.0.1:8080/healthz
podman exec scrip /scrip ban list
podman stop --time 45 scrip
```

`/healthz` checks HTTP liveness, not database writes. Allow 45 seconds when
stopping so active requests can drain and SQLite can checkpoint its WAL.
The shared smoke check exercises the actual image, including uploads,
frontend assets, persistent storage, and shutdown:

```sh
CONTAINER_ENGINE=podman scripts/container-smoke.sh localhost/scrip:dev
# Or:
CONTAINER_ENGINE=docker scripts/container-smoke.sh localhost/scrip:dev
```

## Configuration

Default config at `/etc/scrip/scrip.toml`:
```toml
base_url = "https://paste.example.com"
db_path = "/var/lib/scrip/scrip.db"
listen_http = ["127.0.0.1:8080"]
```

Adjust `base_url` for your site. Auto-bans are enabled by default. These
settings control them; the root README has the full configuration reference:

```toml
autoban_threshold = 20        # rate refusals in the window that earn a ban
autoban_window_secs = 60
autoban_minutes = 30          # doubles per repeat (autoban_factor), capped
autoban_max_minutes = 1440    # at one day; strikes reset after
autoban_forget_days = 7       # a quiet week; 0 keeps them forever
max_pastes_per_source = 100   # live pastes per /32 (v4) or /64 (v6)
```

Auto-bans appear in `scrip ban list` with reason `auto: rate abuse`.
`scrip ban rm` lifts one early. Users behind the same NAT share a /32 and can
reach these limits together; adjust the settings for your users.

`max_pastes_per_source` also sets how many sources it takes to fill the store:
`quota_bytes / (max_pastes_per_source × max_paste_bytes)`, which is 21 IPv4
addresses or 3 IPv6 /48s with the defaults. A full store refuses uploads until
those pastes are half of `retention_days` old, 15 days by default. If that is
too few sources for your site, lower
`max_pastes_per_source` or `max_paste_bytes`, or raise `quota_bytes`.
`scrip ban add --purge <cidr>` removes a source's pastes in one step.

## Reverse proxy

Run scrip on loopback behind a reverse proxy (nginx, Caddy, etc.) that handles TLS.
Append `X-Forwarded-For` to requests so scrip sees client IPs for rate limiting.
scrip believes that header only from the networks in `trusted_proxies`, by
default `["127.0.0.0/8", "::1/128"]`. With more than one proxy of yours in a
row, list the address of each: scrip walks the header from the right, passes
over every listed hop that is not loopback, and takes the first address that
is loopback or that it does not trust as the client. List only proxies you
run. Anyone inside a listed network can put any client address they like in
the header.

Every proxy you list, but for the one exception at the end of this section,
must write the address its own connection came from, either by appending it to
`X-Forwarded-For` (nginx `$proxy_add_x_forwarded_for`) or by replacing the
header with it. A proxy that passes a client's header on unchanged lets that
client choose its address.
scrip never bans a listed proxy automatically, so a proxy that sends no usable
header does not take the site down, but it is still capped like a single
source.

A loopback entry means that something on the host reached the proxy, and
scrip cannot tell a second proxy from a relay that writes no header. So a
loopback entry always ends the walk. Clients that come in through sslh,
stunnel, a Tor onion service or an SSH tunnel all count as one loopback
source, as they did before `trusted_proxies` existed. To tell them apart, the
relay has to keep the source address, with sslh `--transparent` or the PROXY
protocol towards the proxy. The same goes for relays in front of scrip's own
TCP port, see [PROXY protocol on the TCP port](#proxy-protocol-on-the-tcp-port).
If you run two proxies of your own on one host,
let the inner one pass the header on without adding an entry, or let the two
talk over an address that is not loopback and list that address. The inner
proxy of the first way is the one listed proxy that writes no entry: it is
listed through loopback and passes on what the outer proxy wrote. In both
cases, nothing but the outer proxy may reach the inner one, and nothing else
may connect from the listed address. A relay that does would let its clients
choose their address again.

## PROXY protocol on the TCP port

Behind HAProxy, an nginx `stream` block or a cloud load balancer, every TCP
paste comes from the proxy's address, so all users share one rate limit, one
paste cap and one ban. With the PROXY protocol, the proxy writes the
client's address in a short header at the start of each connection. Say the
proxy runs on 10.89.0.2 and scrip on 10.89.0.5, with the HTTP proxy on
scrip's own host. Turn the option on and add the TCP proxy to the list:

```toml
tcp_proxy_protocol = true
trusted_proxies = ["127.0.0.0/8", "::1/128", "10.89.0.2/32"]
```

HAProxy, on the server line of the backend:

```
server scrip 10.89.0.5:9999 send-proxy-v2
```

nginx:

```nginx
stream {
    server {
        listen 9999;
        proxy_pass 10.89.0.5:9999;
        proxy_protocol on;
    }
}
```

With the option on, every address in `trusted_proxies` is believed about who
the client is. List only the proxy. The list is the same one the HTTP side
uses for `X-Forwarded-For`, so while the HTTP proxy connects over loopback,
loopback stays listed for the TCP port too, and a plain `nc localhost 9999`
on the host is closed for want of a header.

Turn the option on only when everything that can reach the TCP port from a
listed address writes the header. sslh, stunnel, a Tor onion service or an
SSH tunnel that hands connections to the port without one lets each of its
clients write a header of its own: the client then chooses the address it is
counted as, and whose network gets banned. With the default list, that is
anything on the host. scrip cannot tell such a relay from the proxy. This is
the TCP side of [the relay case on the HTTP side](#reverse-proxy); here the
relay has to write the header itself, or the option stays off.

What scrip does with the option on:

- A connection from a listed address has to start with a version 1 or
  version 2 header. A connection that sends none, a malformed one or one that is too
  long is closed without a reply, and a warning is logged at most once in ten
  seconds. The header has 5 seconds to arrive, or `idle_timeout_secs` if that
  is shorter.
- The address in the header is the source for the ban, the connection cap,
  the rate limit, the paste cap and the log line. It is checked like any
  other source: no automatic ban covers a network that holds a listed proxy,
  and a loopback address in the header counts as loopback.
- A version 2 `LOCAL` header, which a proxy sends for its own health checks, a
  version 1 `UNKNOWN` line, and any family but TCP over IPv4 or IPv6 leave
  the proxy as the source.
- The header is not part of the paste and does not count against
  `max_paste_bytes`. The total deadline still counts from the connect.
- A connection from an address that is not listed is read as before. A
  header it sends becomes the first line of its paste.

## Logging

scrip logs to stdout, captured by journald under systemd or by the container
runtime. The `log_pastes` knob (`"url"` default, `"full"`,
`"off"`) controls whether created paste URLs and author IPs are logged.
IP-attributed logs are personal data: bound retention with `MaxRetentionSec=`
in a drop-in under `/etc/systemd/journald.conf.d/`.

## Management

Run as root, ban changes also reload the firewall:
```bash
sudo scrip rm https://paste.example.com/SLUG
sudo scrip ban list
sudo scrip ban rm 203.0.113.9
```

Health check:
```bash
curl -sf http://127.0.0.1:8080/healthz
```

## Operations

Back up through SQLite, not `cp`: committed data lives in `scrip.db-wal` until
a checkpoint, and copying the files one at a time catches them at different
instants, so a plain file copy of a live database can be torn.

```bash
install -d -m 700 /var/backups/scrip
umask 077
sqlite3 /var/lib/scrip/scrip.db "VACUUM INTO '/var/backups/scrip/$(date +%F-%H%M).db'"
```

`VACUUM INTO` refuses to overwrite an existing file. The filename includes the
time so you can make multiple backups per day. Pastes written without
`encrypt_at_rest` remain plaintext in the backup; `umask` and mode `700`
restrict access to it.

Restore: stop scrip, put the backup at `/var/lib/scrip/scrip.db`, delete any
leftover `scrip.db-wal` and `scrip.db-shm`, `chown scrip:scrip`, start again.

Upgrade:
```bash
systemctl stop scrip
install -d -m 700 /var/backups/scrip
(umask 077; sqlite3 /var/lib/scrip/scrip.db \
  "VACUUM INTO '/var/backups/scrip/$(date +%F-%H%M).db'")
apt install ./scrip_*.deb
systemctl restart scrip-firewall
systemctl start scrip
systemctl status scrip-firewall scrip
```
