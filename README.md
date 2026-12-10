# sniffer

A small packet-logging pipeline written in Zig. One binary, two modes:

- **client**: runs `tcpdump` on all interfaces and streams the output to the server.
- **server**: receives the stream, stores it per client per day, and analyzes it in a web UI.

```
 router / PC / VM                         analysis box
┌───────────────────┐   HTTP POST      ┌──────────────────────────┐
│ sniffer client    │  /ingest (1/sec) │ sniffer server           │
│  └─ tcpdump -i any├─────────────────▶│  ├─ logs/packets_*.log   │
└───────────────────┘                  │  ├─ live stats (memory)  │
                                       │  └─ web UI  /?t=TOKEN    │
                                       └──────────────────────────┘
```

Multiple clients can feed one server. Each is labelled with `--name`.

> Only capture traffic on networks you own or have permission to monitor.

## Requirements

| | Client | Server |
|---|---|---|
| `tcpdump` | yes | no |
| root | yes (to capture) | no |
| Zig | build time only | build time only |

Targets: Linux (x86_64, ARM, MIPS routers such as FreshTomato), macOS, BSD. The code is written for **Zig 0.14**; other versions may need small changes because the standard library changes often.

## Build

```sh
zig build-exe sniffer.zig -O ReleaseSmall -target <target>
```

| Device | Target |
|---|---|
| Linux PC/server | `x86_64-linux-musl` |
| Raspberry Pi / ARM64 | `aarch64-linux-musl` |
| ARM router (32-bit) | `arm-linux-musleabi` |
| MIPS router | `mipsel-linux-musl` |
| Mac (Apple silicon) | `aarch64-macos` |
| Mac (Intel) | `x86_64-macos` |

On a router, check the CPU with `uname -m` and pick the matching target.

## Quick start

1. Start the server (it prints the URL and a random token if you don't give one):

   ```sh
   ./sniffer server --bind 0.0.0.0 --port 8080 --token SECRET --dir ./logs
   ```

2. Start a client as root on the device you want to sniff:

   ```sh
   ./sniffer client --host 192.168.1.50 --port 8080 --token SECRET --name router
   ```

3. Open `http://192.168.1.50:8080/?t=SECRET` in a browser.

## Command line

```
sniffer server [options]
sniffer client --host IP --token STR [options]
sniffer help | -h | --help
```

### Server options

| Option | Default | Description |
|---|---|---|
| `--bind IP` | `127.0.0.1` | Address to listen on. Use `0.0.0.0` or your LAN IP so remote clients can connect. |
| `--port N` | `8080` | Port for the web UI and ingest. |
| `--token STR` | random | Shared secret. Printed at startup if generated. |
| `--dir PATH` | `./logs` | Where log files are written. Created if missing. |

### Client options

| Option | Default | Description |
|---|---|---|
| `--host IP` | `127.0.0.1` | Server address. |
| `--port N` | `8080` | Server port. |
| `--token STR` | none (required) | Must match the server's token. |
| `--name NAME` | `client` | Label for this client. Letters, digits, `-`, `_`; max 32 characters. |
| `--iface NAME` | `any` | Interface to capture. `any` means all interfaces. |
| `--filter EXPR` | none | Extra tcpdump filter, combined with the built-in one using `and`. |
| `--tcpdump PATH` | `tcpdump` | Path to the tcpdump binary. |

Examples:

```sh
# one interface, only DNS
./sniffer client --host 192.168.1.50 --token SECRET --iface br0 --filter "port 53"

# one device only
./sniffer client --host 192.168.1.50 --token SECRET --filter "host 192.168.1.23"
```

## What the client captures

The client runs:

```
tcpdump -i <iface> -n -l -e -tttt 'not port 22 and not port <server-port> [and (<filter>)]'
```

- `-n` no DNS lookups, `-l` line-buffered, `-e` shows the interface on each line, `-tttt` full date and time.
- SSH (22) and the server port are always excluded. Without this the client would capture its own uploads and loop forever. It also means other traffic on those ports is not logged.
- With `any`, a packet crossing the router appears once per interface it touches, so counts and log size roughly double for routed traffic.
- Uploads happen once per second. If the server is unreachable, the client buffers up to 4 MB and retries every second. Beyond that the backlog is dropped.
- If `tcpdump` exits, the client restarts it after 3 seconds.

## What the server does

### Logs

Raw lines are appended to:

```
<dir>/packets_YYYY-MM-DD_<name>.log
```

One file per client per day, using the server's clock (UTC unless `TZ` is set). Files are never deleted automatically; watch your disk space. Example line:

```
2026-12-08 14:03:21.123456 br0  In  ... ethertype IPv4 (0x0800), length 76: 192.168.1.50.51234 > 142.250.1.1.443: Flags [P.], ...
```

### Analysis

Kept in memory and shown in the web UI:

- total packets and bytes
- packets per interface
- packets per protocol (TCP, UDP, ICMP, ICMP6, ARP, other)
- top 10 source IPs, destination IPs, and destination ports (as `TCP/443`)
- connected clients with packet counts and time since last upload
- the latest 200 lines (the UI shows 40)

The analysis parses tcpdump's text output on a best effort basis. Lines it can't parse still land in the log and the packet total, but may be missing from the breakdowns. Each table is capped at 5000 unique keys to bound memory, and at most 100 clients are tracked.

Stats reset when the server restarts. The log files stay.

### Web UI and HTTP API

All requests need `?t=TOKEN`.

| Request | Description |
|---|---|
| `GET /` | Web UI (refreshes every 3 seconds). |
| `GET /api/stats` | JSON: totals, top tables, clients, recent lines. |
| `GET /api/files` | JSON: list of log files with sizes. |
| `GET /log/NAME` | Last 64 KB of a log file. |
| `GET /log/NAME?full=1` | The whole file. |
| `POST /ingest?host=NAME` | Body is raw tcpdump lines (max 8 MB). Used by clients. |

## Running at boot

### FreshTomato

1. Enable SSH under **Administration → Admin Access**.
2. Copy the binary to a USB drive, for example `/mnt/usb/sniffer`, and `chmod +x` it.
3. Make sure `tcpdump` exists (`which tcpdump`). Many builds include it; otherwise use a build that does or install it with Entware.
4. Add this under **Administration → Scripts → Init**:

   ```sh
   (while [ ! -x /mnt/usb/sniffer ]; do sleep 5; done
    /mnt/usb/sniffer client --host 192.168.1.50 --token SECRET --name router) &
   ```

5. If packets seem to be missing, disable hardware acceleration (Cut-Through Forwarding / flow offload) in the Advanced settings, since accelerated flows can bypass the capture.

### Linux (systemd)

`/etc/systemd/system/sniffer-server.service`:

```ini
[Unit]
Description=sniffer server
After=network.target

[Service]
ExecStart=/usr/local/bin/sniffer server --bind 0.0.0.0 --token SECRET --dir /var/log/sniffer
Restart=always

[Install]
WantedBy=multi-user.target
```

For a client, use the same unit with `ExecStart=/usr/local/bin/sniffer client --host SERVER_IP --token SECRET --name myhost` (it runs as root by default).

```sh
sudo systemctl enable --now sniffer-server
```

## Security

- The token travels in the URL over **plain HTTP**. Anyone who can see the network can read it, along with all the captured data. Use only on a network you trust, or put the server behind a VPN or an HTTPS reverse proxy.
- Don't expose the server to the internet. Binding to the LAN IP instead of `0.0.0.0` helps.
- Captured traffic can contain sensitive data (DNS names, unencrypted content). Protect the log directory.
- The default bind is `127.0.0.1` on purpose, so nothing is exposed until you choose to.

## Troubleshooting

| Problem | Fix |
|---|---|
| `401 Unauthorized` | Add `?t=TOKEN` to the URL; check client and server tokens match. |
| Client says `cannot start tcpdump` | Install tcpdump, or pass `--tcpdump /full/path`. Run the client as root. |
| Client runs but no data on the server | Check `--host`/`--port`, the server's `--bind`, and firewalls. The client retries every second silently. |
| `error: MissingValue` / `UnknownOption` | Every option needs a value, for example `--port 8080`. Run `sniffer help`. |
| `-i any` not supported (some BSDs) | Use a specific interface with `--iface`, one client per interface using different `--name`s. |
| Counts look wrong or tables empty | Send a few sample log lines to adjust the parser; tcpdump output varies by version. |
| Build errors | The code targets Zig 0.14. Newer or older versions may need small API changes. |

## Limitations

- Stats are in memory only; logs are plain text and not rotated or compressed.
- Log dates follow the server's clock. Make sure clocks are synced (NTP) if you compare clients.
- No HTTPS, no per-client tokens, no user accounts.
- Not tested on Windows (needs `tcpdump`).
