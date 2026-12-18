# tint

**T**unnel **IN** **T**unnel — a Linux WireGuard-in-WireGuard TUI & CLI client written in Go.

`tint` lets you run one WireGuard tunnel strictly **inside** another: for example, staying connected to a privacy VPN like **Mullvad** for all internet traffic while nesting a second WireGuard tunnel to your **home server or VPS** so you can reach private LAN hosts and internal DNS (`*.internal`) without exposing your home IP to your local network or your real IP to your home server.

```text
Internet         →  tint-out  (Mullvad endpoint)
192.168.2.0/24   →  tint-in  →  inside tint-out  →  Home Server endpoint
*.internal DNS   →  192.168.2.1 via tint-in  (all other DNS via tint-out)

Local network / ISP sees ONLY encrypted WireGuard UDP → Mullvad endpoint
```

---

## Features

- **Interactive TUI (`tint`)**: A clean stack dashboard with traffic routing summary, per-tunnel cards with handshake freshness and rx/tx throughput charts once connected, a step-by-step connect sequence with the plan's warnings pinned above it, a guided 4-step setup wizard with `.conf` file browser and inspection, a dry-run routing/nftables viewer, host diagnostics, and a scrollable activity log. It says "Connected" only when both tunnels have a fresh handshake.
- **Scriptable CLI (`tint up` / `down` / `status` / `check`)**: Drop into scripts or systemd units with `--dry-run` and `--json` support.
- **Zero `wg` / `wg-quick` dependency**: Talks directly to the Linux kernel WireGuard and netlink subsystems (`wgctrl` + `netlink`) as a single binary.
- **Works with unmodified `.conf` files**: Point directly at configs exported from Mullvad, UniFi, OPNsense, PiVPN, etc., and optionally import `0600` copies into `~/.config/tint/confs/`.
- **Strict inner anti-leak (always on)**: `FwMark`-chained policy routing with a `blackhole` hard stop plus an isolated `nftables` rule guarantees `tint-in` can **never** fall back to your ISP if `tint-out` drops.
- **No silent IPv6 (or IPv4) bypass**: If the outer config is a full tunnel for only one address family, the other family is made `unreachable` while the stack is up instead of leaving in the clear via your ISP, and the plan says so.
- **Optional full Kill-Switch**: Blocks all non-tunnel egress on physical interfaces, including traffic forwarded for containers and VMs (with an optional Local LAN exemption). IPv6 neighbour discovery and DHCP are always allowed so the link itself keeps working.
- **Automatic inner MTU clamping**: Automatically clamps `tint-in` to `outer_mtu - 80` (e.g. `1420 → 1340`) so double WireGuard encapsulation never causes silent TCP stalls or fragmentation.
- **Leak-free staged bring-up & Split DNS**: Resolves the inner endpoint hostname *through* the outer tunnel's DNS server, and configures `systemd-resolved` per-link routing domains (`~.` on `tint-out`, `~internal` / `~home.arpa` on `tint-in`).
- **Atomic rollback**: Any failure mid-setup, including a tunnel that never completes its handshake, rolls back created interfaces, routing rules, `nftables`, DNS, and sysctls. `tint up` only reports success once both tunnels have handshaken.
- **Honest teardown**: `tint down` reports every step that failed and keeps its state so it can be retried; `--force` finds leftovers by WireGuard fwmark and removes only rules and routes that `tint` itself created.

---

## Requirements

- **Linux** with the kernel `wireguard` module
- **`nft`** (`nftables`) — used for strict `rp_filter=1` conntrack mark restoration, inner anti-leak, and optional kill-switch
- **`resolvectl`** (`systemd-resolved`) — used for per-link split DNS
- **Go 1.26+** to build from source
- **Root / `CAP_NET_ADMIN`** (`sudo`) when connecting or disconnecting tunnels *(unprivileged `tint` works for creating/editing stacks, dry-run previews, and host checks)*

> `wireguard-tools` (`wg` / `wg-quick`) is **not** required.

---

## Installation

### Quick install

```bash
curl -fsSL https://raw.githubusercontent.com/haydenkz/tint/main/install.sh | sh
```

*(Downloads a prebuilt Linux binary if a release is available, or builds from source with Go and installs to `/usr/local/bin/tint`. Use `INSTALL_DIR=~/.local/bin` to install without `sudo`.)*

### Install with Go

```bash
go install github.com/haydenkz/tint/cmd/tint@latest
```

### Build from source

```bash
git clone https://github.com/haydenkz/tint.git
cd tint
./install.sh
```

---

## Quick Start (TUI)

Run `tint` (or `sudo tint` to connect/disconnect and see live transfer stats):

```bash
sudo tint
```

1. Press **`n`** to open the 4-step stack wizard:
   - **1. Outer**: Name your stack (e.g. `mullvad-home`) and select your outer WireGuard `.conf` (press `Ctrl+B` to browse).
   - **2. Inner**: Select your inner WireGuard `.conf` (home server / VPS). Optionally toggle importing `0600` copies into `~/.config/tint/confs/`.
   - **3. Routing & DNS**:
     - Set **Inner AllowedIPs** to your private LAN subnet(s) (e.g. `192.168.2.0/24`) for split-tunnel mode, or keep `0.0.0.0/0` for full double-hop.
     - Set **Inner DNS** (e.g. `192.168.2.1`) and **Split-DNS domains** (e.g. `internal` → matches `unifi.internal`, `app.internal`, etc.).
     - Toggle **Kill-Switch** and **Allow Local LAN**.
   - **4. Review**: Inspect pre-flight validation (MTU auto-clamp, overlap warnings) and press **`Enter`** to save.
2. Highlight your stack and press **`Enter`** (or **`c`**) to connect.
3. Quitting the TUI (**`q`**) leaves your kernel tunnels running. Re-open `sudo tint` anytime to monitor or disconnect, or run `sudo tint down`.

### TUI Keybindings

| Key | Action |
| :--- | :--- |
| `↑` / `↓` or `j` / `k` | Select stack |
| `Enter` / `c` | Connect (or prompt to disconnect) |
| `n` | New stack wizard |
| `e` | Edit selected stack |
| `d` | Delete selected stack |
| `p` | Inspect full routing plan & `nftables` ruleset |
| `x` | Run host prerequisite checks |
| `l` | Activity log (full scrollback) |
| `?` | Help and keybindings |
| `esc` | Close a view, cancel a connect, or dismiss a failed connect |
| `q` | Quit TUI *(tunnels stay up; refused while an operation runs, `ctrl+c` cancels connect or forces exit on second press)* |

Without root the TUI is read-only: it shows saved stacks, plans and checks, and tells you to run `sudo tint` to connect.

---

## CLI Usage

Every action is also available non-interactively:

```bash
# Verify kernel WireGuard, nft, resolvectl, sysctls, and competing VPN DNS
tint check

# Preview exact ip rules, MTU clamping, and nftables without changing anything
tint up --outer mullvad.conf --inner home.conf \
  --inner-allowed-ips 192.168.2.0/24 \
  --inner-dns 192.168.2.1 \
  --inner-dns-domains internal \
  --kill-switch \
  --dry-run

# Connect using a saved stack profile (~/.config/tint/stacks/mullvad-home.toml).
# Waits for both handshakes (profile's handshake_timeout, or --timeout 20s); if
# either tunnel never handshakes, everything is rolled back and the exit code is non-zero.
sudo tint up mullvad-home

# Configure without verifying handshakes (prints CONFIGURED, not UP)
sudo tint up mullvad-home --no-wait

# Or connect ad-hoc directly from two .conf files
sudo tint up \
  --outer /path/to/mullvad.conf \
  --inner /path/to/home.conf \
  --inner-allowed-ips 192.168.2.0/24 \
  --inner-dns 192.168.2.1 \
  --inner-dns-domains internal \
  --kill-switch

# Check status (human-readable or JSON)
sudo tint status
sudo tint status --json

# Disconnect. If any step fails, the error lists it, state is kept, and the command can be retried.
sudo tint down

# Also sweep leftovers when state is missing: WireGuard interfaces carrying tint's
# fwmarks (any name), tint-owned policy rules and routes, and the nftables table
sudo tint down --force
```

---

## Stack Profile Format

Profiles are stored as TOML under `~/.config/tint/stacks/<name>.toml` (or `/etc/tint/stacks/<name>.toml`). When saved under `sudo`, files are created as `0600` owned by `$SUDO_USER`; writes are atomic and `tint` refuses to follow symbolic links inside its config directory. Deleting a profile also removes the `.conf` copies that were imported for it (never your original files).

See [examples/mullvad-home.toml](examples/mullvad-home.toml):

```toml
[stack]
name = "mullvad-home"
kill_switch = true
allow_local_lan = true
handshake_timeout = "10s"

[outer]
config = "/home/you/.config/tint/confs/mullvad.conf"
interface = "tint-out"

[inner]
config = "/home/you/.config/tint/confs/home-lan.conf"
interface = "tint-in"
allowed_ips = ["192.168.2.0/24"]
dns = ["192.168.2.1"]
dns_domains = ["internal"]
persistent_keepalive = 25
```

---

## How It Works

### 1. `FwMark`-Chained Policy Routing (`ip rule`, IPv4 & IPv6)

| Priority | Selector | Action | Purpose |
| :--- | :--- | :--- | :--- |
| `10100` | `fwmark 0x00746901` | `lookup main` | `tint-out` encrypted UDP leaves via physical NIC to Mullvad |
| `10200` | `fwmark 0x00746902` | `lookup 51910` | `tint-in` encrypted UDP is forced into `tint-out` |
| `10210` | `fwmark 0x00746902` | `blackhole` | Hard stop: drops `tint-in` packets if `tint-out` has no route |
| `10250` | `to <outer DNS server>` | `lookup 51910` | The outer config's resolver stays reachable through `tint-out`, even when the inner tunnel carries the default route |
| `10300` | `from all` | `lookup 51920 suppress_prefixlength 0` | Specific inner LAN subnets go to `tint-in` |
| `10400` | `from all` | `lookup main suppress_prefixlength 0` | *(If `allow_local_lan = true`)* Local Wi-Fi/router stays reachable |
| `10450` | `from all` | `lookup 51920` | Catches default route if inner uses `0.0.0.0/0` (double-hop) |
| `10500` | `from all` | `lookup 51910` | General internet traffic goes to `tint-out` |
| `10510` | `from all` | `unreachable` | *(Only for an address family the outer tunnel does not carry)* Blocks that family instead of letting it leave via the physical NIC |

Every rule and route `tint` installs is tagged `proto 116`, so cleanup never touches rules created by anything else.

### 2. Isolated `nftables` Table (`inet tintvpn`)

`tint` manages its own isolated `nftables` table (never modifying existing firewall tables) loaded atomically via `nft -f -` and removed cleanly on `down`:
- Restores `ct mark` → `meta mark` in `prerouting` (`mangle` priority) so encrypted replies for both tunnels pass strict `net.ipv4.conf.all.rp_filter = 1` checks.
- Enforces `meta mark 0x00746902 oifname != "tint-out" counter drop` so `tint-in` can never bypass `tint-out`.
- When `kill_switch = true`, drops all non-tunnel outbound traffic on physical interfaces except `tint-out`'s resolved endpoint IP:port (plus RFC1918/link-local ranges if `allow_local_lan = true`). IPv6 neighbour discovery, MLD reports and DHCP client traffic are always allowed, since without them the link cannot reach the endpoint at all.
- When `kill_switch = true`, a `forward` chain applies the same policy to traffic routed for containers and VMs: it may leave through the tunnels (or to private ranges if `allow_local_lan = true`) and nothing else. With `allow_local_lan = false` this also blocks container-to-container traffic on hosts that load `br_netfilter` (Docker does).

### 3. Staged Bring-Up

1. Resolve outer endpoint via system DNS before changing routes.
2. Bring up `tint-out`, outer routing rules, `nftables`, and outer DNS.
3. Resolve inner endpoint hostname **directly through `tint-out`'s DNS server** (zero ISP DNS leak of your home domain).
4. Bring up `tint-in` (with auto-clamped MTU), inner routing rules, and split DNS.
5. Wait for a handshake on both tunnels. If either does not arrive in time, undo steps 1-4 and report which tunnel failed; the stack is recorded as up only after this succeeds (skip with `--no-wait`).

---

## Testing

```bash
# Unit tests (non-root)
go test -v -race ./...

# End-to-end suite: real kernel WireGuard-in-WireGuard, policy routing and nftables in
# throwaway network namespaces, with zero impact on host networking. No root needed:
go test -c -tags=integration -o /tmp/tint-e2e.test ./test/integration/
unshare -Urnm sh -c 'mount -t tmpfs tmpfs /run && mkdir -p /run/netns && /tmp/tint-e2e.test -test.v'

# ...or as root
sudo go test -tags=integration -v ./test/integration/...

# Root-only unit tests (netlink rules, nftables, rollback, profile-store symlink attacks)
# skip themselves without privileges; run them the same way inside a user namespace:
go test -c -o /tmp/tint-netops.test ./internal/netops && unshare -Urn /tmp/tint-netops.test -test.v
```

The end-to-end suite builds a client, a "VPN provider" and a "home server" namespace and checks that:

- the home LAN is reachable only through the nested tunnel (the provider refuses to forward anything else), and `down` leaves no rule, route, link, nftables table or state behind;
- no inner WireGuard packet reaches the wire when the outer tunnel is deleted underneath it, with both guards and with the routing guard alone;
- IPv6 does not leave in the clear when the outer config is IPv4-only, with the kill-switch on or off;
- the kill-switch still lets the outer tunnel connect over an IPv6 endpoint;
- in double-hop mode the outer resolver stays on the outer tunnel and local-LAN hosts stay directly reachable;
- a dead endpoint makes `up` fail and roll back completely;
- `down --force` cleans up custom-named interfaces without a state file and spares foreign rules;
- a stack started by an older `tint` (untagged rules) is still torn down completely.

---

## Troubleshooting

- **Local `.internal` hostnames work with `resolvectl query` but fail in the browser**: Disable **DNS-over-HTTPS (Secure DNS)** in your browser so it uses `systemd-resolved` instead of querying a public DoH resolver for private domains.
- **Competing VPN DNS (e.g. Tailscale)**: Run `tint check`. If another VPN interface claims global DNS (`~.`), `systemd-resolved` may send default queries to both links until the other VPN's DNS is paused or disconnected.
- **Stale interfaces or rules after an abrupt shutdown**: Run `sudo tint down --force`.
- **Upgrading while a stack is up**: A newer `tint` can take down a stack started by an older one; `tint down` also removes the untagged rules older versions installed.
- **`tint up` fails with "handshake timed out"**: The named tunnel got no reply from its endpoint, so nothing was left configured. Check the endpoint address and port, the keys on both sides, and for the inner tunnel that the home server is reachable *from the outer VPN's exit*. Slow links may need `--timeout 30s` or a larger `handshake_timeout`.
- **IPv6 sites stop working while connected**: Your outer config only carries IPv4 (`AllowedIPs = 0.0.0.0/0`), so `tint` blocks IPv6 instead of leaking it. Add `::/0` to the outer `AllowedIPs` if your provider supports IPv6.
- **DNS still goes to your router**: The outer `.conf` has no `DNS =` line, so `tint` leaves the system resolver alone (the plan warns about this). Add the provider's resolver to the outer config.
- **Containers or VMs lose connectivity with the kill-switch on**: Forwarded traffic is only allowed through the tunnels; enable `allow_local_lan` if they need to reach each other or the local network.
- **Home server IP changed (DDNS) or switched networks**: `tint` resolves peer endpoints once at `up` time and pins them into WireGuard and the `nftables` kill-switch (there is no background daemon). Run `sudo tint down && sudo tint up <stack>` to re-resolve.
