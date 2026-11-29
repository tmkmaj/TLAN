<div align="center">

**English** · [简体中文](README_ZH.md)

<br />

<img src="assets/readme/hero-banner-en.png" alt="TLAN — Self-Hosted Private Virtual Mesh LAN & Managed Port Mapping" width="100%" />

# TLAN: Private Virtual Mesh LAN & Managed Port Mapping

### One self-hosted suite for encrypted multiplayer LAN gaming, automatic P2P / TLS relay failover, and process-aware FRP port exposure.

**Deploy your own control node in 60 seconds. Connect peers with zero router configuration.**

[![Release](https://img.shields.io/badge/Release-v1.4.0-2563EB?style=flat-square&logo=github)](https://github.com/tmkmaj/TLAN/releases)
[![Platform](https://img.shields.io/badge/Platform-Linux%20Server%20%7C%20Windows%20Client-0EA5E9?style=flat-square)](#quick-start-linux-server)
[![Go Version](https://img.shields.io/badge/Go-1.23.1%2B-00ADD8?style=flat-square&logo=go&logoColor=white)](go.mod)
[![Tunnel](https://img.shields.io/badge/Tunnel-WireGuard%20%2B%20Wintun-10B981?style=flat-square)](#how-tlan-works)
[![Port Mapping](https://img.shields.io/badge/Port%20Mapping-Managed%20FRP-8B5CF6?style=flat-square)](#interface-showcase)
[![License](https://img.shields.io/badge/License-MIT-F4C430?style=flat-square)](LICENSE)

[What is TLAN?](#what-is-tlan) · [Interface Showcase](#interface-showcase) · [How TLAN Works](#how-tlan-works) · [Quick Start (Server)](#quick-start-linux-server) · [Windows Client](#windows-desktop-client) · [Versioning Gate](#versioning--compatibility-gate) · [FAQ](#faq)

<code>git clone https://github.com/tmkmaj/TLAN.git && cd TLAN && sudo bash install.sh</code>

</div>

<br />

> [!IMPORTANT]
> Download official pre-built installers and server bundles from [tmkmaj/TLAN Releases](https://github.com/tmkmaj/TLAN/releases).
> TLAN enforces a strict **`Major.Minor` version compatibility gate** (`client Major.Minor == server Major.Minor`) during enrollment and active sessions to guarantee wire-protocol and FRP lease compatibility.

---

## What is TLAN?

**TLAN** is a self-hosted private virtual LAN (mesh VPN) and managed port-mapping platform built for **multiplayer gaming (`Minecraft`, `Terraria`, `Palworld`, Steam LAN co-op)**, **remote developer collaboration**, and **private homelab/NAS service sharing**.

Unlike public SaaS virtual LAN tools with shared overcrowded relays or complex command-line VPN setups, TLAN pairs a **turnkey Linux server** (control plane, UDP STUN, TLS ciphertext relay, web admin console, and managed FRPS) with a **native Windows desktop client** (Wintun virtual adapter, live RTT telemetry chart, process-picker port mapping, and built-in admin panel).

<table>
<tbody>
<tr>
<td width="50%" valign="top">
<h3>Private WireGuard + Wintun Mesh</h3>
<p>Constructs an end-to-end encrypted Layer-3 virtual network (default <code>10.240.0.0/24</code>) with automatic virtual IPv4 assignment, instant peer discovery, and one-click IP copy for game lobbies.</p>
</td>
<td width="50%" valign="top">
<h3>P2P First + Zero-Drop TLS Relay</h3>
<p>Continuously probes NAT mappings via UDP STUN (<code>:3478</code>) to establish the lowest-latency direct UDP tunnel, and automatically fails over to encrypted TLS TCP relay (<code>:8443</code>) behind symmetric NATs or strict firewalls.</p>
</td>
</tr>
<tr>
<td width="50%" valign="top">
<h3>Process-Aware Port Mapping (FRP)</h3>
<p>Select any local listening process (such as <code>javaw.exe</code> or <code>TerrariaServer.exe</code>) directly inside the client UI and publish TCP/UDP ports through your server with device-bound leases and admin-enforced port ranges.</p>
</td>
<td width="50%" valign="top">
<h3>Desktop &amp; Web Admin Consoles</h3>
<p>Unlock the in-app <strong>Admin Panel</strong> with your <code>admin_token</code> or visit <code>https://&lt;host&gt;:8444/admin</code> to rename, disconnect, kick, or ban devices, adjust allowed FRP port ranges, and monitor live relay sessions.</p>
</td>
</tr>
<tr>
<td width="50%" valign="top">
<h3>Native Bilingual &amp; Dual-Theme UI</h3>
<p>Instant live toggle between <strong>English / 简体中文 / Follow System</strong> and <strong>Light / Dark / System</strong> themes, plus server IP privacy masking, system tray residency, single-instance activation, and redacted diagnostic export.</p>
</td>
<td width="50%" valign="top">
<h3>One-Command Linux Deployment</h3>
<p><code>install.sh</code> validates OS &amp; <code>systemd</code>, installs missing packages, provisions Caddy HTTPS termination, hardens file permissions (<code>0600</code>), configures <code>ufw</code> / <code>firewalld</code>, and exposes Prometheus <code>/metrics</code>.</p>
</td>
</tr>
</tbody>
</table>

---

## Interface Showcase

### 1. Virtual LAN & Real-Time Link Quality (`Virtual LAN` Tab)

The main workspace displays your assigned virtual IPv4 (`10.240.0.2`), real-time upload/download throughput, online peers with connection path (`Direct P2P` vs `TLS Relay`) and individual RTT latency, plus a continuous STUN UDP link-quality waveform chart.

<div align="center">
  <img src="assets/readme/ui-vlan-en.png" alt="TLAN Virtual LAN and Server Link Quality View" width="100%" />
</div>

<br />

### 2. Process-Aware Built-in Port Mapping (`Port Mapping` Tab)

Expose local game servers or internal services to friends outside the mesh without touching router UPnP or writing `.toml` files. Pick a running local process or enter `Local IP : Local Port -> Remote Port`, and TLAN automatically negotiates a device-bound FRP lease within the server's permitted port range (`60000–61000`).

<div align="center">
  <img src="assets/readme/ui-frp-en.png" alt="TLAN Built-in FRP Port Mapping View" width="100%" />
</div>

<br />

### 3. Integrated Network & Member Administration (`Admin Panel` Tab)

When signing in with the server's **`Admin Token`**, the client unlocks the **Admin Panel** tab in the top navigation bar. Administrators can inspect server & relay health, rename the virtual network, update the allowed FRP port range (`60000–61000`), switch server display mode (`IP Address` vs `Alias`), and manage member devices (`Rename`, `Disconnect`, `Kick`, `Ban`, `Unban`).

<div align="center">
  <img src="assets/readme/ui-admin-en.png" alt="TLAN Built-in Admin Panel View" width="100%" />
</div>

<br />

### 4. Dual-Role Enrollment & Live Appearance Switching (`Sign In` View)

Sign in with a regular **`Join Code`** as a network member or with an **`Admin Token`** to enable administrative controls. Customize your display username before or after joining, override the STUN endpoint if needed, and switch languages (`English` / `中文`) or themes (`Light` / `Dark`) in place.

<div align="center">
  <img src="assets/readme/ui-signin-en.png" alt="TLAN Sign In and Enrollment View" width="100%" />
</div>

---

## How TLAN Works

TLAN separates authenticated control signaling, encrypted peer traffic, and managed port exposure into three coordinated planes:

<div align="center">
  <img src="assets/readme/arch-flow-en.png" alt="TLAN Architecture Flow: Control Plane, Dual-Path Mesh, and Managed FRP" width="100%" />
</div>

1. **Control & Version Gate Plane (`HTTPS :8443` / `:8444`)**:
   - Caddy terminates TLS and proxies control traffic to `tlan-server` (`127.0.0.1:8080`) and web admin requests to `127.0.0.1:8081`.
   - Every request carries `X-Client-Version` and every response returns `X-Server-Version`. Enrollment (`/api/v1/enroll`) and session refresh enforce `client Major.Minor == server Major.Minor`.
   - Devices register their local X25519 WireGuard public keys; private keys never leave the client device.
2. **Smart Dual-Path Data Plane (`UDP :3478` + `TLS Relay :8443`)**:
   - Clients discover their public UDP candidates via the built-in STUN server (`UDP 3478`) and exchange endpoints through the control service.
   - **Direct UDP P2P** is always prioritized for minimum latency. If restrictive NATs block direct UDP handshakes, traffic transparently falls back to the **TLS Ciphertext Relay** without dropping the virtual adapter or changing virtual IPs.
3. **Managed FRP Port Mapping Plane (`TCP :7000` + `127.0.0.1:9093`)**:
   - `tlan-server` runs a loopback FRP verification plugin (`127.0.0.1:9093`) that validates device enrollment, active ban status, and port lease ranges (`60000–61000`) before allowing `frps` to bind a public port.

---

## Quick Start: Linux Server

Supported Linux distributions: **Debian, Ubuntu, CentOS, RHEL, Rocky Linux, AlmaLinux, Fedora** (`root` privileges, active `systemd`, and `x86_64` or `arm64` architecture required).

### Option 1: Interactive One-Click Installation (Recommended)

```bash
git clone https://github.com/tmkmaj/TLAN.git
cd TLAN
sudo bash install.sh
```

What `install.sh` performs automatically:
1. Validates OS, CPU architecture, package manager (`apt` / `dnf` / `yum`), and active `systemd`.
2. Installs missing system utilities (`curl`, `tar`, `gzip`, `openssl`, `ca-certificates`, `libcap`) and Go (`>= 1.23.1`) when building from source.
3. Prompts interactively for:
   - **Admin Token** (`security.admin_token`): Administrator secret for Web `/admin` and client Admin Mode (press Enter to auto-generate a high-entropy secret).
   - **Join Code** (`network.join_code`): Shared enrollment key for regular members (press Enter to auto-generate).
   - **Public IP or Domain**, **Virtual Network Name** (default `TLAN`), and **Virtual CIDR** (default `10.240.0.0/24`).
4. Installs `/opt/tlan/tlan-server`, configures Caddy HTTPS gateway, and writes `/var/lib/tlan/tlan-config.yml` with `0600` permissions.
5. Creates dedicated unprivileged accounts (`tlan`, `tlanhttps`), enables `tlan.service` & `tlan-https.service`, opens firewall ports (`ufw` / `firewalld`), and verifies `/health`.

### Option 2: Non-Interactive / Automated Installation

```bash
sudo bash install.sh \
  --admin-token "YOUR_STRONG_ADMIN_TOKEN" \
  --join-code "YOUR_MEMBER_JOIN_CODE" \
  --host "your.server.ip.or.domain" \
  --network-name "TLAN" \
  --cidr "10.240.0.0/24" \
  --non-interactive
```

Run `bash install.sh --help` to view all flags (`--no-caddy`, `--binary`, `--https-port`, `--stun-port`, `--skip-firewall`, `--reconfigure`, `--check`, `--uninstall`).

### Option 3: Pre-Built Self-Extracting Release Installer

Download `TLAN-server-v1.4.0-linux-amd64.run` from [GitHub Releases](https://github.com/tmkmaj/TLAN/releases) for offline or zero-compile deployment:

```bash
chmod +x TLAN-server-v1.4.0-linux-amd64.run
sudo ./TLAN-server-v1.4.0-linux-amd64.run --host "your.server.ip.or.domain"
```

### Required Firewall & Cloud Security Group Ports

| Protocol / Port | Component | Purpose | Notes |
| :--- | :--- | :--- | :--- |
| `TCP 8443` | Caddy -> `tlan-server` | Control API & TLS Relay HTTPS Gateway | Default client connection port |
| `TCP 8444` | Caddy -> `tlan-server` | Web Admin Console (`https://<host>:8444/admin`) | Sets `server.admin_public_url` automatically |
| `TCP 80` | Caddy | ACME HTTP-01 challenge & HTTPS redirect | Required for automatic domain TLS certificates |
| `UDP 3478` | `tlan-server` | STUN NAT discovery & link quality probing | Required for direct P2P hole-punching |
| `TCP 7000` | `tlan-frps` *(Optional)* | Managed FRPS control channel | Required when using built-in FRP port mapping |
| `TCP/UDP 60000–61000` | `tlan-frps` *(Optional)* | Managed FRPS public exposure port range | Match the range configured in Admin Panel |

> [!TIP]
> **Raw Public IP TLS Certificates**: When deploying on a bare IP address without a domain name, Caddy issues an IP certificate via its internal CA. Export `/var/lib/tlan-caddy/.local/share/caddy/pki/authorities/local/root.crt` from the server and import it into Windows **Trusted Root Certification Authorities** on client machines.

### Common Server Operations

```bash
# Check service status
sudo systemctl status tlan tlan-https

# Follow real-time control server logs
sudo journalctl -u tlan -f

# View or edit server configuration (contains admin_token and join_code)
sudo cat /var/lib/tlan/tlan-config.yml

# Restart after manual configuration edits
sudo systemctl restart tlan
```

---

## Windows Desktop Client

### 1. Ready-to-Run Release Packages (No Compilation Needed)

Download the pre-built client directly from [GitHub Releases](https://github.com/tmkmaj/TLAN/releases):

- **Single-File Windows Setup Installer (Recommended)**: `TLAN-Setup-v1.4.0-windows-amd64.exe`
  - Bundles `TLAN.exe`, `wintun.dll`, and `frpc.exe` into a one-click installer with custom install directory selection.
  - Registers Start Menu shortcuts (**Recently Added** & **All Apps**), optional Desktop shortcut, **Launch at login** option, and standard Windows **Apps & Features** uninstaller (`TLAN-Uninstall.exe`).
- **Portable Archive**: `TLAN-client-v1.4.0-windows-amd64.zip`
  - Extract and run `TLAN.exe` as Administrator (includes `wintun.dll`, `frpc.exe`, and `tlan-icon.png`).

> [!NOTE]
> **Single-Instance Activation**: If TLAN is already running in the background or system tray, launching `TLAN.exe` again automatically brings the existing window to the foreground instead of spawning a duplicate instance.

### 2. Connecting to Your Network

1. Launch `TLAN.exe` (runs with Administrator privileges to manage the Wintun virtual adapter).
2. On the **Sign In** screen, enter:
   - **Server Address**: e.g., `your-server.example.com:8443` or `https://203.0.113.10:8443`
   - **Username**: Your custom player/device name (can be renamed anytime after joining)
   - **Join Key**: Enter `network.join_code` to join as a standard member, or enter `security.admin_token` to unlock the **Admin Panel** tab.
3. Click **Connect** on the Virtual LAN page to bring up the encrypted tunnel, and click **Copy IP** to share your virtual IPv4 with friends.

### 3. Building the Windows Client from Source

**Prerequisites**: Windows 10/11 (`amd64`), Go `>= 1.23.1`, and `go-winres`:

```powershell
go install github.com/tc-hib/go-winres@latest
```

**Build commands**:

```powershell
# Build generic client (users enter server address in UI)
.\build-windows-client.ps1

# Or pre-configure a default Server URL and STUN endpoint at build time
.\build-windows-client.ps1 -ServerURL "https://your-server.example.com:8443" -STUNAddress "your-server.example.com:3478"
```

Build artifacts are output to `dist\TLAN-Setup-v1.4.0-windows-amd64.exe`, `dist\TLAN-client-v1.4.0-windows-amd64.zip`, and `dist\windows\TLAN.exe`.

---

## Versioning & Compatibility Gate

TLAN follows a strict **`Major.Minor.Patch`** (`大版本.中版本.小版本`) versioning contract:

| Component | When to Increment | Example | Client/Server Compatibility |
| :--- | :--- | :--- | :--- |
| **Patch (`x.y.Z`)** | Client-only bug fixes, UI polish, or performance tuning with zero server changes | `1.3.0` -> `1.3.1` | Fully compatible with any `1.3.*` server |
| **Minor (`x.Y.0`)** | Any server-side logic, API, storage, or deployment change | `1.3.1` -> `1.4.0` | Requires matching `1.4.*` client & server |
| **Major (`X.0.0`)** | Major architectural overhaul or generational rewrite | `1.x.y` -> `2.0.0` | Requires `2.0.*` across all nodes |

**Mandatory Handshake Enforcement**:
- Clients send `X-Client-Version` on every HTTP control request, and servers respond with `X-Server-Version`.
- Both enrollment (`POST /api/v1/enroll`) and authenticated member/FRP endpoints require **`client Major.Minor == server Major.Minor`**. Mismatched clients receive `HTTP 426 Upgrade Required` with a clear bilingual upgrade prompt.

---

## Project Structure

```text
├── assets/
│   ├── branding/        # Official TLAN icon and branding assets
│   ├── frp/             # Bundled frpc (Windows) & frps (Linux) binaries and manifests
│   ├── readme/          # Localized English & Chinese UI and architecture figures
│   └── windows/         # Signed wintun.dll (amd64) driver binary and license
├── cmd/
│   ├── client/          # Windows native GUI client (Walk/Win32, WireGuard, STUN, FRP, Admin)
│   ├── installer/       # Single-file Windows setup & uninstaller generator
│   ├── install-helper/  # Linux deployment verification & TLS probe utility
│   └── server/          # Linux control, STUN, TLS relay & admin server (tlan-server)
├── core/                # Shared protocol models, X25519 validation & Major.Minor version gate
├── deploy/              # Caddyfile, systemd unit templates & managed FRPS installer
├── internal/
│   ├── clientapi/       # Control plane & admin HTTP client
│   ├── clientidentity/  # DPAPI-protected local credentials, identity & UI settings
│   ├── clientui/        # Bilingual error explanation & sensitive token redaction
│   ├── config/          # tlan-config.yml generation, validation & hot-reload
│   ├── control/         # Control API, Web Admin Console (/admin) & Prometheus (/metrics)
│   ├── coreupdate/      # Atomic core component verification & update engine
│   ├── frp/ & frpauth/  # Managed FRP lifecycle, process picker & device lease plugin
│   ├── mesh/            # WireGuard engine, P2P/Relay route selection & keepalive
│   ├── network/         # STUN server/client & TLS ciphertext relay framing
│   ├── platform/        # Windows Wintun / Linux TAP adapter & firewall integration
│   └── storage/         # Persistent network, member, enrollment & lease store
├── build-windows-client.ps1
└── install.sh           # Turnkey Linux server installation & management script
```

---

## FAQ

<details>
<summary><strong>How do I unlock the Admin Panel inside the Windows desktop client?</strong></summary>

<br />

On the **Sign In** screen (or via **Settings -> Switch Server / Key**), enter your server's `security.admin_token` (found in `/var/lib/tlan/tlan-config.yml`) into the **Join Key** field. TLAN automatically detects the administrator credential, enrolls the device, and reveals the **Admin Panel** tab in the top navigation bar.

</details>

<details>
<summary><strong>When does TLAN use Direct UDP P2P versus TLS Relay?</strong></summary>

<br />

TLAN always attempts direct UDP hole-punching first using candidates discovered via the built-in STUN service (`UDP 3478`). While probing or if a symmetric NAT / enterprise firewall blocks UDP between two peers, packets are seamlessly routed through the server's encrypted TLS relay (`TCP 8443`). You can check the active route (`Direct P2P` vs `TLS Relay`) and live RTT for each peer in the **Members** table.

</details>

<details>
<summary><strong>Why did my client receive an "Upgrade Required (HTTP 426)" notice?</strong></summary>

<br />

TLAN requires the client and server to share the same `Major.Minor` version (for example, a `v1.4.x` client with a `v1.4.y` server). Upgrade either the Windows client or the Linux server so their first two version segments match.

</details>

<details>
<summary><strong>How does built-in FRP port mapping authenticate without manual token setup?</strong></summary>

<br />

When managed FRPS is deployed on the server, `tlan-server` provisions bootstrap credentials (`/api/v1/frp/bootstrap`) to authenticated mesh members and validates every port lease through its local auth plugin (`127.0.0.1:9093`). Clients can immediately pick a local process and publish ports within the administrator-configured range (`60000–61000`).

</details>

<details>
<summary><strong>Are my traffic and credentials encrypted?</strong></summary>

<br />

Yes. Peer-to-peer and relayed LAN packets are encrypted end-to-end with WireGuard (ChaCha20-Poly1305 / X25519) before leaving your virtual adapter—even the relay server only forwards opaque ciphertext. Control plane traffic runs over HTTPS, server configs are restricted to `0600`, and Windows client tokens are encrypted using Windows DPAPI tied to your user account.

</details>

---

## Security & License

- **Zero Hardcoded Secrets**: No public IPs, domains, or default credentials are hardcoded in the repository. Every server installation generates unique cryptographic secrets.
- **Credential Hygiene**: Never commit `/var/lib/tlan/tlan-config.yml` or runtime state directories containing live `admin_token` or `join_code` values.
- **Third-Party Notices**: See [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) for license notices covering WireGuard, Wintun, Walk, Caddy, and FRP.
- **License**: Released under the [MIT License](LICENSE).
