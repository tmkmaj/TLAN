<div align="center">

**English** · [简体中文](README_ZH.md) · [Русский](README_RU.md)

<br />

<img src="assets/readme/hero-banner-en.png" alt="TLAN — Self-Hosted Private Virtual Mesh LAN & Managed Port Mapping" width="100%" />

# TLAN: Private Virtual Mesh LAN

### Self-hosted WireGuard mesh LAN with P2P / TLS relay failover and built-in FRP.

**Deploy your own control node in 60 seconds. Connect peers with zero router configuration.**

[![Release](https://img.shields.io/badge/Release-v1.5.0--beta--2-2563EB?style=flat-square&logo=github)](https://github.com/tmkmaj/TLAN/releases) [![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows-0EA5E9?style=flat-square)](#quick-start-linux-server) [![Go Version](https://img.shields.io/badge/Go-1.23%2B-00ADD8?style=flat-square&logo=go&logoColor=white)](go.mod) [![Tunnel](https://img.shields.io/badge/Tunnel-WireGuard-10B981?style=flat-square)](#how-tlan-works) [![Port Mapping](https://img.shields.io/badge/NAT-STUN%20%2B%20FRP-8B5CF6?style=flat-square)](#interface-showcase) [![License](https://img.shields.io/badge/License-MIT-F4C430?style=flat-square)](LICENSE)

[What is TLAN?](#what-is-tlan) · [Plugins & v1.5 Beta](#modular-plugins--v15-beta-features) · [Interface Showcase](#interface-showcase) · [How TLAN Works](#how-tlan-works) · [Quick Start (Server)](#quick-start-linux-server) · [Windows Client](#windows-desktop-client) · [Versioning Gate](#versioning--compatibility-gate) · [FAQ](#faq)

<code>git clone -b beta https://github.com/tmkmaj/TLAN.git && cd TLAN && sudo bash install.sh</code>

</div>

<br />

> [!IMPORTANT]
> **Beta Channel (`v1.5.0-beta-2` — TLAN `1.5.0` Beta Pre-release, NOT `1.5.1` Beta)**: This `beta` branch previews TLAN **v1.5.0** features (**Modular Plugins with Independent Versioning & Standalone Official Plugin Repos**, **Encrypted LAN File Transfer `v1.0.0`**, **Native Remote Desktop `v1.1.1`**, and **Self-Hosted Client Auto-Update**). For the stable v1.4 channel, switch to the `main` branch.
> Download pre-built installers and server bundles from [tmkmaj/TLAN Releases](https://github.com/tmkmaj/TLAN/releases). TLAN enforces a strict **`Major.Minor` version compatibility gate** (`client Major.Minor == server Major.Minor`, ignoring pre-release suffixes such as `-beta-2`).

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
<h3>Opt-In Plugin Ecosystem &amp; Go SDK</h3>
<p>Voluntarily install built-in or external third-party plugins (running out-of-process via <strong>JSON-RPC 2.0 over stdio</strong> inside Windows Job Object sandboxes) from local sideload folders or your server's plugin catalog, complete with mutual-install peer detection and <code>pkg/pluginsdk</code>.</p>
</td>
<td width="50%" valign="top">
<h3>Encrypted LAN File Transfer &amp; Remote Desktop</h3>
<p>Built-in opt-in plugins bound strictly to your virtual mesh IP: <strong>File Transfer</strong> (<code>:19420/tcp</code>, consent + allowlist + multi-peer fan-out) and <strong>Remote Desktop</strong> (<code>:19430/tcp</code> + <code>:19431/udp</code>, Windows Media Foundation H.264 hardware codec, multi-monitor, clipboard sync, and host control bar).</p>
</td>
</tr>
<tr>
<td width="50%" valign="top">
<h3>Self-Hosted Client Auto-Updater</h3>
<p>Upload Windows client releases directly from the <strong>Admin Panel</strong> or Web <code>/admin</code>. Even <code>HTTP 426</code> outdated clients can fetch the latest installer via the version-gate-exempt release API, verify SHA-256 checksums, and upgrade atomically with <code>--silent-update</code>.</p>
</td>
<td width="50%" valign="top">
<h3>Native Trilingual, Dual-Theme &amp; One-Command Linux</h3>
<p>Instant live switching across <strong>English / 简体中文 / Русский</strong> and <strong>Light / Dark / System</strong> themes, modern Win32 setup wizard, and turnkey <code>install.sh</code> Linux server deployment with Caddy HTTPS and Prometheus <code>/metrics</code>.</p>
</td>
</tr>
</tbody>
</table>

---

## Modular Plugins & v1.5 Beta Features

Starting in **`v1.5.0-beta-2`** (**TLAN `1.5.0` Beta**), TLAN introduces an **opt-in modular plugin architecture** with **independent per-plugin semantic versioning** (`version`, `min_client_version`, `repository`, `changelog`) and one-plugin-per-repo maintenance for official plugins so extra peer-to-peer utilities never bind ports or run background listeners unless explicitly installed and enabled by the user:

- **Official `file-transfer` Plugin (`v1.0.0`, Repo: [`tmkmaj/tlan-plugin-file-transfer`](https://github.com/tmkmaj/tlan-plugin-file-transfer), `<VirtualIP>:19420/tcp`)**: Peer-to-peer encrypted file transfers directly over the WireGuard tunnel with virtual-IP-to-DeviceID sender verification, receiver consent dialog, per-peer auto-accept allowlist, filename sanitization, and concurrent multi-recipient delivery.
- **Official `remote-desktop` Plugin (`v1.1.1`, Repo: [`tmkmaj/tlan-plugin-remote-desktop`](https://github.com/tmkmaj/tlan-plugin-remote-desktop), `<VirtualIP>:19430/tcp` + `19431/udp`)**: Low-latency Windows desktop sharing with DXGI/GDI screen capture, BT.709 bilinear & 2×2 chroma scaling, **Windows Media Foundation H.264 High Profile + CABAC** live bitrate control, UDP packet pacing, GCC-lite ABR, async decode pipeline, live resolution & FPS hot-switching, detachable browser-style tabs, host consent + independent allowlist, and a live network HUD.
- **External Plugins & Go SDK (`pkg/pluginsdk`)**: Build out-of-process plugins speaking JSON-RPC 2.0 over stdio (see [examples/hello-plugin](examples/hello-plugin)), distribute them through the TLAN server's plugin catalog, or drop them into `%AppData%\TLAN\plugins\<id>\manifest.json`. External processes are isolated under Windows Job Objects and can register right-click peer context actions.
- **Self-Hosted Client Release Distribution (`internal/updater`)**: Administrators can publish client update packages to `tlan-server` so members upgrade in-place with one click—even when blocked by a `Major.Minor` version mismatch.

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
git clone -b beta https://github.com/tmkmaj/TLAN.git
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

Download `TLAN-server-v1.5.0-beta-2-linux-amd64.run` from [GitHub Releases](https://github.com/tmkmaj/TLAN/releases) for offline or zero-compile deployment:

```bash
chmod +x TLAN-server-v1.5.0-beta-2-linux-amd64.run
sudo ./TLAN-server-v1.5.0-beta-2-linux-amd64.run --host "your.server.ip.or.domain"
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

- **Single-File Windows Setup Installer (Recommended)**: `TLAN-Setup-v1.5.0-beta-2-windows-amd64.exe`
  - Modern trilingual (`English / 简体中文 / Русский`) setup wizard with custom install directory, live progress bar, and instant launch upon completion.
  - Bundles `TLAN.exe`, `wintun.dll`, and `frpc.exe`, and registers Start Menu shortcuts (**Recently Added** & **All Apps**), optional Desktop shortcut, **Launch at login** option, and standard Windows **Apps & Features** uninstaller (`TLAN-Uninstall.exe`).
- **Portable Archive**: `TLAN-client-v1.5.0-beta-2-windows-amd64.zip`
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

Build artifacts are output to `dist\TLAN-Setup-v1.5.0-beta-2-windows-amd64.exe`, `dist\TLAN-client-v1.5.0-beta-2-windows-amd64.zip`, and `dist\windows\TLAN.exe`.

---

## Versioning & Compatibility Gate

TLAN follows a strict **`Major.Minor.Patch`** (`大版本.中版本.小版本`) versioning contract:

| Component | When to Increment | Example | Client/Server Compatibility |
| :--- | :--- | :--- | :--- |
| **Patch (`x.y.Z`)** | Client-only bug fixes, UI polish, or performance tuning with zero server changes | `1.4.0` -> `1.4.1` | Fully compatible with any `1.4.*` server |
| **Minor (`x.Y.0`)** | Any server-side logic, API, storage, or deployment change | `1.4.1` -> `1.5.0-beta-2` | Requires matching `1.5.*` client & server (pre-release suffix ignored) |
| **Major (`X.0.0`)** | Major architectural overhaul or generational rewrite | `1.x.y` -> `2.0.0` | Requires `2.0.*` across all nodes |

**Mandatory Handshake Enforcement**:
- Clients send `X-Client-Version` on every HTTP control request, and servers respond with `X-Server-Version`.
- Both enrollment (`POST /api/v1/enroll`) and authenticated member/FRP endpoints require **`client Major.Minor == server Major.Minor`** (pre-release tags such as `-beta-2` are stripped during comparison). Mismatched clients receive `HTTP 426 Upgrade Required` and can pull the server's hosted client release automatically via the version-gate-exempt `/api/v1/client-release/...` endpoint.

---

## Project Structure

```text
├── assets/
│   ├── branding/        # Official TLAN icon and branding assets
│   ├── frp/             # Bundled frpc (Windows) & frps (Linux) binaries and manifests
│   ├── readme/          # Localized English, Chinese & Russian UI and architecture figures
│   └── windows/         # Signed wintun.dll (amd64) driver binary and license
├── cmd/
│   ├── client/          # Windows native GUI client (Mesh, FRP, File Transfer, Remote Desktop, Plugins, Updater, Admin)
│   ├── installer/       # Modern trilingual Windows setup, silent updater & uninstaller
│   ├── install-helper/  # Linux deployment verification & TLS probe utility
│   └── server/          # Linux control, STUN, TLS relay, plugin catalog, client release & admin server
├── core/                # Shared protocol models, plugin/release schemas, X25519 & Major.Minor gate
├── deploy/              # Caddyfile, systemd unit templates & managed FRPS installer
├── examples/
│   └── hello-plugin/    # Minimal third-party JSON-RPC 2.0 external plugin example
├── internal/
│   ├── clientapi/       # Control plane, plugin catalog, client release & admin HTTP client
│   ├── clientidentity/  # DPAPI-protected local credentials, identity, paths & UI settings
│   ├── clientui/        # Trilingual error explanation & sensitive token redaction
│   ├── config/          # tlan-config.yml generation, validation & hot-reload
│   ├── control/         # Control API, Web Admin Console (/admin), plugin/release hosting & /metrics
│   ├── coreupdate/      # Atomic core component verification & semver engine
│   ├── filetransfer/    # Built-in P2P encrypted LAN file transfer engine (:19420/tcp)
│   ├── frp/ & frpauth/  # Managed FRP lifecycle, process picker & device lease plugin
│   ├── mesh/            # WireGuard engine, P2P/Relay route selection & keepalive
│   ├── network/         # STUN server/client & TLS ciphertext relay framing
│   ├── platform/        # Windows Wintun / Linux TAP adapter & firewall integration
│   ├── plugins/         # Opt-in plugin manager, JSON-RPC host, Job Object sandbox & mutual discovery
│   ├── remotedesktop/   # Native Windows screen capture, Media Foundation H.264 codec, input & clipboard
│   ├── storage/         # Persistent network, member, enrollment, plugin & lease store
│   └── updater/         # Client update check, SHA-256 verification & silent installer handoff
├── pkg/
│   └── pluginsdk/       # Public Go SDK for building external TLAN plugins (JSON-RPC 2.0 over stdio)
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

TLAN requires the client and server to share the same `Major.Minor` version (for example, a `v1.5.x` client with a `v1.5.y` server; pre-release suffixes like `-beta-1` are ignored). If the administrator has uploaded a matching client release to the server, the client can download, verify SHA-256, and self-update automatically with one click.

</details>

<details>
<summary><strong>Are File Transfer and Remote Desktop always listening in the background?</strong></summary>

<br />

No. Both `file-transfer` (`:19420/tcp`) and `remote-desktop` (`:19430/tcp` + `:19431/udp`) are **opt-in plugins**. They never bind any ports until you explicitly install and enable them, and even when enabled they bind strictly to your WireGuard virtual mesh IP and require per-request consent (unless you add a trusted peer to your allowlist).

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
