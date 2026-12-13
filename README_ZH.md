<div align="center">

[English](README.md) · **简体中文** · [Русский](README_RU.md)

<br />

<img src="assets/readme/hero-banner-zh.png" alt="TLAN — 自托管私有虚拟局域网与受控端口映射" width="100%" />

# TLAN：私有虚拟局域网与端口映射

### 集 WireGuard 加密组网、P2P / TLS 中继智能选路与内置 FRP 端口映射于一体的自托管联机套件。

**60 秒一键部署 Linux 服务端，零路由器配置实现好友低延迟联机与内网服务发布。**

[![Release](https://img.shields.io/badge/版本-v1.5.0--beta--2-2563EB?style=flat-square&logo=github)](https://github.com/tmkmaj/TLAN/releases) [![Platform](https://img.shields.io/badge/平台-Linux%20%7C%20Windows-0EA5E9?style=flat-square)](#快速开始linux-服务端部署) [![Go Version](https://img.shields.io/badge/Go-1.23%2B-00ADD8?style=flat-square&logo=go&logoColor=white)](go.mod) [![Tunnel](https://img.shields.io/badge/隧道-WireGuard-10B981?style=flat-square)](#架构与工作原理) [![Port Mapping](https://img.shields.io/badge/穿透-STUN%20%2B%20FRP-8B5CF6?style=flat-square)](#界面预览) [![License](https://img.shields.io/badge/协议-MIT-F4C430?style=flat-square)](LICENSE)

[什么是 TLAN？](#什么是-tlan) · [插件生态与 v1.5 Beta](#模块化插件生态与-v15-beta-新特性) · [界面预览](#界面预览) · [架构与工作原理](#架构与工作原理) · [快速开始（服务端）](#快速开始linux-服务端部署) · [Windows 客户端](#windows-桌面客户端) · [版本对齐机制](#版本管理与强制对齐机制) · [常见问题](#常见问题)

<code>git clone -b beta https://github.com/tmkmaj/TLAN.git && cd TLAN && sudo bash install.sh</code>

</div>

<br />

> [!IMPORTANT]
> **Beta 测试通道（`v1.5.0-beta-2` —— TLAN `1.5.0` 的 Beta 预发布版，非 `1.5.1` Beta）**：当前 `beta` 分支用于抢先体验 TLAN **v1.5.0** 核心新特性（**独立版本号插件体系与官方单插件独立仓库**、**局域网加密文件传输 `v1.0.0`**、**原生低延迟远程桌面 `v1.1.1`** 及 **自托管客户端一键自动更新**）。如需稳定版（`v1.4.x`），请切换至 `main` 分支。
> 请从官方 [tmkmaj/TLAN Releases](https://github.com/tmkmaj/TLAN/releases) 下载预编译安装包。TLAN 在入网与会话阶段均执行严格的 **`Major.Minor` 强制版本对齐校验**（自动忽略 `-beta-2` 等预发布后缀）。

---

## 什么是 TLAN？

**TLAN** 是一款面向 **多人游戏联机（`Minecraft`、`Terraria`、`Palworld`、Steam 局域网联机）**、**远程开发协作** 与 **私有内网服务共享（NAS / 自建 Web）** 的自托管私有虚拟局域网（Virtual Mesh LAN）及受控端口映射软件。

不同于依赖第三方拥挤公共中继的商业组网工具或繁琐的命令行配置，TLAN 将 **开箱即用的 Linux 服务端**（控制面 + UDP STUN + TLS 密文中继 + Web 管理后台 + 受控 FRPS）与 **原生双语 Windows 桌面客户端**（Wintun 虚拟网卡 + 实时连接质量波形图 + 进程选择器端口映射 + 内置管理面板）深度整合。

<table>
<tbody>
<tr>
<td width="50%" valign="top">
<h3>WireGuard + Wintun 私有虚拟网卡</h3>
<p>基于 WireGuard 与签名 Wintun 驱动构建端到端加密三层虚拟局域网（默认网段 <code>10.240.0.0/24</code>），自动分配固定虚拟 IPv4，支持一键复制 IP 与成员状态实时同步。</p>
</td>
<td width="50%" valign="top">
<h3>P2P 直连优先 + TLS 中继无缝兜底</h3>
<p>内置 UDP STUN（<code>:3478</code>）公网映射探测与平滑样条 RTT 测速图表；点对点打洞可达时优先建立最低延迟 UDP 直连，遇到对称型 NAT 或校园网/运营商防火墙阻断时自动切换至服务端 TLS 密文中继（<code>:8443</code>）。</p>
</td>
</tr>
<tr>
<td width="50%" valign="top">
<h3>进程级内置端口映射（FRP）</h3>
<p>无需手动编写 <code>frpc.toml</code> 或配置路由器端口转发，直接在客户端点选本机监听进程（如 <code>javaw.exe</code>、<code>TerrariaServer.exe</code>）即可一键发布 TCP/UDP 端口，并由服务端强制校验设备租约与允许端口范围（<code>60000–61000</code>）。</p>
</td>
<td width="50%" valign="top">
<h3>桌面端与 Web 双管理控制台</h3>
<p>使用管理员密钥（<code>admin_token</code>）登录客户端即可解锁顶部 <strong>管理面板</strong> 标签页，也可访问 <code>https://&lt;服务器&gt;:8444/admin</code>，支持成员改名、断开、踢出、拉黑/解封、端口范围配置及服务器别名/IP 隐私脱敏。</p>
</td>
</tr>
<tr>
<td width="50%" valign="top">
<h3>按需启用插件生态与 Go SDK</h3>
<p>支持按需安装内置插件或第三方外部插件（基于 <strong>stdio JSON-RPC 2.0</strong> 并在 Windows Job Object 沙箱中隔离运行），支持服务端统一分发或本地侧载、双方互装检测以及公开 SDK（<code>pkg/pluginsdk</code>）。</p>
</td>
<td width="50%" valign="top">
<h3>局域网加密文件传输与原生远程桌面</h3>
<p>内置两款仅绑定虚拟局域网 IP 的官方插件：<strong>文件传输</strong>（<code>:19420/tcp</code>，身份校验 + 授权弹窗/白名单 + 多人并发分发）与 <strong>远程桌面</strong>（<code>:19430/tcp</code> + <code>:19431/udp</code>，Media Foundation H.264 硬编解码、多屏切换、剪贴板同步与宿主机悬浮控制条）。</p>
</td>
</tr>
<tr>
<td width="50%" valign="top">
<h3>自托管客户端一键自动更新</h3>
<p>管理员可在客户端 <strong>管理面板</strong> 或 Web <code>/admin</code> 上传新版本客户端安装包；即便是触发 <code>HTTP 426</code> 版本拦截的旧客户端，也可通过豁免接口自动检测、校验 SHA-256 并通过 <code>--silent-update</code> 原子静默升级。</p>
</td>
<td width="50%" valign="top">
<h3>原生三语、双主题与一键部署</h3>
<p>支持 <strong>跟随系统 / 简体中文 / English / Русский</strong> 与 <strong>浅色 / 深色</strong> 无感切换、现代双栏 Windows 安装向导，以及 <code>install.sh</code> 一键自动化 Linux 服务端部署与 Prometheus <code>/metrics</code> 监控。</p>
</td>
</tr>
</tbody>
</table>

---

## 模块化插件生态与 v1.5 Beta 新特性

从 **`v1.5.0-beta-2`**（**TLAN `1.5.0` Beta**）起，TLAN 引入 **按需启用（Opt-In）的模块化插件架构** 与 **独立插件版本管理体系**（支持 `version`、`min_client_version`、`repository`、`changelog` 以及官方插件单仓库独立演进），所有扩展能力在用户手动安装并启用前均不会监听任何端口或驻留后台：

- **官方「文件传输 (`file-transfer`)」插件（`v1.0.0`，独立仓库：[`tmkmaj/tlan-plugin-file-transfer`](https://github.com/tmkmaj/tlan-plugin-file-transfer)，`<虚拟IP>:19420/tcp`）**：直接走 WireGuard 加密虚拟局域网传输文件，强制校验发送端虚拟 IP 与 DeviceID 绑定关系，支持接收端确认弹窗、按设备配置自动接收白名单、文件名安全清洗以及多目标并发分发。
- **官方「远程桌面 (`remote-desktop`)」插件（`v1.1.1`，独立仓库：[`tmkmaj/tlan-plugin-remote-desktop`](https://github.com/tmkmaj/tlan-plugin-remote-desktop)，`<虚拟IP>:19430/tcp` + `19431/udp`）**：原生 Windows DXGI/GDI 采集 + BT.709 双线性与 2×2 色度缩放 + **Windows Media Foundation H.264 High Profile + CABAC** 实时码率调控、UDP 平滑发包、GCC-lite 码率自适应与异步解码管线，支持动态分辨率与帧率热切换、多标签可拆出独立窗口、被控端授权/独立白名单及实时网络 HUD。
- **第三方外部插件与 Go SDK（`pkg/pluginsdk`）**：通过标准输入输出 JSON-RPC 2.0 即可编写独立语言/Go 插件（参见 [examples/hello-plugin](examples/hello-plugin)），支持由服务端插件目录统一下发或直接放入 `%AppData%\TLAN\plugins\<id>\manifest.json` 侧载运行，进程受 Windows Job Object 隔离，并可向成员右键菜单注入自定义动作。
- **自托管客户端更新分发（`internal/updater`）**：管理员上传客户端发行包至 `tlan-server` 后，所有成员可在客户端内一键完成下载、SHA-256 校验与静默覆盖更新，彻底解决 `Major.Minor` 升级时手动发包烦恼。

---

## 界面预览

### 1. 虚拟局域网与服务器连接质量（`虚拟局域网` 页面）

左侧控制卡集中展示当前网络状态、本机虚拟 IPv4（`10.240.0.2`）、自定义用户名、实时上下行速率与累计流量以及服务器地址隐私掩码开关；右侧上方展示全体在线成员的连接方式（`直连` / `中继`）与实时延迟，下方通过平滑单调三次样条曲线实时绘制 STUN UDP 延迟与丢包率。

<div align="center">
  <img src="assets/readme/ui-vlan-zh.png" alt="TLAN 虚拟局域网与连接质量界面" width="100%" />
</div>

<br />

### 2. 进程级内置端口映射（`端口映射` 页面）

通过服务端下发的受控凭据免配置启动映射服务。点击 **「选择进程」** 即可自动识别本机正在监听的 TCP/UDP 端口并填入快速添加栏，一键将本地游戏服或 Web 服务发布至公网映射端口（如 `play.tlan.example:60001`），并实时检测本地后端健康状态。

<div align="center">
  <img src="assets/readme/ui-frp-zh.png" alt="TLAN 内置 FRP 端口映射界面" width="100%" />
</div>

<br />

### 3. 内置网络与成员管理面板（`管理面板` 页面）

当使用 **`管理员密钥 (Admin Token)`** 登录时，顶部导航栏自动解锁 **「管理面板」**。管理员可直观查看服务端版本、在线成员比例、活跃中继会话与 FRP 租约数量，在线修改虚拟网络名称、允许映射端口范围（`60000–61000`）与服务器显示模式（IP 地址 / 自定义别名），并对任意设备执行重命名、断开、踢出、拉黑或解封操作。

<div align="center">
  <img src="assets/readme/ui-admin-zh.png" alt="TLAN 内置管理员面板界面" width="100%" />
</div>

<br />

### 4. 双角色登录入网与多语言/主题切换（`登录私有网络` 页面）

支持填入普通 **`入网密钥 (Join Code)`** 作为成员加入，或填入 **`管理员密钥 (Admin Token)`** 开启管理权限；支持首次加入前预设用户名、自定义 STUN 地址，以及在左下角一键切换 **中文 / English** 与 **浅色 / 深色** 主题。

<div align="center">
  <img src="assets/readme/ui-signin-zh.png" alt="TLAN 登录私有网络界面" width="100%" />
</div>

---

## 架构与工作原理

TLAN 将服务端与客户端的交互划分为 **控制与版本门禁面**、**双路径智能数据面** 与 **受控 FRP 端口映射面** 三个协同层级：

<div align="center">
  <img src="assets/readme/arch-flow-zh.png" alt="TLAN 架构原理图：控制面鉴权、双路径智能组网与受控端口映射" width="100%" />
</div>

1. **控制与版本门禁面（`HTTPS :8443` / `:8444`）**：
   - Caddy 负责公网 TLS 卸载，并将控制与中继流量反代至 `tlan-server`（`127.0.0.1:8080`），将管理后台请求反代至 `127.0.0.1:8081`。
   - 客户端每次请求均携带 `X-Client-Version`，服务端响应均返回 `X-Server-Version`，在入网（`/api/v1/enroll`）及会话同步阶段强制校验 `客户端 Major.Minor == 服务端 Major.Minor`。
   - 客户端在本地生成 X25519 WireGuard 密钥对并仅上传公钥，私钥始终保存在本机。
2. **双路径智能数据面（`UDP :3478` + `TLS 密文中继 :8443`）**：
   - 客户端通过服务端内置 STUN（`UDP 3478`）探测公网 UDP 映射候选地址并完成信令交换。
   - 选路引擎始终优先建立 **WireGuard UDP P2P 直连隧道** 以获得最低延迟；当严格 NAT 或防火墙阻断 UDP 直连时，自动无缝切换至 **`TCP 8443` TLS 密文中继**，虚拟网卡与虚拟 IP 保持不断连。
3. **受控 FRP 端口映射面（`TCP :7000` + `127.0.0.1:9093`）**：
   - `tlan-server` 内置本地回环 FRP 鉴权插件（`127.0.0.1:9093`），对每一条客户端端口映射请求实时校验设备身份、拉黑状态与端口范围租约（`60000–61000`）。

---

## 快速开始：Linux 服务端部署

支持 **Debian / Ubuntu / CentOS / RHEL / Rocky Linux / AlmaLinux / Fedora**（需 `root` 权限、`systemd` 与 `x86_64` 或 `arm64` 架构）。

### 方式一：交互式一键安装（推荐）

```bash
git clone -b beta https://github.com/tmkmaj/TLAN.git
cd TLAN
sudo bash install.sh
```

脚本会自动完成以下工作：
1. 检查操作系统、CPU 架构、包管理器（`apt` / `dnf` / `yum`）与 `systemd` 运行环境。
2. 自动安装缺失的基础工具（`curl`、`tar`、`gzip`、`openssl`、`ca-certificates`、`libcap` 等）以及 Go（`>= 1.23.1`）。
3. 交互式引导配置关键参数：
   - **管理员密钥 (`Admin Token`)**：用于登录 Web 管理后台与解锁客户端管理面板（直接回车可自动生成高强度随机密钥）。
   - **成员入网密钥 (`Join Code`)**：普通成员加入虚拟局域网时填写的密钥（直接回车自动生成）。
   - **公网 IP 或域名**、**虚拟网络名称**（默认 `TLAN`）与 **虚拟网段**（默认 `10.240.0.0/24`）。
4. 编译安装 `/opt/tlan/tlan-server`，配置 Caddy HTTPS 网关，并生成权限为 `0600` 的 `/var/lib/tlan/tlan-config.yml`。
5. 创建最小权限系统账户（`tlan`、`tlanhttps`），配置并启动 `tlan.service` 与 `tlan-https.service`，自动放行 `ufw` / `firewalld` 端口并校验 `/health`。

### 方式二：非交互式自动化参数安装

```bash
sudo bash install.sh \
  --admin-token "请替换为你的强管理员密钥" \
  --join-code "请替换为成员入网密钥" \
  --host "你的公网IP或域名" \
  --network-name "TLAN" \
  --cidr "10.240.0.0/24" \
  --non-interactive
```

执行 `bash install.sh --help` 可查看全部可选参数（`--no-caddy`、`--binary`、`--https-port`、`--stun-port`、`--skip-firewall`、`--reconfigure`、`--check`、`--uninstall`）。

### 方式三：使用 Release 预编译自解压安装包（免编译）

从 [GitHub Releases](https://github.com/tmkmaj/TLAN/releases) 下载 `TLAN-server-v1.5.0-beta-2-linux-amd64.run`，无需在服务器编译即可一键完成安装：

```bash
chmod +x TLAN-server-v1.5.0-beta-2-linux-amd64.run
sudo ./TLAN-server-v1.5.0-beta-2-linux-amd64.run --host "你的公网IP或域名"
```

### 需要放行的防火墙 / 云安全组端口

| 协议 / 端口 | 所属组件 | 用途说明 | 备注 |
| :--- | :--- | :--- | :--- |
| `TCP 8443` | Caddy -> `tlan-server` | 控制面 API 与 TLS 中继 HTTPS 入口 | 客户端默认连接端口 |
| `TCP 8444` | Caddy -> `tlan-server` | Web 管理控制台 HTTPS 入口 | 访问 `https://<服务器>:8444/admin` |
| `TCP 80` | Caddy | 域名模式 Let's Encrypt 证书申请与续期 | 使用域名自动签发证书时需要 |
| `UDP 3478` | `tlan-server` | STUN UDP 公网探测与 NAT 打洞 | 用于连接质量测速与 P2P 直连 |
| `TCP 7000` | `tlan-frps` *(可选)* | 受控 FRPS 控制连接端口 | 启用内置 FRP 端口映射时需要 |
| `TCP/UDP 60000–61000` | `tlan-frps` *(可选)* | 受控 FRPS 外部映射业务端口范围 | 与管理面板中配置的允许端口范围一致 |

> [!TIP]
> **纯公网 IP 部署证书提示**：如果服务器使用**纯公网 IP**（无域名）并启用 Caddy HTTPS，Caddy 会使用内置 CA 签发 IP 证书。请从服务器导出根证书 `/var/lib/tlan-caddy/.local/share/caddy/pki/authorities/local/root.crt` 并导入 Windows 客户端的「受信任的根证书颁发机构」。

### 服务端常用运维命令

```bash
# 查看服务运行状态
sudo systemctl status tlan tlan-https

# 查看实时日志
sudo journalctl -u tlan -f

# 查看或修改服务端配置文件（包含管理员密钥与入网密钥）
sudo cat /var/lib/tlan/tlan-config.yml

# 修改配置后重启生效
sudo systemctl restart tlan
```

---

## Windows 桌面客户端

### 1. 下载即用预编译发布包（无需自己编译）

可直接从 [GitHub Releases](https://github.com/tmkmaj/TLAN/releases) 下载对应版本客户端：

- **单文件 Windows 现代安装向导（推荐）**：`TLAN-Setup-v1.5.0-beta-2-windows-amd64.exe`
  - 全新双栏现代安装界面，内置 **简体中文 / English / Русский** 实时语言切换、自定义目录、实时安装进度条与一键启动体验。
  - 自动整合 `TLAN.exe`、`wintun.dll` 与 `frpc.exe`，创建开始菜单快捷方式（**最近添加** 与 **所有应用**）、可选桌面快捷方式、**开机自动启动**，并注册 Windows **应用和功能** 标准卸载向导（`TLAN-Uninstall.exe`）。
- **绿色免安装压缩包**：`TLAN-client-v1.5.0-beta-2-windows-amd64.zip`
  - 解压后直接以管理员身份运行 `TLAN.exe` 即可（内含 `wintun.dll`、`frpc.exe`、`tlan-icon.png`）。

> [!NOTE]
> **单实例唤醒机制**：当 TLAN 已在后台或系统托盘运行时，再次双击启动 `TLAN.exe` 会自动唤起并前置已有窗口，不会重复打开多个实例。

### 2. 客户端加入与使用步骤

1. 运行 `TLAN.exe`（程序将请求管理员权限以创建和管理 Wintun 虚拟网卡）。
2. 在 **登录私有网络** 页面填写：
   - **服务器地址**：例如 `your-server.example.com:8443` 或 `https://203.0.113.10:8443`
   - **用户名**：自定义显示名称（留空则默认使用设备名，入网后也可随时在主界面点击「改名」实时同步）
   - **入网密钥**：填写 `join_code` 作为普通成员加入，或填写 `admin_token` 开启 **管理面板**。
3. 进入主界面后点击连接虚拟网络，点击虚拟 IP 右侧的 **「复制 IP」** 即可发给好友直接联机。

### 3. 从源码编译打包客户端

**编译环境要求**：Windows 10/11 (`amd64`)、Go `>= 1.23.1` 以及 `go-winres`：

```powershell
go install github.com/tc-hib/go-winres@latest
```

**编译命令**：

```powershell
# 生成通用版本（由用户在客户端界面填写服务器地址）
.\build-windows-client.ps1

# 或在编译时预置默认服务器与 STUN 地址
.\build-windows-client.ps1 -ServerURL "https://your-server.example.com:8443" -STUNAddress "your-server.example.com:3478"
```

构建产物输出至 `dist\TLAN-Setup-v1.5.0-beta-2-windows-amd64.exe`、`dist\TLAN-client-v1.5.0-beta-2-windows-amd64.zip` 与 `dist\windows\TLAN.exe`。

---

## 版本管理与强制对齐机制

TLAN 严格采用 **`大版本.中版本.小版本`（`Major.Minor.Patch`）** 三段式版本号规范：

| 版本段 | 递增触发条件 | 示例 | 客户端与服务端兼容规则 |
| :--- | :--- | :--- | :--- |
| **小版本 (`Patch`)** | 仅针对客户端进行同中、大版本修复、UI 或体验优化，未修改服务端 | `1.4.0` -> `1.4.1` | 与同 `1.4.*` 服务端完全兼容 |
| **中版本 (`Minor`)** | 只要修改了服务端逻辑、协议、接口或部署配置即递增中版本号 | `1.4.1` -> `1.5.0-beta-2` | 要求客户端与服务端均为 `1.5.*`（自动忽略预发布后缀） |
| **大版本 (`Major`)** | 发生重大架构重构或跨代重做更新时递增大版本号 | `1.x.y` -> `2.0.0` | 要求全网节点同步升级至 `2.0.*` |

**强制版本对齐门禁**：
- 客户端每次请求会在请求头携带 `X-Client-Version`，服务端在所有响应头返回 `X-Server-Version`。
- 在登录入网（`POST /api/v1/enroll`）及会话请求阶段，**只有客户端与服务端的大版本号和中版本号（`Major.Minor`）完全一致时才允许登录与连接**（`-beta-2` 等预发布后缀会在比对时自动剥离）；版本不匹配时服务端返回 `HTTP 426 Upgrade Required`，并允许客户端通过豁免接口 `/api/v1/client-release/...` 一键拉取并升级到服务端托管的新版客户端。

---

## 项目目录结构

```text
├── assets/
│   ├── branding/        # TLAN 官方图标与品牌视觉资源
│   ├── frp/             # 内置 frpc (Windows) 与 frps (Linux) 二进制及 SHA-256 清单
│   ├── readme/          # 中/英/俄三语 README 界面排布配图与架构原理图
│   └── windows/         # 签名 wintun.dll (amd64) 虚拟网卡驱动与许可说明
├── cmd/
│   ├── client/          # Windows 桌面客户端（虚拟局域网、FRP、文件传输、远程桌面、插件、自动更新、管理面板）
│   ├── installer/       # 现代三语 Windows 安装向导、静默自更新引擎与卸载器
│   ├── install-helper/  # Linux 部署环境校验与 TLS 探活辅助工具
│   └── server/          # Linux 服务端（控制面、STUN、TLS 中继、插件目录、客户端发行托管与管理台）
├── core/                # 核心协议模型、插件与客户端发行 Schema、X25519 校验与 Major.Minor 门禁
├── deploy/              # Caddyfile、systemd 单元模板与受控 FRPS 安装脚本
├── examples/
│   └── hello-plugin/    # 最小第三方 JSON-RPC 2.0 外部插件示例
├── internal/
│   ├── clientapi/       # 控制面、插件目录、客户端发行与管理面 HTTP 客户端
│   ├── clientidentity/  # 基于 Windows DPAPI 的本机密钥、路径、身份与客户端设置持久化
│   ├── clientui/        # 三语错误解释（ZH/EN/RU）与敏感凭据自动脱敏
│   ├── config/          # tlan-config.yml 生成、校验与热加载
│   ├── control/         # 控制面 API、Web 管理后台 (/admin)、插件与客户端发行接口及 /metrics
│   ├── coreupdate/      # 核心组件原子校验与语义化版本比对引擎
│   ├── filetransfer/    # 内置局域网加密 P2P 文件传输引擎（:19420/tcp）
│   ├── frp/ & frpauth/  # FRP 托管生命周期、本地进程选择器与设备级租约插件
│   ├── mesh/            # WireGuard 隧道引擎、P2P/中继选路与保活
│   ├── network/         # STUN 探测服务与 TLS 密文中继转发
│   ├── platform/        # Windows Wintun / Linux TAP 虚拟网卡适配与防火墙工具
│   ├── plugins/         # 按需插件管理器、JSON-RPC 宿主、Job Object 沙箱与互装发现
│   ├── remotedesktop/   # Windows 原生抓屏、Media Foundation H.264 硬编解码、键鼠与剪贴板同步
│   ├── storage/         # 网络、成员、入网状态、插件目录与端口租约持久化存储
│   └── updater/         # 客户端更新检查、SHA-256 校验与静默安装器交接
├── pkg/
│   └── pluginsdk/       # 面向第三方开发者的 Go 插件 SDK（JSON-RPC 2.0 over stdio）
├── build-windows-client.ps1
└── install.sh           # Linux 一键安装与运维脚本
```

---

## 常见问题

<details>
<summary><strong>如何在 Windows 客户端中开启「管理面板」？</strong></summary>

<br />

在客户端 **登录私有网络** 页面（或点击右上角 **设置 -> 切换服务器 / 密钥**），将服务端 `/var/lib/tlan/tlan-config.yml` 中的 `security.admin_token` 填入 **入网密钥** 输入框并登录。客户端会自动识别管理员身份，并在顶部导航栏显示 **「管理面板」** 标签页。

</details>

<details>
<summary><strong>TLAN 什么时候走 P2P 直连，什么时候走服务端 TLS 中继？</strong></summary>

<br />

客户端启动虚拟网络后会首先通过 `UDP 3478` STUN 服务探测双方的公网 UDP 端口并尝试点对点直连打洞；一旦直连握手成功，所有流量直接走端到端 UDP 通道。如果在探测期间或双方处于对称型 NAT / 严格防火墙下无法直连，流量会自动无缝走服务端 `TCP 8443` TLS 密文中继，您可以在「在线成员」列表中实时查看每个节点的连接方式（`直连` / `中继`）与延迟。

</details>

<details>
<summary><strong>为什么客户端登录时提示「版本不兼容 / Upgrade Required (HTTP 426)」？</strong></summary>

<br />

TLAN 强制要求客户端与服务端的 `Major.Minor`（大版本.中版本）完全一致（例如 `v1.4.x` 客户端只能连接 `v1.4.y` 服务端）。请将客户端或服务端升级至相同的大、中版本后再登录。

</details>

<details>
<summary><strong>内置的「端口映射 (FRP)」需要手动填写 token 配置文件吗？</strong></summary>

<br />

不需要。只要服务端部署并启用了受控 FRPS，`tlan-server` 会自动向已入网的合法成员下发受控连接凭据（`/api/v1/frp/bootstrap`），并通过本地鉴权插件（`127.0.0.1:9093`）校验设备租约与允许端口范围（默认 `60000–61000`），用户在客户端直接选择本地进程即可一键添加映射。

</details>

<details>
<summary><strong>我的联机流量和本机密钥安全吗？</strong></summary>

<br />

安全。所有虚拟局域网流量在离开本机虚拟网卡前均经过 WireGuard（ChaCha20-Poly1305 / X25519）端到端加密，即便经过服务端 TLS 中继转发，服务端也只能看到密文载荷。服务端配置文件权限锁定为 `0600`，Windows 客户端保存的入网令牌均通过当前 Windows 用户绑定的 DPAPI 加密存储。

</details>

---

## 开源安全与许可证

- **零硬编码敏感信息**：本仓库不包含任何硬编码公网 IP、域名或默认密钥；每次运行 `install.sh` 均在本地独立生成高强度随机密钥。
- **凭据安全提示**：请勿将包含 `security.admin_token` 或 `network.join_code` 的 `tlan-config.yml` 提交到公开版本控制。
- **第三方开源声明**：项目依赖的第三方组件许可说明请参阅 [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)。
- **开源协议**：本项目基于 [MIT License](LICENSE) 开源发布。
