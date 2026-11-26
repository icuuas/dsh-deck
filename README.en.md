# DSH Deck

> A lightweight, secure, open-source Windows desktop orchestrator for **DeepSeek Harness (DSH)** multi-instance management, multi-channel chained proxies, and multi-upstream AI API Key pool routing.

[简体中文](README.md) | English

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform: Windows x64](https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0078D6.svg)](https://github.com/dsh-deck/dsh-deck)
[![Node.js: >=22.12.0](https://img.shields.io/badge/Node.js-%3E%3D22.12.0%20(Recommended%2024)-339933.svg)](https://nodejs.org/)
[![Electron: 45](https://img.shields.io/badge/Electron-45-47848F.svg)](https://www.electronjs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.8-3178C6.svg)](https://www.typescriptlang.org/)

---

## Table of Contents

- [Architecture](#architecture)
- [Features](#features)
- [Prerequisites](#prerequisites)
- [Quick Start & Build from Source](#quick-start--build-from-source)
- [CLI Flags, Environment Variables & Default Ports](#cli-flags-environment-variables--default-ports)
- [Known Scope & Implementation Boundaries](#known-scope--implementation-boundaries)
- [Security & Anti-Loopback Design](#security--anti-loopback-design)
- [FAQ](#faq)
- [Contributing & License](#contributing--license)
- [Disclaimer](#disclaimer)

---

## Architecture

**DSH Deck** is built on an **Electron tray-resident main process + sandboxed Preload bridge + destroy-on-close React renderer + single Mihomo sidecar with multi-port listeners + per-instance OpenAI-compatible local gateway** architecture, delivering minimal idle footprint alongside strict network, credential, and API Key isolation across DSH instances.

```mermaid
flowchart TB
    subgraph UI["Renderer Process (Destroyed on Window Close)"]
        React["React + Vite Console<br/>6 Tabs / Lazy Rendering / Pure SVG Charts"]
    end

    subgraph Preload["Preload Security Bridge"]
        Bridge["contextBridge Allowlist (window.dshDeck)<br/>contextIsolation=true | sandbox=true | nodeIntegration=false"]
    end

    subgraph Main["Electron Main Process (System Tray Resident)"]
        Tray["Tray Menu & Window Rebuild Scheduler"]
        Store["ConfigStore<br/>Atomic Config / Usage Stats / Diagnostic Logs"]
        Push["PushScheduler<br/>550ms Throttled Tick / 300ms Log Batch"]
        MihomoMgr["MihomoManager<br/>Binary Detect & Download / 4-Source IP Probe / Anti-Collision / Failover"]
        GwMgr["GatewayManager<br/>Multi-Upstream / 3 Key Modes / Fast Quota Probe / SSE Stream"]
        DshMgr["DshManager<br/>Dual-Mode Provisioning / Junction or Copy / Plugin Sync / Kernel Probe"]
        WinNative["WinNative<br/>Koffi user32.dll Window Focus / Desktop .lnk Shortcuts"]
    end

    subgraph Sidecar["Single Mihomo Sidecar (API: 127.0.0.1:19098)"]
        Listener1["Channel 1 mixed: 127.0.0.2:17892<br/>Standard Group: DSH-ch1"]
        Listener2["Channel 2 mixed: 127.0.0.3:17893<br/>3-Stage Chain: DSH-PRE-ch2 -> DSH-EXIT-ch2 (dialer-proxy) -> DSH-ch2"]
    end

    subgraph Instances["Isolated DSH Instances & Local Gateways"]
        GW1["Gateway 1: 127.0.0.1:19100<br/>(Reserved for Primary Takeover or First Instance)"]
        DSH1["DSH Instance 1<br/>Isolated DSH_HOME / --user-data-dir<br/>Direct --no-proxy-server"]
        GW2["Gateway 2: 127.0.0.1:19101<br/>(Exclusive / Failover / Round-Robin Key Pool)"]
        DSH2["DSH Instance 2<br/>Isolated DSH_HOME / Strict Account Isolation<br/>--proxy-bypass-list=127.0.0.0/8;localhost;::1"]
    end

    Upstream["OpenAI-Compatible Upstream Providers<br/>(User-Configured Base URL / Headers / Models)"]
    ExitNet["Transit Proxy Nodes + Residential SOCKS5/HTTP Exit Proxies"]

    React <-->|Typed IPC Allowlist| Bridge
    Bridge <--> Main
    Tray --> React
    MihomoMgr -->|Config Sync & Hot-Switch| Sidecar
    GwMgr --> GW1 & GW2
    DshMgr -->|Zero-Subprocess process.kill(pid, 0)| DSH1 & DSH2
    DSH1 -->|Requests Local Gateway| GW1
    DSH2 -->|Requests Local Gateway| GW2
    GW1 -->|Direct| Upstream
    GW2 -->|Via Channel 2 Proxy| Listener2
    DSH2 -.->|Optional App Traffic via Channel 2| Listener2
    Listener1 & Listener2 --> ExitNet
    ExitNet --> Upstream
```

---

## Features

| Area | Capabilities | Details |
|---|---|---|
| **VPN Import & Parsing** | 9 share-link protocols, YAML snippets, remote subscriptions, read-only local import | Supports `vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://` / `hy2://`, `anytls://`, `tuic://`, `socks5://` / `socks://` / `socks5s://`, and `http://` / `https://`. Auto-decodes Clash YAML, Base64, and plain-text subscriptions with `subscription-userinfo` parsing. Read-only import from local **Clash Verge Rev** profiles without modifying the original files. |
| **Mihomo Sidecar & Chained Proxy** | Auto-detection, official binary downloader, multi-port listeners, `dialer-proxy` chains | Detects existing Mihomo binaries or downloads from official GitHub Releases (3-tier fallback + mandatory SHA256 verification). Assigns dedicated `mixed` (HTTP + SOCKS5) endpoints starting at `127.0.0.2:17892`. Supports native `dialer-proxy` chaining (Transit Node -> Residential SOCKS5/HTTP with optional auth). |
| **Egress Probe & Anti-Collision** | 4-source public IP probe, IP collision guardrails, automatic failover | Probes real egress IP/region/ISP across 4 public endpoints. Detects IP collisions across active instances before launch and after node switches (`warn` or `strict` blocking mode). Transport-level errors automatically trigger backup node failover, strictly decoupled from upstream `401`/`429` Key rotation. |
| **Multi-Upstream & Key Pool** | OpenAI-compatible pass-through, 3 routing strategies, instant quota probing | Zero hardcoded private domains. Manage multiple upstream Base URLs, custom headers, and models. Supports **Exclusive**, **Failover** (auto-switch on `401`/`429`), and **Round-Robin** (concurrency/RPM/quota-aware) Key scheduling, zero-cost `GET /v1/models` quota probing with graceful fallback, and zero-buffer SSE streaming. |
| **Usage Analytics & Diagnostics** | Pure SVG trend charts, multi-filter diagnostic logs | Persists per-Key and per-instance request counts, success rates, latency, and quota usage across `1h`/`24h`/`7d` views. Real-time diagnostic logs filterable by instance, Key, severity, and slow requests. |
| **DSH Multi-Instance & Sync** | Primary takeover/restore, dual-mode provisioning, strict account isolation, selective sync | Auto-detects `DeepSeek Harness.exe`; creates `.bak-dsh-deck` backups before primary gateway takeover with one-click restore. Supports **Clone** and **Clean** (base bundles only) creation modes, **Junction** or **Independent Copy** storage, optional read-only `dsh-runtimes` sharing, strict exclusion of `.credentials.yaml` / `sessions` / `storages` / `our-free-model`, and per-item plugin/skill sync. |
| **Lightweight Desktop & Win32 UX** | Tray residency, zero idle renderer memory, window focus, desktop shortcuts | Destroys `BrowserWindow` on close to free renderer and GPU memory while keeping background services alive in the tray; recreates on click. Throttled state ticks (`550ms`) pause when hidden or editing inputs. Uses `koffi` (`user32.dll`) to bring target instance windows to foreground and writes standalone desktop `.lnk` shortcuts. |

---

## Prerequisites

- **OS**: Windows 10 / Windows 11 (`x64`)
- **Node.js**: `>= 22.12.0` (**Node 24 LTS** recommended to match Electron 45 and CI)
- **Package Manager**: npm (bundled with Node.js)
- **External Binaries (as needed)**:
  - **DeepSeek Harness** installed locally (or custom path to `DeepSeek Harness.exe`)
  - **Mihomo Core** (auto-detected locally, manually configured, or downloaded in-app from official GitHub Releases)

---

## Quick Start & Build from Source

### 1. Clone and Install

```bash
git clone https://github.com/dsh-deck/dsh-deck.git
cd dsh-deck
npm install
```

> **Mirror Tip**: If Electron binary downloads are slow in your network region, set mirror variables in the same shell session before installing:
>
> ```powershell
> $env:ELECTRON_MIRROR = 'https://npmmirror.com/mirrors/electron/'
> $env:ELECTRON_BUILDER_BINARIES_MIRROR = 'https://npmmirror.com/mirrors/electron-builder-binaries/'
> npm install
> ```

### 2. Verify, Build, and Run

```bash
# Static privacy & safety audit
npm run audit:privacy

# TypeScript type checks (main project + E2E suite)
npm run typecheck
npx tsc -p e2e/tsconfig.json --noEmit

# Unit & integration tests
npm test

# Build icons, main process, preload, and renderer
npm run build

# Launch the Electron app
npm start
```

### 3. Package Windows Installer & Portable Executable

```powershell
# Skip code-signing auto-discovery when no signing certificate is configured locally
$env:CSC_IDENTITY_AUTO_DISCOVERY = 'false'
npm run dist:win
```

Build outputs are placed in `release/`:
- **NSIS Installer**: `release/DSH-Deck-0.1.0-win-x64-setup.exe`
- **Portable Executable**: `release/DSH-Deck-0.1.0-win-x64-portable.exe`

---

## CLI Flags, Environment Variables & Default Ports

### CLI Flags

| Flag | Description | Typical Usage |
|---|---|---|
| `--launch-instance=<id>` | Silently launches the specified DSH instance by ID (also supports `--launch-instance <id>`); forwarded over Electron's single-instance lock if already running | Standalone desktop `.lnk` shortcuts for individual instances |
| `--show-window` | Used together with `--launch-instance` to also create or focus the main console window | Launching an instance while keeping the dashboard visible |
| `--headless` | Enables a 1200ms fallback show timer to ensure renderer readiness in headless or automated environments | Sandbox smoke verification and E2E automation |
| `--user-data-dir=<dir>` | Overrides Chromium/Electron user data directory and single-instance lock scope | Isolated sandbox testing |

### Environment Variables

| Variable | Description | Scope |
|---|---|---|
| `DSH_DECK_DATA_DIR` | Overrides directory for configuration, runtime state, usage stats, and diagnostic logs (defaults to `data` inside Electron's `userData`) | Runtime / Sandbox |
| `DSH_DECK_DEV_URL` | Loads the renderer from a Vite dev server URL (e.g., `http://127.0.0.1:5173`) | Local HMR Dev |
| `DSH_HOME` | Overrides default primary DSH home detection; also injected per spawned instance for strict profile isolation | Runtime / Isolation |
| `DSH_EXE_PATH` | Explicit candidate path for `DeepSeek Harness.exe` detection | Detection Override |
| `DSH_DECK_MIHOMO_RELEASE_URLS` | JSON object (`apiUrl` / `latestUrl` / `expandedAssetsBaseUrl`) overriding official Mihomo release endpoints | Offline / Test Override |
| `DSH_DECK_EGRESS_PROBE_SOURCES` | JSON array (`{ id, url, timeoutMs }`) overriding the default 4 public IP probe endpoints | Test Override |
| `DSH_DECK_FAILOVER_TIMING` | JSON object (`nodeCooldownMs` / `minSwitchIntervalMs` / `degradedBackoffMs` / `delayThresholdMs`) overriding failover cooldowns | Test Override |

### Default Ports & Loopback Allocation

| Component | Default Bind & Port | Allocation Behavior |
|---|---|---|
| Mihomo External Controller API | `127.0.0.1:19098` | Automatically advances to an available port on conflict; configurable in Settings |
| Per-Channel VPN `mixed` Listeners | `127.0.0.2:17892+` | Paired by channel slot (`127.0.0.(2+slot):(17892+slot)`), serving both HTTP & SOCKS5; falls back to `127.0.0.1` if slots are exhausted |
| Per-Instance Local OpenAI Gateway | `127.0.0.1:19100+` | Port `19100` is reserved for primary desktop takeover when unregistered; cloned/clean instances start at `19101` |

---

## Known Scope & Implementation Boundaries

To keep documentation strictly aligned with the codebase:

1. **Mihomo Isolation Mode**: At runtime, channel isolation and chained proxies are uniformly executed by a **single Mihomo sidecar with dedicated per-channel `mixed` listeners and proxy groups**. The `per_channel` option in Settings is currently a **reserved configuration field** and does not spawn separate Mihomo processes.
2. **Supported VPN Protocols**: Supports 9 protocol families (`vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://`/`hy2://`, `anytls://`, `tuic://`, `socks5://`/`socks://`/`socks5s://`, `http://`/`https://`). **`ssr://` (ShadowsocksR) is explicitly unsupported** and rejected with a descriptive parse error.
3. **Local Client Import**: Read-only local node import currently supports **Clash Verge Rev** profiles only, and never modifies existing client files.
4. **Platform Support**: Designed and verified for **Windows 10/11 (x64)**; window focus (`koffi` + `user32.dll`), `.lnk` desktop shortcuts, and registry installation discovery rely on Windows APIs.

---

## Security & Anti-Loopback Design

1. **Anti-Loopback Proxy Guardrail**:
   - Proxied DSH instances are always launched with `--proxy-bypass-list=127.0.0.0/8;localhost;::1` and **never include any reverse loopback-exclusion token**, preventing local gateway requests from looping into the external proxy.
   - Direct instances clear all 8 uppercase/lowercase proxy environment variables (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`) and pass `--no-proxy-server` to prevent system proxy hijacking.
2. **Antivirus-Friendly Process Liveness**:
   - Routine instance liveness checks rely strictly on zero-subprocess kernel probing (`process.kill(pid, 0)`), avoiding high-frequency shell spawning, `wmic`, hidden-window script execution, or temporary system directory scripts.
3. **Primary Profile & Credential Isolation**:
   - Default primary DSH data resides at `%USERPROFILE%\.dsh` (or `~/.dsh`). Primary gateway takeover automatically writes a `.bak-dsh-deck` backup for one-click restoration.
   - Instance cloning and plugin/skill sync strictly exclude `.credentials.yaml`, `sessions`, `storages`, `our-free-model`, `attachments`, and `cache`.
4. **Electron Defense-in-Depth**:
   - `BrowserWindow` enforces `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`, strict production CSP, and typed IPC validation via `src/shared/ipc.ts`.

---

## FAQ

<details>
<summary><strong>Q1: Why does closing the main window keep DSH Deck in the system tray?</strong></summary>

By default, closing the main window destroys the `BrowserWindow` (freeing renderer and GPU memory) while keeping the lightweight main process, local gateways, Mihomo sidecar, and tray menu running. Click the tray icon to rebuild the window instantly, or select **Exit All** from the tray menu to shut down everything.

</details>

<details>
<summary><strong>Q2: Do I need a code-signing certificate to build locally with `npm run dist:win`?</strong></summary>

No. `electron-builder` handles executable resources with pure JavaScript (`resedit`), and setting `$env:CSC_IDENTITY_AUTO_DISCOVERY = 'false'` skips code signing cleanly to produce both the NSIS installer and Portable `.exe`.

</details>

<details>
<summary><strong>Q3: Can external scripts or tools reuse a channel proxy or instance gateway?</strong></summary>

Yes. Both the VPN Channels tab and the Instances tab provide one-click copy actions for the channel's `http://127.0.0.x:1789x` proxy URL and the instance's `http://127.0.0.1:1910x/v1` OpenAI-compatible gateway URL.

</details>

<details>
<summary><strong>Q4: How can I run an isolated sandbox instance for testing or development?</strong></summary>

Set `DSH_DECK_DATA_DIR` to isolate configuration/logs and pass `--user-data-dir=<sandbox-dir>` to isolate Electron's single-instance lock and Chromium storage. Always run `npm run audit:privacy` before submitting changes.

</details>

---

## Contributing & License

- See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, architecture rules, and the pre-submission checklist.
- Licensed under the [MIT License](LICENSE).

---

## Disclaimer

1. DSH Deck is an open-source local orchestration, proxy configuration, and API Key routing utility. It **does not bundle, provide, or distribute** any VPN nodes, proxy subscriptions, API keys, or the official DeepSeek Harness binary.
2. Users are solely responsible for ensuring that their use of network proxies, third-party API upstreams, and multi-instance workflows complies with applicable laws and the terms of service of their respective providers.
