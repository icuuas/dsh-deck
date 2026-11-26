# DSH Deck

> 轻量、安全、开源的 **DeepSeek Harness (DSH)** 桌面端多开、多通道链式代理与多上游 AI API Key 池调度总控软件。

简体中文 | [English](README.en.md)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform: Windows x64](https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0078D6.svg)](https://github.com/dsh-deck/dsh-deck)
[![Node.js: >=22.12.0](https://img.shields.io/badge/Node.js-%3E%3D22.12.0%20(Recommended%2024)-339933.svg)](https://nodejs.org/)
[![Electron: 45](https://img.shields.io/badge/Electron-45-47848F.svg)](https://www.electronjs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.8-3178C6.svg)](https://www.typescriptlang.org/)

---

## 目录

- [核心架构](#核心架构)
- [功能特性](#功能特性)
- [环境要求](#环境要求)
- [快速开始与源码构建](#快速开始与源码构建)
- [CLI 参数、环境变量与默认端口](#cli-参数环境变量与默认端口)
- [真实功能边界说明](#真实功能边界说明)
- [安全与防回环设计](#安全与防回环设计)
- [常见问题 (FAQ)](#常见问题-faq)
- [开源贡献与许可证](#开源贡献与许可证)
- [免责声明](#免责声明)

---

## 核心架构

**DSH Deck** 采用 **Electron 主进程常驻托盘 + Preload 安全沙箱桥接 + 关窗即销毁的 React 渲染进程 + 单 Mihomo 副核多端口引擎 + 实例独立 OpenAI 兼容网关** 架构，兼顾极低待机内存、零闲置渲染开销与多实例之间的网络/账号/Key 全面隔离。

```mermaid
flowchart TB
    subgraph UI["渲染进程（关闭主窗口即销毁释放内存）"]
        React["React + Vite 控制台<br/>6 大页签 / 惰性渲染 / 纯 SVG 图表"]
    end

    subgraph Preload["Preload 安全桥接"]
        Bridge["contextBridge 白名单 (window.dshDeck)<br/>contextIsolation=true | sandbox=true | nodeIntegration=false"]
    end

    subgraph Main["Electron 主进程（系统托盘常驻）"]
        Tray["系统托盘菜单与重建调度"]
        Store["ConfigStore<br/>配置 / 用量统计 / 诊断日志原子持久化"]
        Push["PushScheduler<br/>550ms 节流增量推流 / 300ms 日志批推"]
        MihomoMgr["MihomoManager<br/>内核探测下载 / 4 源 IP 探测 / 防撞护栏 / 切备"]
        GwMgr["GatewayManager<br/>多上游 / 3 种 Key 调度 / 闪电查额度 / SSE 透传"]
        DshMgr["DshManager<br/>双模建库 / Junction 或副本 / 插件同步 / 内核探活"]
        WinNative["WinNative<br/>Koffi user32.dll 置顶唤醒 / 桌面 .lnk 快捷方式"]
    end

    subgraph Sidecar["单 Mihomo 副核（API: 127.0.0.1:19098）"]
        Listener1["通道 1 mixed: 127.0.0.2:17892<br/>普通组: DSH-ch1"]
        Listener2["通道 2 mixed: 127.0.0.3:17893<br/>链式三段: DSH-PRE-ch2 -> DSH-EXIT-ch2 (dialer-proxy) -> DSH-ch2"]
    end

    subgraph Instances["多开 DSH 实例与独立本地网关"]
        GW1["网关 1: 127.0.0.1:19100<br/>(主端备份接管或首实例)"]
        DSH1["DSH 实例 1<br/>独立 DSH_HOME / --user-data-dir<br/>直连 --no-proxy-server"]
        GW2["网关 2: 127.0.0.1:19101<br/>(独占 / 主备 / 轮换 Key 池)"]
        DSH2["DSH 实例 2<br/>独立 DSH_HOME / 账号会话严格隔离<br/>--proxy-bypass-list=127.0.0.0/8;localhost;::1"]
    end

    Upstream["多个 OpenAI 兼容上游站点<br/>(用户自定义 Base URL / 请求头 / 模型列表)"]
    ExitNet["前置机场节点 + 住宅 SOCKS5/HTTP 落地代理"]

    React <-->|类型化 IPC 白名单| Bridge
    Bridge <--> Main
    Tray --> React
    MihomoMgr -->|配置同步与热切| Sidecar
    GwMgr --> GW1 & GW2
    DshMgr -->|纯内核 process.kill(pid, 0) 探活| DSH1 & DSH2
    DSH1 -->|请求本地网关| GW1
    DSH2 -->|请求本地网关| GW2
    GW1 -->|直连| Upstream
    GW2 -->|经通道 2 代理| Listener2
    DSH2 -.->|可选应用流经通道 2| Listener2
    Listener1 & Listener2 --> ExitNet
    ExitNet --> Upstream
```

---

## 功能特性

| 模块 | 核心能力 | 实现说明 |
|---|---|---|
| **VPN 导入与协议解析** | 9 协议分享链接、YAML 片段、远程订阅、本地只读导入 | 支持 `vless://`、`vmess://`、`trojan://`、`ss://`、`hysteria2://` / `hy2://`、`anytls://`、`tuic://`、`socks5://` / `socks://` / `socks5s://`、`http://` / `https://`；自动识别 Clash YAML / Base64 / 明文订阅与流量到期信息；支持只读导入本机 **Clash Verge Rev** 配置（绝不修改原文件）。 |
| **Mihomo 副核与链式代理** | 自动探测、官方一键下载、多端口独立监听、`dialer-proxy` 链式落地 | 支持自动探测本机 Mihomo 或从官方 GitHub Release 一键下载（三级回退 + SHA256 强制校验）；单副核按通道分配 `127.0.0.2:17892` 起独立 `mixed`（HTTP + SOCKS5）端口；支持「前置节点 + 住宅 SOCKS5/HTTP（含账号密码认证）」原生 `dialer-proxy` 真链式代理。 |
| **出口探测与防撞 IP** | 4 源出口 IP 探测、防撞 IP 护栏、断连自动切备 | 串联 4 路公共探针探测实测出口 IP/地区/运营商；在启动实例与切换节点前后校验同地区/同 IP 碰撞（支持告警放行与严格阻断）；传输层故障自动切换备用节点或同地区健康节点，且与上游 `401`/`429` Key 切换严格解耦。 |
| **多上游与全能 Key 池** | 通用 OpenAI 兼容透传、3 种调度模式、闪电查额度 | 零预置私人域名，支持多上游供应商 CRUD 与自定义请求头；Key 池支持严格独占、主备自动接管（遇 `429`/`401` 无缝切换）、共享轮换池（并发/RPM/配额平滑）；支持 0.5s `GET /v1/models` 闪电查额度与无头优雅降级；SSE 零缓冲背压透传。 |
| **用量统计与请求诊断** | SVG 趋势图表、多维日志检索 | 持久化按 Key / 实例维度统计请求次数、成功率、平均耗时与配额消耗，纯 SVG 图表展示 `1h`/`24h`/`7d` 趋势；实时诊断日志支持按实例、Key、级别与慢请求筛选。 |
| **DSH 多开与插件同步** | 主端安全接管、双模建库、账号隔离、按项同步 | 自动探测 `DeepSeek Harness.exe`；接管主端前生成 `.bak-dsh-deck` 备份并支持一键还原；支持「克隆原版」与「全新干净新版（仅含核心基础包）」双模建库，可选目录联接（Junction）或独立副本及 `dsh-runtimes` 共享；严格隔离 `.credentials.yaml`、`sessions`、`storages`、`our-free-model` 等账号与会话；支持插件与 `skills` 可视化按项勾选同步。 |
| **极致轻量化与 Win32 体验** | 托盘常驻、关窗零渲染开销、置顶唤醒、桌面快捷方式 | 关闭主窗口即销毁 `BrowserWindow` 释放渲染进程与 GPU 内存，点击托盘秒速重建；节流增量推流（550ms），隐藏或聚焦表单控件时暂停重绘；基于 `koffi` 动态调用 `user32.dll` 一键置顶唤醒指定实例窗口；支持设置默认工作目录与一键创建独立桌面 `.lnk` 快捷方式。 |

---

## 环境要求

- **操作系统**：Windows 10 / Windows 11（64 位 `x64`）
- **Node.js**：`>= 22.12.0`（推荐使用 **Node 24 LTS**，与 Electron 45 内置运行环境及 GitHub Actions CI 对齐）
- **包管理器**：npm（随 Node.js 自带）
- **外部依赖（按需）**：
  - 本机已安装 **DeepSeek Harness**（或可自定义 `DeepSeek Harness.exe` 路径）
  - **Mihomo 内核**（可自动探测本机已有内核、手动指定路径，或在软件设置页一键从官方 Release 下载）

---

## 快速开始与源码构建

### 1. 克隆仓库并安装依赖

```bash
git clone https://github.com/dsh-deck/dsh-deck.git
cd dsh-deck
npm install
```

> **国内网络下载加速提示**：若安装过程中下载 Electron 或 `electron-builder` 依赖较慢，可在同一终端会话提前配置镜像环境变量：
>
> ```powershell
> $env:ELECTRON_MIRROR = 'https://npmmirror.com/mirrors/electron/'
> $env:ELECTRON_BUILDER_BINARIES_MIRROR = 'https://npmmirror.com/mirrors/electron-builder-binaries/'
> npm install
> ```

### 2. 开发运行与测试校验

```bash
# 静态隐私与安全红线审计
npm run audit:privacy

# TypeScript 类型检查（主工程 + E2E 工程）
npm run typecheck
npx tsc -p e2e/tsconfig.json --noEmit

# 运行全量单元测试与集成测试
npm test

# 构建全量产物（图标 + 主进程 + Preload + 渲染进程）
npm run build

# 启动桌面应用
npm start
```

### 3. 打包 Windows 安装包与便携版

```powershell
# 本地无代码签名证书时，显式关闭证书自动发现后执行打包
$env:CSC_IDENTITY_AUTO_DISCOVERY = 'false'
npm run dist:win
```

打包成功后，产物位于 `release/` 目录：
- **NSIS 安装包**：`release/DSH-Deck-0.1.0-win-x64-setup.exe`（支持简体中文 / 英文安装向导与自定义安装路径）
- **免安装便携版**：`release/DSH-Deck-0.1.0-win-x64-portable.exe`（单文件即开即用）

---

## CLI 参数、环境变量与默认端口

### 启动命令行参数

| 参数 | 说明 | 典型场景 |
|---|---|---|
| `--launch-instance=<id>` | 按实例 ID 静默拉起对应的 DSH 实例（支持 `--launch-instance <id>` 空格写法）；若主程序已在运行，则通过单实例锁转发至主进程处理 | 桌面独立 `.lnk` 快捷方式直接启动特定分身 |
| `--show-window` | 配合 `--launch-instance` 使用，启动实例的同时创建或前置显示主控台窗口 | 需要边启动实例边查看监控界面 |
| `--headless` | 启用无头兜底显示定时器（1200ms），保障自动化或无桌面触发环境下的渲染态就绪 | 沙箱冒烟验证与 E2E 自动化驱动 |
| `--user-data-dir=<dir>` | 覆写 Chromium / Electron 用户数据目录及单实例锁作用域 | 多开沙箱隔离与集成测试 |

### 环境变量

| 变量名 | 用途说明 | 作用域 |
|---|---|---|
| `DSH_DECK_DATA_DIR` | 覆写 DSH Deck 配置、运行态、用量统计与诊断日志存储目录（默认为用户数据目录下的 `data` 子目录） | 运行时 / 沙箱测试 |
| `DSH_DECK_DEV_URL` | 指定渲染进程加载的 Vite 开发服务器地址（例如 `http://127.0.0.1:5173`） | 本地热更新开发 |
| `DSH_HOME` | 覆盖探测默认 DSH 主端数据目录；同时作为启动子进程时注入给实例的隔离数据根目录 | 运行时 / 多开隔离 |
| `DSH_EXE_PATH` | 手动指定 `DeepSeek Harness.exe` 可执行文件探测路径 | 探测覆盖 |
| `DSH_DECK_MIHOMO_RELEASE_URLS` | JSON 对象（含 `apiUrl` / `latestUrl` / `expandedAssetsBaseUrl`），覆盖官方 Mihomo Release 查询地址 | 离线镜像 / 测试覆写 |
| `DSH_DECK_EGRESS_PROBE_SOURCES` | JSON 数组（`{ id, url, timeoutMs }`），覆盖默认 4 源出口 IP 探测列表 | 测试覆写 |
| `DSH_DECK_FAILOVER_TIMING` | JSON 对象（`nodeCooldownMs` / `minSwitchIntervalMs` / `degradedBackoffMs` / `delayThresholdMs`），覆盖切备冷却时间参数 | 测试覆写 |

### 默认端口与回环地址约定

| 服务组件 | 默认绑定地址与端口 | 分配规则 |
|---|---|---|
| Mihomo 外部控制 API | `127.0.0.1:19098` | 端口被占用时自动顺延检测可用端口，可在设置页修改 |
| VPN 通道独立代理入口 | `127.0.0.2:17892` 起 | 按启用通道槽位递增配对（`127.0.0.(2+slot):(17892+slot)`），提供 `mixed`（HTTP + SOCKS5）监听；全槽位满时回落 `127.0.0.1` |
| DSH 实例本地 OpenAI 网关 | `127.0.0.1:19100` 起 | `19100` 优先保留给主桌面端接管，分身实例从 `19101` 起递增分配 |

---

## 真实功能边界说明

为避免与预期产生偏差，以下为当前版本的真实能力边界与约束：

1. **Mihomo 副核隔离模式**：当前运行时统一采用**「单 Mihomo 副核 + 多端口 `mixed` 监听 + 通道专属策略组」**架构实现通道隔离与链式代理；设置界面中的 `per_channel`（每通道独立副核进程）当前仅作为**预留配置项**存储，尚未启用多进程副核。
2. **VPN 协议支持范围**：完整支持 `vless://`、`vmess://`、`trojan://`、`ss://`、`hysteria2://` / `hy2://`、`anytls://`、`tuic://`、`socks5://` / `socks://` / `socks5s://`、`http://` / `https://`；**明确不支持 `ssr://`（ShadowsocksR）协议**，解析时会显式报错提示。
3. **本机已有代理软件导入**：当前本地自动扫描只读导入功能**仅支持 Clash Verge Rev**，且严格以只读方式解析节点，绝不改动原客户端配置。
4. **操作系统平台限定**：应用面向 **Windows 10/11 (x64)** 构建与验收；部分深度桌面能力（基于 `koffi` + `user32.dll` 的窗口置顶唤醒、桌面 `.lnk` 快捷方式写入、Windows 注册表程序探测）依赖 Windows 原生接口。

---

## 安全与防回环设计

1. **防代理回环红线**：
   - 所有通过代理通道启动的 DSH 实例均强制注入 `--proxy-bypass-list=127.0.0.0/8;localhost;::1`，并**严禁附加反向排除回环的特殊标记**，确保对本地 OpenAI 兼容网关的回环请求绝不会被送入外部代理导致桌面端无法弹出或卡死。
   - 直连实例在启动前先清空 8 项大小写代理环境变量（`HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY`），仅保留回环免代理列表并显式传入 `--no-proxy-server`，避免被系统全局代理劫持。
2. **对防护软件友好的进程探活**：
   - 运行时进程存活检测全程采用纯内核 `process.kill(pid, 0)`，绝不高频拉起外部命令行子进程或 `wmic`，也不在系统临时目录写入并执行临时脚本，避免触发安全软件误报或整机卡顿。
3. **主桌面端与个人数据保护**：
   - 默认主桌面端目录位于 `%USERPROFILE%\.dsh`（或 `~/.dsh`）。启用主端网关接管前，程序会先自动生成 `.bak-dsh-deck` 备份文件，支持随时一键还原。
   - 任何「克隆原版」与「插件技能同步」操作均强制隔离 `.credentials.yaml`、`sessions`、`storages`、`our-free-model`、`attachments`、`cache` 等敏感目录，绝不跨实例泄漏凭据或会话记录。
4. **Electron 纵深防御**：
   - 主窗口启用 `contextIsolation: true`、`nodeIntegration: false`、`sandbox: true`，生产环境实施严格内容安全策略（CSP），全部 IPC 调用经 `src/shared/ipc.ts` 白名单及后端参数校验。

---

## 常见问题 (FAQ)

<details>
<summary><strong>Q1: 为什么关闭主窗口后程序没有完全退出？</strong></summary>

DSH Deck 默认开启「关闭窗口缩进系统托盘」。关闭窗口时会**彻底销毁渲染进程窗口**以释放内存和 GPU 资源，仅保留极轻的主进程网关、Mihomo 副核与托盘菜单运行。左键点击系统托盘图标可秒速重建主窗口，或在托盘菜单选择「退出全部」彻底关闭后台服务与托管实例。

</details>

<details>
<summary><strong>Q2: 本地运行 `npm run dist:win` 时需要代码签名证书吗？</strong></summary>

不需要。打包脚本采用纯 JS 资源工具处理可执行文件图标与版本信息，当未配置代码签名证书时可设置 `$env:CSC_IDENTITY_AUTO_DISCOVERY = 'false'` 自动跳过签名步骤，直接生成可用的 NSIS 安装包与便携版可执行文件。

</details>

<details>
<summary><strong>Q3: 如何将某条 VPN 通道或本地网关提供给其他第三方脚本/工具使用？</strong></summary>

在「VPN 通道池」和「实例总控台」面板中均提供一键复制按钮，可直接复制该通道对应的标准化 `http://127.0.0.x:1789x` 本地混合代理地址，或该实例专属的 `http://127.0.0.1:1910x/v1` 本地 OpenAI 兼容网关地址。

</details>

<details>
<summary><strong>Q4: 如何确保沙箱测试或二次开发不会污染日常使用数据？</strong></summary>

启动应用时同时注入环境变量 `DSH_DECK_DATA_DIR`（隔离配置与统计日志目录）和 CLI 参数 `--user-data-dir`（隔离 Chromium 状态与单实例锁）。向仓库提交代码前务必运行 `npm run audit:privacy` 确认零隐私残留。

</details>

---

## 开源贡献与许可证

- 欢迎阅读 [贡献指南 (CONTRIBUTING.md)](CONTRIBUTING.md) 了解开发调试、架构约定与提交前检查清单。
- 本项目基于 [MIT License](LICENSE) 开源。

---

## 免责声明

1. 本软件仅为桌面端进程调度、本地网络配置管理及 API Key 负载均衡的开源工具，**不内置、不提供、不分发**任何 VPN 节点、代理订阅、上游 API 密钥或 DeepSeek Harness 官方软件本体。
2. 使用者应确保所接入的网络代理、第三方 API 上游服务及多开操作符合所在地法律法规以及对应服务商的使用条款。因违规使用或第三方服务变动导致的任何后果，由使用者自行承担。
