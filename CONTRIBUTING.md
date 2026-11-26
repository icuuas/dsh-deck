# 贡献指南

感谢你对 **DSH Deck** 开源项目的关注与支持！本文档说明了本地开发环境搭建、调试方法、架构约束、测试规范以及提交 PR 前必须通过的检查清单。

---

## 开发环境要求

- **操作系统**：Windows 10 / 11（64 位 `x64`）
- **Node.js**：`>= 22.12.0`（推荐使用 **Node 24 LTS**，与 Electron 45 内置运行环境及 CI 保持一致）
- **包管理器**：npm（随 Node.js 自带）

---

## 本地开发与调试

### 1. 克隆并安装依赖

```bash
git clone https://github.com/dsh-deck/dsh-deck.git
cd dsh-deck
npm install
```

> 若国内网络环境下 Electron 二进制下载较慢，可在终端临时设置镜像环境变量后再执行 `npm install`：
>
> ```powershell
> $env:ELECTRON_MIRROR = 'https://npmmirror.com/mirrors/electron/'
> $env:ELECTRON_BUILDER_BINARIES_MIRROR = 'https://npmmirror.com/mirrors/electron-builder-binaries/'
> ```

### 2. 构建与启动桌面端

```bash
# 全量构建（生成图标 + 主进程 CJS + 预加载 CJS + 渲染进程产物）
npm run build

# 构建并启动 Electron 桌面端
npm start
```

### 3. 前端热更新开发调试

如需实时调试渲染进程界面，可先启动 Vite 开发服务器，再通过 `DSH_DECK_DEV_URL` 启动主进程：

```powershell
# 终端 1：启动 Vite 开发服务器（默认监听 127.0.0.1:5173）
npx vite

# 终端 2：先构建主进程与预加载脚本，再连接热更新地址
npm run build:main
npm run build:preload
$env:DSH_DECK_DEV_URL = 'http://127.0.0.1:5173'
npx electron .
```

如需在完全隔离的沙箱中调试而不影响日常本地数据，可注入独立数据目录与用户数据目录：

```powershell
$env:DSH_DECK_DATA_DIR = '.\sandbox-data'
npx electron . --user-data-dir=.\sandbox-user-data
```

---

## 架构约定与安全红线

向仓库提交任何代码或文档前，必须严格遵守以下工程规范：

1. **进程安全隔离**：
   - 主窗口必须保持 `contextIsolation: true`、`nodeIntegration: false`、`sandbox: true`。
   - 渲染进程严禁直接访问 Node.js 或 Electron 原生模块，所有跨进程通信必须经过 `src/preload/index.ts` 的 `contextBridge` 白名单桥接。
2. **IPC 单一真源与输入校验**：
   - 新增或修改 IPC 通道时，必须先在 `src/shared/ipc.ts` 声明类型契约，再同步在 `src/main/ipc-handlers.ts` 实现处理器并完成参数边界校验。
3. **主进程模块与 Electron 解耦**：
   - `src/main/` 下的核心业务引擎（`config-store.ts`、`vpn-parser.ts`、`mihomo-manager.ts`、`gateway-manager.ts`、`dsh-manager.ts`、`win-native.ts`）应通过依赖注入保持可在纯 Node.js 环境下被 Vitest 直接单测，避免顶层硬导入仅限图形界面可用的对象。
4. **Windows 防护软件与回环红线**：
   - 子进程代理绕过列表必须保持 `127.0.0.0/8;localhost;::1`，**严禁**加入排除回环的特殊标记，防止本地回环请求被错误送入外部代理。
   - 进程存活性日常探测必须使用纯内核 `process.kill(pid, 0)`，严禁高频拉起外部命令行子进程或 `wmic`。
   - 严禁在系统临时目录动态写入并执行脚本，严禁使用隐藏窗口参数启动外部脚本。
5. **零隐私与零硬编码原则**：
   - 严禁提交任何真实 API Key、私钥、真实代理订阅 URL、节点服务器真实公网 IP、个人用户路径、盘符绝对路径或运行时 `data/` 数据。
   - 测试用的占位密钥需带有明确的测试词段（如 `sk-test-...`、`sk-mock-...`），测试用地址应使用 `127.0.0.1`、`example.com` 或 RFC 5737 保留网段（如 `198.51.100.*`）。
6. **语言规范**：
   - 文档、界面文案及新增代码注释默认使用**简体中文**。

---

## 代码规范与提交流程

- **提交信息规范**：推荐使用约定式提交（Conventional Commits），例如：
  - `feat: 支持 tuic 分享链接自定义拥塞控制参数`
  - `fix: 修复主备 Key 切换时冷却计时器未重置的问题`
  - `docs: 更新 README 环境变量说明`
  - `test: 补充链式代理防撞 IP 护栏单元测试`
- **最小改动原则**：每个 Pull Request 尽量聚焦单个功能或缺陷修复，附带对应的行为级单元测试或集成测试。

---

## 提交前必跑检查清单

在提交代码或发起 Pull Request 前，请确认以下全部命令退出码均为 `0`：

```bash
# 1. 静态隐私与红线审计（必跑）
npm run audit:privacy

# 2. 主工程 TypeScript 类型检查（必跑）
npm run typecheck

# 3. E2E 工程 TypeScript 类型检查（必跑）
npx tsc -p e2e/tsconfig.json --noEmit

# 4. 全部单元测试与集成测试（必跑）
npm test

# 5. 全量产物构建校验（必跑）
npm run build
```

如修改了端到端交互、打包配置或桌面原生集成逻辑，请额外执行：

```bash
# 端到端测试（依赖 npm run build 产物）
npx vitest run --config e2e/vitest.config.ts

# Windows 安装包与便携版构建验证（本地无签名证书时可设 CSC_IDENTITY_AUTO_DISCOVERY=false）
npm run dist:win
```
