# Pulse C (Pure-C Clash Core + CUI Desktop Client)

`c-cui` 分支基于原 C 分支代码，使用纯 **C11** 完整重写 Clash 核心引擎，并集成零依赖原生跨平台 UI 库 [CUI](https://github.com/yappologistic/CUI)（`third_party/cui`），构建轻量、无 WebView/Electron 依赖的跨平台代理客户端（支持 Windows / Linux / macOS）。

## 核心特性

### 1. 纯 C 重写 Clash 引擎 (`libpulse_clash_core`)
- **标准 Clash YAML 解析器** (`src/clash/yaml_parser.c`)：纯 C 零第三方 YAML 依赖，支持块状与流式（`{ ... }` / `[ ... ]`）语法、Unicode `\U`/`\u` Emoji 节点名解码、字符串/数字端口、`proxies`、`proxy-groups`、`rules`、`hosts`、`dns`。
- **完整代理出站协议**：
  - `Shadowsocks` (AEAD TCP)
  - `VMess` (TCP / TLS + WebSocket)
  - `VLESS` (TCP / TLS + WebSocket)
  - `Trojan` (TLS / TLS + WebSocket)
  - `Hysteria2` (QUIC + HTTP/3，当构建环境具备 OpenSSL QUIC + `libnghttp3` 时自动启用)
  - `AnyTLS` / `TUIC` / `ShadowsocksR`
  - `SOCKS5` / `HTTP` 上游出站 (`src/outbounds/socks_http.c`)
  - `DIRECT` / `REJECT`
- **Clash 策略组与分流规则引擎** (`src/clash/rules.c`、`src/clash/hosts.c`)：
  - 策略组：`select`、`url-test`、`fallback`、`load-balance`、`relay`（及自动生成的 `GLOBAL` 组）
  - 规则类型：`DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR`、`IP-CIDR6`、`SRC-IP-CIDR`、`GEOIP`（内置标准 MaxMind DB v2 `Country.mmdb` 解析器 `src/core/mmdb.c`）、`DST-PORT`、`SRC-PORT`、`NETWORK`、`PROCESS-NAME`、复合逻辑规则 `AND` / `OR` / `NOT` 以及 `MATCH`
  - 静态 `hosts` 映射：支持精确 / `+.` / `*.` / `.` 匹配、多 IP、以及链式 CNAME 别名解析与环路保护
  - 实时路由模式切换：`rule` / `global` / `direct`
- **多协议入站与运行时** (`src/clash/engine.c`)：
  - 并发 `mixed-port`（自动识别 HTTP 转发 / HTTPS CONNECT / SOCKS5）、独立 `port` / `socks-port`
  - 实时上传/下载速率采样、60 秒流量趋势历史、活动连接追踪与单条/全部断开
  - 真实端到端并发节点延迟测试（基于本地 loopback socket pair 穿过目标代理发起真实 HTTP 204 探测）
  - 2000 条环形日志缓冲区与实时订阅分发
- **Clash 兼容 HTTP RESTful 控制端** (`src/clash/controller.c`)：
  - 支持 CORS 与 `Authorization: Bearer <secret>` / `?token=<secret>` 鉴权
  - `GET /`、`GET /version`、`GET/PATCH/PUT /configs`、`GET /proxies`、`PUT /proxies/:name`、`GET /proxies/:name/delay`、`GET /rules`、`GET/DELETE /connections`、`GET /traffic`
  - **共享端口流式访问日志**：`GET /logs/recent`（支持纯文本、JSON、`?stream=1` 实时 chunked 流、`?format=sse`、`?format=ndjson` 以及 `level`/`source`/`tail` 过滤）
- **订阅管理与系统代理** (`src/clash/profiles.c`、`src/clash/sysproxy.c`)：
  - 持久化 `store.ini` 配置存储、HTTPS/HTTP 订阅下载（OpenSSL + 代理 + 重定向 + `Subscription-Userinfo` 流量解析）、`Country.mmdb` 自动发现
  - 跨平台系统代理设置（Windows WinINet/Registry、macOS `networksetup`、Linux `gsettings`）

### 2. 原生跨平台 CUI 桌面端 (`pulse_cui`)
- 基于 `third_party/cui`（Win32 / Cocoa / X11 原生窗口，OpenGL/GPU + 软件渲染自动回退，内置系统 CJK 字体回退）
- 7 个完整页面：**仪表盘**（KPI + 实时流量图 + 快捷开关 + 最新日志）、**代理节点**（分组切换 + 节点卡片网格 + 单独/批量测速）、**订阅与配置**（订阅链接导入/更新/流量进度 + 本地 YAML 文件选择器）、**分流规则**（规则搜索 + 实时域名路由命中测试器）、**活动连接**、**实时日志**（与控制端共享 HTTP 流式日志栏 + 级别筛选 + 暂停/继续流）、**偏好设置**（端口/控制端/Secret/GeoIP 路径/跟随系统·浅色·深色主题与主题色）

### 3. 命令行与兼容产物
- `pulse_cui`：原生跨平台图形客户端（亦支持 `--config <yaml>`、`--data-dir <dir>`、`--dark`、`--screenshot-dir <dir>`）
- `pulse_clash`：无界面纯 C Clash CLI 运行器
- `vless_proxy`：保留原 C 分支兼容 CLI 工具
- `pulse_tests`：CTest 自动化单元与集成测试套件

## 目录结构

```text
src/
  clash/          # 纯 C Clash 引擎（YAML解析、hosts、规则引擎、策略组、运行时、REST控制端、订阅、系统代理）
  core/           # 跨平台网络封装、核心数据结构、MaxMind DB v2 GeoIP 解析器 (mmdb.c)
  outbounds/      # SS / VMess / VLESS / Trojan / Hysteria2 / AnyTLS / SOCKS5 / HTTP 出站实现
  inbounds/       # 兼容入站模块
  manager/        # 原 C 分支 TOML 配置管理（供 vless_proxy 使用）
  app/            # pulse_clash CLI (clash_cli.c) 与原 vless_proxy 入口
  ui/             # CUI 跨平台桌面应用 (pulse_cui.c)
tests/            # CTest 单元测试与端到端集成测试 (test_clash.c)
third_party/cui/  # CUI 原生跨平台 UI 库子模块
```

## 构建指南

克隆时请包含子模块：

```bash
git clone --recurse-submodules -b c-cui <repo-url>
```

### Windows (MSYS2 MinGW64 + CMake + Ninja)

```powershell
cmake -S . -B build-windows -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build-windows
ctest --test-dir build-windows --output-on-failure
```

构建产物位于 `bin/`：`pulse_cui.exe`、`pulse_clash.exe`、`vless_proxy.exe`、`pulse_tests.exe`。

### Linux (Ubuntu / Debian)

```bash
sudo apt-get install -y build-essential cmake ninja-build pkg-config \
  libssl-dev zlib1g-dev libx11-dev libxcursor-dev libxrandr-dev \
  libxi-dev libxext-dev libgl1-mesa-dev libfontconfig1-dev
cmake -S . -B build-linux -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build-linux
ctest --test-dir build-linux --output-on-failure
```

### macOS

```bash
brew install cmake ninja pkg-config openssl@3
cmake -S . -B build-macos -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DOPENSSL_ROOT_DIR="$(brew --prefix openssl@3)"
cmake --build build-macos
ctest --test-dir build-macos --output-on-failure
```

## 快速运行

### 启动图形界面 (`pulse_cui`)

```bash
./bin/pulse_cui
# 或直接预载入指定 Clash YAML 配置：
./bin/pulse_cui --config /path/to/config.yaml
```

### 启动命令行版 Clash 核心 (`pulse_clash`)

```bash
./bin/pulse_clash -f /path/to/config.yaml -p 7890 -c 127.0.0.1:9090 -m /path/to/Country.mmdb
```

访问实时流式日志接口：

```bash
curl -N "http://127.0.0.1:9090/logs/recent?stream=1"
```
