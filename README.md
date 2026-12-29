# Pulse C 2.0 (100% Pure-C Clash Core + TUN + Native CUI Desktop Client)

`c-cui` 分支使用纯 **C11** 完整重写 Clash 代理核心与 **TUN 虚拟网卡协议栈**，并集成零依赖原生跨平台 UI 库 [CUI](https://github.com/yappologistic/CUI)（`third_party/cui`），将 Pulse 全部桌面功能完整移植到单进程、无 WebView/Electron 的原生应用中（仅 ~1.4 MB，运行时内存 ~42 MB）。

**架构亮点：UI 与代理内核同进程运行，默认完全无需控制端口！** 界面所有操作（切换节点、模式切换、实时测速、流量曲线、活动/已关闭连接、实时日志流、TUN 启停、热重载）均直接通过内存指针与互斥锁调用纯 C 内核 API，零 HTTP 开销、零端口冲突（如确需外接面板，仍可在「设置」中按需开启可选 HTTP 控制端）。

## 核心功能一览

### 1. 100% 纯 C 重写 Clash 代理内核 (`libpulse_clash_core`)
- **全协议出站实现（零 Stub）**：
  - `Shadowsocks` (AEAD TCP)
  - `ShadowsocksR` (`src/outbounds/shadowsocksr.c`，AES-CFB/CTR、ChaCha20、RC4-MD5、`http_simple`)
  - `VMess` (`src/outbounds/vmess.c`，完整支持 **VMess AEAD `alterId=0`** 与兼容旧头、TCP / TLS + WebSocket)
  - `VLESS` (TCP / TLS + WebSocket)
  - `Trojan` (TLS / TLS + WebSocket)
  - `Hysteria2` (OpenSSL QUIC + HTTP/3)
  - `TUIC v5` (`src/outbounds/tuic.c`，基于 OpenSSL QUIC)
  - `AnyTLS` / `SOCKS5` / `HTTP` 上游出站 / `DIRECT` / `REJECT`
- **真实多跳代理链**：支持 `relay` 策略组与节点 `dialer-proxy` 递归链式拨号，可将任意协议节点串联组合，并支持将创建的代理链直接添加到任意目标分组。
- **纯 C YAML / Hosts / 分流规则 / GeoIP**：
  - 零第三方 YAML 依赖解析器（支持块状/流式语法、`\U`/`\u` Emoji 节点名、`tun:`、`dns:`、`hosts:`、`proxies:`、`proxy-groups:`、`rules:`）。
  - 完整 15 类规则：`DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR`、`IP-CIDR6`、`SRC-IP-CIDR`、`GEOIP`（内置标准 MaxMind DB v2 `Country.mmdb` 解析器 `src/core/mmdb.c`）、`DST-PORT`、`SRC-PORT`、`NETWORK`、`PROCESS-NAME`、`AND` / `OR` / `NOT`、`MATCH`。
  - 8 线程并发批量节点延迟测速、实时活动/已关闭连接追踪、本地进程名识别（Windows `GetExtendedTcpTable`）、进程内存统计。

### 2. 100% 纯 C TUN 虚拟网卡 + Fake-IP DNS (`src/clash/tun_*.c`, `dns.c`)
- **纯 C 用户态 L3/L4 协议栈** (`src/clash/tun_stack.c`)：不依赖 Go/gVisor，原生实现 IPv4、ICMP Echo、UDP DNS 劫持/NAT 及完整 RFC 793 TCP 状态机（含 RTO 重传队列与窗口控制），直接桥接至进程内 Clash 路由引擎。
- **内置 Fake-IP DNS 引擎** (`src/clash/dns.c`)：拦截 `any:53` DNS 查询，优先命中静态 `hosts`，为外网域名分配 `198.18.0.10+` Fake-IP，TUN TCP 连接建立时自动反查原始域名参与 Clash 域名分流。
- **全平台虚拟网卡驱动 + 物理出口网卡绑定防回环**：
  - **Windows 双模式**：**Wintun（推荐）**（内置 `assets/tun/wintun_amd64.dll.gz` 自动解压）与 **TAP-Windows6（OpenVPN WHQL）**（内置 `assets/tun/tap_windows_installer.exe.gz` 自动安装），自动配置 IP/MTU/DNS 与 `0.0.0.0/1 + 128.0.0.0/1` 默认路由并在退出时自动清理。
  - **Linux / macOS**：原生 `/dev/net/tun` 与 `utun` 支持。

### 3. 原生跨平台 CUI 桌面端 (`pulse_cui`) — 完整 8 页面 + 6 弹窗
1. **仪表盘**：实时上传/下载速率、内存占用、60 秒流量面积图、系统代理/TUN/局域网快捷开关、实时日志预览。
2. **代理节点**：策略组切换、排序（默认/延迟/名称）、搜索、8 线程并发测速、**添加自定义节点**、**创建代理链并注入目标分组**、**分组节点管理**。
3. **订阅与配置**：URL 订阅导入/更新（支持代理与流量/到期解析）、本地 YAML 导入、**YAML 源码编辑器**、**可视化自定义规则编辑器（增删改排序 + `no-resolve`）**、重命名与链接编辑。
4. **分流规则**：规则搜索过滤与实时域名/IP 路由命中测试器。
5. **活动连接**：**活动中 / 已关闭**双标签页、排序、搜索、进程名与入站类型显示、单条/全部断开。
6. **实时日志**：进程内零端口实时日志流（支持级别筛选、搜索、暂停/继续、清空；开启可选 API 后亦提供浏览器流式地址）。
7. **TUN 虚拟网卡**：`Country.mmdb` 状态/一键下载、UAC 管理员一键提权、Wintun / TAP-Windows6 双驱动切换、自动路由/自动检测/物理出口网卡选择、高级参数（网卡名/CIDR/MTU/DNS 劫持）。
8. **偏好设置**：端口、测速地址、日志级别、开机自启、关闭最小化到系统托盘、可选外部 HTTP 控制端开关（默认关闭）、外观主题与强调色、纯 C WebDAV 备份上传/恢复。

## 构建与运行

```bash
git clone --recurse-submodules -b c-cui <repo-url>

# Windows (MSYS2 MinGW64 + CMake + Ninja)
cmake -S . -B build-windows -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build-windows
ctest --test-dir build-windows --output-on-failure

# 启动桌面端（内置内核，零控制端口）
./bin/pulse_cui.exe

# 启动命令行版（如需启用控制端请加 -c 127.0.0.1:9090）
./bin/pulse_clash.exe -f config.yaml -p 7890 -m Country.mmdb
```
