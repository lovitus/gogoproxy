# GoProxy v15.2 开源兼容实现

> 纯 Go 单二进制、零商业锁、全量可审计、默认安全加固且经端到端互操作与 24 维性能基准实测验证的 GoProxy `v15.2` 开源兼容实现。

本项目以 `snail007/goproxy` `v15.2` 免费版和[原项目中文手册](readme-original-project-cn.md)为功能参考，面向需要完整非商业代理/转发/内网穿透/DNS/透明代理能力、同时追求**可自主源码构建、跨平台静态二进制、高性能与现代安全默认值**的开发者与运维团队。原手册同时涉及上游免费版和商业版，不构成本项目逐项、逐字节兼容的承诺。

> [!IMPORTANT]
> **部署前请先阅读[不支持范围与验收边界](UNSUPPORTED.md)及[延期任务清单](postponed-tasks.md)。** 特定闭源产品的专有互通协议（如官方 ProxyAdmin Cluster v2.3 专有管理协议、商业授权体系、专有 `tou` 传输、与原版混用 P2P 专有加密流等）不作为支持承诺；`sps --luminati` 与 `http`/`socks`/`sps` 上级 URL 中的 `luminati=true` 会明确拒绝，不能作为已实现的供应商协议。不要把某次验收通过解释为所有场景均已成熟或不存在安全缺陷。

---

## 核心亮点

- **纯 Go 单二进制、跨平台静态构建**：基于 Go 1.26（`CGO_ENABLED=0`，`with_gvisor` 标签）构建，无外部运行时依赖，支持 Linux（`amd64`/`arm64`）、macOS（`arm64`/`amd64`）与 Windows（`amd64`），同时支持 `@configfile` 嵌套配置展开与 `file://`/`base64://`/`str://` 灵活规则加载。
- **零拷贝 `splice(2)` 高性能数据面**：`ReaderConn`/`upstreamConn`/`countedConn` 完整保留 Linux 内核 `splice(2)` 零拷贝通路，配合 32 KiB/64 KiB `sync.Pool` 缓冲池、SOCKS5 UDP 关联与直连套接字缓存（**`2.78x`** 加速），以及优化的 KCP（**`8.58x`**）与 Mux-UDP（**`8.06x`**）实现；Shadowsocks UDP 实测 **`+0` FD 泄漏**（原版泄漏 `+419`）。
- **完整免费内置高级能力**：原版 `v15.2` 免费版受商业锁限制的多项通用能力——包括 `http` 的 6 种负载均衡算法（含 `batch` 并发竞速）、`http -a`/`--auth-file`/`--auth-url`/`--only`/`--ip-allow`/`--ip-limit`/`--max-conns`、`socks --jumper`、以及现代传输 `quic` / `h2` / `h2c`、Linux `tun`（`system`/`mixed`/`gvisor`）与独立 `p2p`——在本项目中**全部免费开源内置**。
- **经实测验证的互操作与 24 维基准**：在隔离 Linux 回环容器中通过 611/611 全量 `scope=supported` 功能与 `U <-> L` 互操作验收，并在同一候选构建上完成 21 场景核心性能对照 + `ssh` + `tun` + `redir` 全部 **24 维基准实测**（详见 [`docs/BENCHMARKS.md`](./docs/BENCHMARKS.md)）。
- **默认安全加固（Secure by Default）**：
  - TLS 强制 ≥ TLS 1.2，12 个 TLS 子命令全线支持 `--ca` 自定义 CA 校验与双向 mTLS / 证书指纹锁定；
  - `-T ssh` 严格校验 `known_hosts` 或 `--ssh-known-hosts` / `--ssh-host-key-sha256` 主机指纹，拒绝中间人篡改；
  - `https://` / `socks5s://` `--jumper` 强制使用系统根证书校验跳板 TLS 证书；
  - `http`/`socks`/`sps`/`tcp` 默认 `--max-conns-rate=20` 防突发连接耗尽（压测或高并发业务传 `--max-conns-rate 0`）；
  - `--debugger 6060` 纯端口默认绑定 `127.0.0.1:6060`、`--daemon` 同步预校验就绪握手、访问/IP 过滤失败采用 Fail-Closed 策略。

---

## 文档导航中心

| 文档 | 内容定位 | 适用读者 |
| --- | --- | --- |
| [**配置与命令行参数完整参考手册**](./docs/CONFIGURATION.md) | 全部 **19 个一级子命令**（含 `tools` 4 个二级子命令）、18 种上级 URL Scheme、Query 覆盖、10 种传输协议、12 个样本规则文件与 HTTP/JSON 回调契约（逐项对照 Go 源码核验） | 需要精确查阅标志、默认值与格式规范的用户 |
| [**全场景实战手册（15 章 Cookbook）**](./docs/SCENARIOS.md) | 覆盖原手册全部 18 章场景与本实现新增能力（加密级联、SOCKS5 UDP、`sps` 互转、多路复用/多连接/P2P 穿透、Linux `REDIRECT`/`TUN`、GeoIP/GeoSite 分流、6 种 LB、DNS、`rhttp` 镜像、回调/Agent、IPv6 与 pprof） | 搭建与排查生产拓扑的开发者与运维人员 |
| [**24 维性能基准与对照报告**](./docs/BENCHMARKS.md) | 官方 `v15.2` (`U`) vs 本项目 (`L`) 全 24 维实测吞吐/RPS/p95/FD 数据、SHA-256 完整溯源、优化剖析与隔离容器复现步骤 | 评估生产性能、稳定性与资源开销的架构师 |
| [**不支持范围与验收边界**](./UNSUPPORTED.md) | 明确排除的闭源商业协议/专有行为（`--luminati`、`tou`、ProxyAdmin Cluster v2.3 等）、保留的安全差异与 `supported`/`vendor` 验收契约 | **部署前必读**，避免误用非承诺边界 |
| [**延期任务清单与向后兼容契约**](./postponed-tasks.md) | 商业特性延期清单、10 组非商业增强完成状态以及刻意固定的 5 项向后兼容契约 | 关注兼容差异与升级迁移的团队 |
| [**原项目中文参考手册（归档）**](./readme-original-project-cn.md) | 上游 `snail007/goproxy` 原始中文手册原文保留（涉及排除项时以 `UNSUPPORTED.md` 与 `docs/CONFIGURATION.md` 为准） | 对照原版习惯命令的历史用户 |

---

## 全景能力矩阵

### 全部 19 个子命令总览

完整参数说明见 [`docs/CONFIGURATION.md`](./docs/CONFIGURATION.md#11-命令结构与全部-19-个子命令总览)，场景编排见 [`docs/SCENARIOS.md`](./docs/SCENARIOS.md)。

| 分类 | 子命令 | 核心职责 | 典型能力与特性 |
| --- | --- | --- | --- |
| **正向与全能代理** | `http` | HTTP / HTTPS 正向代理 | 智能路由、GeoIP/GeoSite、6 种 LB、Basic/文件/API 认证、ACL、单连接/总限速 |
| **正向与全能代理** | `socks` | SOCKS5 代理 | TCP + 可选 `UDP ASSOCIATE`、共享/固定 UDP 端口（含 IPv6）、`--udp-port-cache` 缓存 |
| **正向与全能代理** | `sps` | 全能协议入口与互转 | 单端口同时识别 HTTP/SOCKS5/Shadowsocks，支持 SS/VMess/Trojan 上级、`--ssudp`、`--redir` |
| **四层转发** | `tcp` | TCP 端口转发 | 多传输封装、附加流加密/Snappy 压缩、端口镜像、跳板、分层限速与 LB |
| **四层转发** | `udp` | UDP 端口转发 | 空闲流自动回收、经 TCP/TLS/KCP 上级隧道封装、故障切换 |
| **内网穿透（多路复用）** | `bridge` / `server` / `client` | 单链路多路复用内网穿透 | TCP & UDP 穿透、`--c` Snappy 压缩（含 UDP）、`ptcp://`/`pudp://` P2P 打洞直连、ProxyAdmin Free `--server-id` |
| **内网穿透（多连接）** | `tbridge` / `tserver` / `tclient` | 独立多连接内网穿透 | 支持默认 TLS 与明文 `-t tcp` / `-T tcp` 扩展、TCP & UDP 多路由与独立 KCP P2P |
| **P2P 与透明网络** | `p2p` | 独立 STUN P2P 转发 | RFC 5780 STUN UDP 打洞 + KCP 加密 TCP 隧道、`-f`/`--forever` 守护 |
| **P2P 与透明网络** | `tun` | Linux TUN 虚拟网卡透明代理 | `system` / `mixed` / `gvisor` 三协议栈、TCP/UDP 直连或认证 SOCKS5 上级、`--auto-route` 与退出回滚 |
| **DNS 与反向代理** | `dns` | 安全 DNS 代理 | 同端口 TCP+UDP 监听、持久化缓存（`-f`）、精确/通配规则分流、上游认证防泄漏 |
| **DNS 与反向代理** | `rhttp` | HTTP / HTTPS 反向代理与站点镜像 | 命令行快捷模式或 `rhttp.toml` 多域名 SNI、`bind-path`/403 正则拦截、`batch` 负载 |
| **运维与诊断工具** | `agent` | 远端托管代理 | 对接自建 HTTP(S) JSON 控制器管理本地子代理生命周期（支持跳板与 TLS 校验） |
| **运维与诊断工具** | `keygen` | ECDSA P-256 证书签发 | 毫秒级生成自签名 CA 与子证书链，拒绝覆盖已有密钥 |
| **运维与诊断工具** | `tools` | 诊断工具箱 | 含 4 个子能力：`port`（端口探测）、`ip`（默认出口 IP）、`nattype`/`nat`（STUN NAT 类型）、`s5udp`（SOCKS5 UDP 端到端诊断） |
| **运维与诊断工具** | `update` | 安全自更新 | 校验 Release 资产或自定义 `--url` 的 SHA-256 摘要并原地升级与失败回滚 |

### 10 种传输协议支持矩阵

详细安全模型、加密算法与调优参数见 [`docs/CONFIGURATION.md`](./docs/CONFIGURATION.md#33-全部-10-种传输协议与安全加密配置)。

| 传输协议 | 底层承载 | 监听 (`-t`) | 拨号 (`-T`) | 支持 `--jumper` | 适用子命令 | 核心特性 |
| --- | --- | --- | --- | --- | --- | --- |
| `tcp` | TCP | 是 | 是 | 是 | `http`/`socks`/`sps`/`tcp`/`udp`(仅`-T`)/`bridge`/`server`/`client`/`tbridge`/`tserver`/`tclient`/`dns`(仅`-T`) | 明文 TCP；可叠加 `-z`/`-Z` AES 加密与 `-m`/`-M` Snappy 压缩 |
| `tcps` | TCP | 是 | 是 | 否 | `http`/`socks`/`sps`/`tcp`/`bridge`/`server`/`client` | v15.2 兼容流密码（13 种算法，默认 `aes-192-cfb`） |
| `tls` | TCP + TLS 1.2+ | 是 | 是 | 是 | 全部 12 个 TLS 子命令 | 默认双向 mTLS / 证书指纹锁定；支持 `--ca` 与单向 TLS |
| `kcp` | UDP + KCP + smux | 是 | 是 | 否 | 全部 12 个子命令 + `p2p` | 13 种加密 + FEC 纠错 + 5 种预设模式 + smux 会话池 |
| `ws` | TCP + WebSocket | 是 | 是 | 是 | `http`/`socks`/`sps`/`tcp`/`bridge`/`server`/`client` | HTTP Upgrade + 13 种流加密 + 自定义路径/Query 透传 |
| `wss` | TLS + WebSocket | 是 | 是 | 是 | 同 `ws` | TLS 1.2+ 承载 `ws`，默认要求客户端证书（`--local-tls-single` 可切单向） |
| `quic` | UDP + QUIC (TLS 1.3) | 是 | 是 | 否 | `http`/`sps` | 原生 TLS 1.3 加密、支持 `--ca` 与单向 TLS |
| `h2` | TLS + HTTP/2 | 是 | 是 | 是 | `http`/`sps` | ALPN `h2` 多路复用流传输（`MaxConcurrentStreams=256`） |
| `h2c` | TCP + 明文 HTTP/2 | 是 | 是 | 是 | `http`/`sps` | 兼容 Prior-Knowledge 与 HTTP/1.1 `Upgrade: h2c` |
| `ssh` | TCP + SSHv2 | 否 | 是 | 否 | `http`/`socks`/`sps` | RFC 4254 `direct-tcpip`（仅 TCP）；严格主机密钥校验 |

---

## 快速开始

### 1. 获取或从源码编译

从 [GitHub Releases](https://github.com/lovitus/gogoproxy/releases) 下载对应平台压缩包（解压即得 `proxy`、样本配置与文档），或使用 Go 1.26+ 本地源码编译（推荐启用 `with_gvisor` 以支持 `tun --stack gvisor`/`mixed`）：

```sh
git clone https://github.com/lovitus/gogoproxy.git
cd goproxy
CGO_ENABLED=0 go build -tags=with_gvisor -trimpath -ldflags='-s -w' -o proxy .
./proxy --version
```

### 2. 五个高频场景一行命令示例

```sh
# 1) 启动带认证的 HTTP/HTTPS 正向代理（解除默认每秒 20 新连接保护以应对高并发）
./proxy http -t tcp -p 127.0.0.1:8080 -a alice:StrongPass123 --max-conns-rate 0

# 2) 启动支持 TCP + 共享端口 UDP 的 SOCKS5 代理，并用内置工具一键验通 UDP
./proxy socks -t tcp -p 127.0.0.1:1080 --udp --udp-port 0 --bind-listen --max-conns-rate 0
./proxy tools -a s5udp --s5addr 127.0.0.1:1080 --s5dns 8.8.8.8:53 --s5domain example.com

# 3) 单端口全能代理（sps）接入 HTTP/SOCKS5/Shadowsocks，并转换至上游 Shadowsocks AEAD 节点
./proxy sps -t tcp -p 127.0.0.1:8888 -S ss -H aes-256-gcm -J "YourSecretKey" -P 203.0.113.10:8388 --max-conns-rate 0

# 4) ECDSA P-256 毫秒级签发证书 + 启动 mTLS 加密级联 HTTP 代理（服务端与客户端）
./proxy keygen -C proxy
./proxy http -t tls -p :8443 -C proxy.crt -K proxy.key --max-conns-rate 0
./proxy http -t tcp -p 127.0.0.1:8080 --always -T tls -P 203.0.113.10:8443 -C proxy.crt -K proxy.key --max-conns-rate 0

# 5) 安全同端口 TCP+UDP DNS 代理（开启持久化缓存与后台同步预校验守护）
./proxy dns --default system -p 127.0.0.1:5353 -f dns-cache.dat --daemon
```

更多生产编排（内网穿透、P2P 断桥直连、Linux `TUN`/`REDIRECT`、GeoIP/GeoSite 分流、6 种 LB、`rhttp` 站点镜像、回调鉴权与 pprof 诊断）请参阅 [`docs/SCENARIOS.md`](./docs/SCENARIOS.md)。

---

## 性能基准摘要

以下精选 **12 项代表性实测指标**，全部取自同一 `v15.2.1-rc12` 候选二进制（SHA-256 `a9ab232a...6449c02`，`build.yml` Run `51752325659`）在 GitHub Actions 离线隔离容器（Run `51754191889`，21/21 PASS，总耗时 `83.5s`）、Linux 私有网络命名空间（`redir` Run `51752959170`、`tun` Run `51752967058`）与本地 OpenSSH 回环（Run `51752325659`）的真实端到端压测（所有流量均完成 100% SHA-256 或逐包校验）。完整 **24 维实测表、全量 SHA-256 溯源、优化原理与复现命令**见 [**`docs/BENCHMARKS.md`**](./docs/BENCHMARKS.md)。

| # | 代表性测试维度 | 官方 `v15.2` (`U`) | 本项目 (`L`) | 关键结论 / 倍率 |
| --- | --- | --- | --- | --- |
| 1 | **HTTP CONNECT 吞吐**（32 MiB） | `754.81 MB/s` | `715.71 MB/s` | `0.95x`，零拷贝通路保留，FD `+0` |
| 2 | **SOCKS5 TCP 吞吐**（32 MiB） | `697.94 MB/s` | **`718.38 MB/s`** | **`1.03x`**，FD `+0` |
| 3 | **SOCKS5 UDP 缓存加速**（`--udp-port-cache`） | `19174.2 PPS` | `16908.7 PPS` (p95 `0.34 ms`) | 相对非缓存（`6091.5 PPS`）实测 **`2.78x`** 加速 |
| 4 | **SPS Shadowsocks `aes-256-gcm`**（TCP / UDP） | `602.49 MB/s` / `8653.5 PPS` | **`702.79 MB/s`** / **`11021.0 PPS`** | **`1.17x`** / **`1.27x`**；UDP FD 增量 **`+0`**（原版泄漏 **`+419`**） |
| 5 | **2 跳加密/压缩流传输**（`tls` / `ws` / `aes+snappy`） | `433.13` / `287.09` / `255.85 MB/s` | **`589.42`** / **`535.36`** / **`488.37 MB/s`** | **`1.36x` / `1.86x` / `1.91x`**，均 FD `+0` |
| 6 | **KCP 与现代协议**（`kcp` / `quic` / `h2` / `h2c`） | KCP `14.94 MB/s`（其余 L 扩展） | KCP **`128.09`** / QUIC **`330.52`** / H2 **`499.03`** / H2C **`596.24 MB/s`** | KCP **`8.58x`**；现代协议全线 FD `+0` |
| 7 | **多路复用内网穿透**（TLS TCP / Mux UDP） | TLS `BASELINE_FAIL` / UDP `389.5 PPS` | TLS **`546.29 MB/s`** / UDP **`3141.2 PPS`** | Mux-UDP **`8.06x`**（p95 `0.31 ms`）；`--c` 压缩仍达 `3036.4 PPS` |
| 8 | **P2P 断桥真直连**（`SIGSTOP` 冻结 Bridge） | —（仅测 LLL） | `ptcp://` **`86.17 MB/s`** / `pudp://` **`14635.3 PPS`** | Bridge 内核冻结确认真直连（UDP p95 `0.40 ms`） |
| 9 | **DNS 代理**（UDP 缓存 / 转发+hosts / TCP） | `31542.5` / `19748.7` / `6035.1 QPS` | **`38558.1`** / **`25476.6`** / **`6505.9 QPS`** | **`1.22x` / `1.29x` / `1.08x`**，缓存 p95 降至 **`0.23 ms`** |
| 10 | **Linux 透明代理**（`tun gvisor` & `redir`） | —（仅测 L） | `tun gvisor` **`738.28 MB/s`** / **`10469.2 PPS`**；`sps --redir` **`342.62 MB/s`** | `tun` TCP/UDP 双栈高吞吐（p95 `0.12 ms`）；`http` REDIRECT `240.05 MB/s` |
| 11 | **OpenSSH 隧道**（`-T ssh`，Ed25519 指纹校验） | —（严格主机密钥校验） | `http` **`280.29 MB/s`** / `socks` **`299.76 MB/s`** | 8 MiB 随机流各 `0.03s` + 精确计费 + 变更密钥拒绝 |
| 12 | **安全治理与 CLI 延迟**（缓存鉴权 / 限速 / `keygen`） | `keygen` `189.8 ms` / `s5udp` `75.3 ms` | `--auth-cache` **`4220.2 RPS`** (实测 `1` 次回调) / `-l 4M` **`4.00 MB/s`** / `keygen` **`4.6 ms`** | 缓存门禁 `1..4` 次（实测 `1` 次）；令牌桶稳态精确 `4.00 MB/s` (`2.00s`)；`keygen` 快 **41x**、`s5udp` (`4.4 ms`) 快 **17x** |

---

## 参数契约、安全默认与兼容性验证记录

> 以下章节完整记录本实现与原版 `v15.2` 的行为契约、参数细节、安全默认与实测互操作证据，供生产部署与发布核对查阅。

HTTP 命令的 `-g` 按原中文手册表示网关公网地址，用于绕过上级并保护 NAT 回环。出口回环检测的扩展参数使用长格式 `--local-bind-ips`，这个参数在 HTTP、SOCKS5 和 SPS 中都可重复指定。

## 发布包核对

`v15.2.0` 与 `v15.2.1-rc1` 均为预发布。RC1 的五个二进制来自构建 `50759683270` 的提交 `c7d494f`，但远端 RC1 标签指向 `efbe8a0`。请勿用该标签的源码复现这些二进制，或将 RC1 用作正式部署版本。

手动运行 `build` 时可填写 `candidate_version`，例如 `v15.2.1-rc2`。留空只生成开发快照。打标签时以标签名为准。构建报告列出提交、版本、平台包和 SHA-256。发布前需核对待发布标签指向该构建提交，保留已验证的原始压缩包。构建不会自动发布。

用 `Proxy CLI interop v15.2` 复验时选择 `candidate_source=release` 并填写 `release_tag`。任务校验压缩包摘要、平台、Git 标签对应提交、Go 构建记录和 `proxy --version`。Linux amd64 报告中的 `commit` 是验收代码提交，`candidate_commit` 是程序提交。Windows amd64、macOS arm64 和 Linux arm64 在各自的原生任务中记录所用资产，macOS amd64 只有交叉构建检查。ARM64 从旧版升级到官方免费版的独立检查仍使用专门的测试构建。

发布前可在同一分支选择 `candidate_source=build`，将 `build_run_id` 填为成功的手动 `build` 运行编号，`release_tag` 填为构建时的 `candidate_version`。此模式下载并校验 GitHub Actions 归档，直接使用包里的程序。报告记录构建编号、归档 ID、归档和压缩包的摘要。归档过期、跨分支、版本不符或缺少平台包都会终止验收。通过后仍需对实际 Release 做发布包核对。

即使还没打标签，验证暂存包时也必须填写预期版本号。例如构建 `50965609905` 配套的 `release_tag` 是 `v15.2.1-rc2`。Linux 任务在身份检查失败时会将具体判据写入摘要与 `identity.txt`。其中 `release-tag-input` 表示预期版本缺失或格式无效，程序尚未进入协议验收。

## SOCKS5 UDP

从发行包运行下面的命令，可以让多个 SOCKS5 会话共享一个由系统分配的 UDP 中继端口。客户端通过 `UDP ASSOCIATE` 取得中继的 IP 和端口。

```sh
./proxy socks -p 127.0.0.1:38080 --udp --udp-port 0 --bind-listen
```

省略 `--udp-port` 时，每次握手单独分配 UDP 套接字。`sps` 的 SOCKS5 入口也支持这两种方式。`--bind-listen` 使用控制连接的入口 IP 作为出口，`--bind-ip` 可以按入口端口另设出口。固定 `--udp-port` 同样支持 IPv6 监听地址（如 `-p [::1]:38080 --udp-port 38081`）。

级联上级 SOCKS5 UDP 时，`socks` 和 `sps` 支持 `--udp-port-cache` 缓存复用到上级的 UDP 关联，并可通过 `--udp-key-rule`（`src` 或 `src-local`）控制缓存键粒度；`sps` 启用 `--ssudp` 时可通过 `--ssudp-addr` 指定独立的 Shadowsocks UDP 监听地址。可使用 `proxy tools -a s5udp --s5addr <host:port> --s5dns <dns:53> --s5domain <domain>`（或子命令 `proxy tools s5udp`）验证 SOCKS5 UDP 转发连通性。

共享端口能取得数据报目的地址时，中继用握手公布的入口 IP 和客户端地址共同匹配会话。同一客户端端口可以同时访问两个不同入口。若同一入口上的一个数据报可能属于多个会话，中继会丢弃该包。流量上报的 `server_addr` 记录收到该包的 UDP 地址。

## Linux TUN

`proxy tun --auto-route --stack system --socks5 127.0.0.1:1080` 将 TUN 流量转给指定的 SOCKS5 服务，支持认证格式 `--socks5 user:pass@127.0.0.1:1080` 与 `--socks5 socks5://user:pass@127.0.0.1:1080`（TCP 与 UDP 均会携带认证凭据）。省略 `--socks5` 时直接连接目标。TCP 应用可以在发送请求后用 `shutdown(SHUT_WR)` 结束上传，再继续读取目标的完整响应。`tun`、`agent` 和 `p2p` 同样支持 `-f`/`--forever` 自动拉起。

## Linux 透明代理

`proxy sps --redir -p :8888 -P http://127.0.0.1:8080` 使用 Linux
netfilter 的原始目标地址转发 TCP 连接。IPv4 使用 `SO_ORIGINAL_DST`，IPv6
使用 `IP6T_SO_ORIGINAL_DST`。两种协议都要求内核重定向规则已经把连接送到
SPS 监听端口，程序不会自行安装 iptables/nftables 规则。非 Linux 系统会在
启动时拒绝 `--redir`。

## 自定义 DNS

`proxy dns -f cache.dat` 指定持久化缓存。Linux 实测中，两个候选进程写入的 A 和 HTTPS 记录都能由 v15.2 原版读回；原版补写的记录也能在候选进程重启后命中。对非标准端口的解析器，原版在 `--forward` 中使用明确的 `IP:端口` 时可以完成这项互通测试。相同环境下只用 `-q IP#端口` 时，原版能读缓存，但未缓存的查询没有到达指定解析器。

`proxy dns -e 4` 表示普通正答缓存空闲 4 秒后过期。一次命中会重新开始计时，所以持续访问的域名可能继续使用旧地址。`-e 0` 使用应答中第一条记录的 TTL 作为空闲时长。首条记录的 TTL 为 0 时，本实现使用 300 秒。客户端收到的记录保留上游给出的 TTL。含 DNSSEC 签名或带 AD 认证标记的应答使用固定到期时间。

Linux 上与 v15.2 免费版对照时，显式 `--forward` 规则下 TTL 为 2、12、47 秒的 A 记录都表现为命中续期。比如 TTL 为 2 秒的两个域名同时首次查询，只在第 1.1 秒再访问其中一个。到第 2.7 秒，再查两个域名时，只有中间没访问过的域名会向上游查询。本项目正常停止再启动后，续期的记录仍可命中。两个进程共享缓存文件时，一个进程续期旧地址，另一个已写入的新地址会保留。

精确域名的 `proxy` 转发规则成功通过上级认证但只收到空答时，会继续执行一次 `--default`：`direct` 直接查询 `-q`，`system` 使用系统解析，`proxy` 再经上级查询一次。通配规则的空答不回退。需要所有请求始终经过上级时，使用 `--default proxy`。

上级拒绝认证、查询连接出错，或精确规则的上级查询尚未全部返回空答时，本项目不转用直连或系统解析。Linux 实测中，v15.2 免费版在精确规则认证失败后仍会执行 `--default direct` 或 `system`，这是本项目保留的认证保护差异。通配规则认证失败时，两个版本均没有向解析器发送查询。

`proxy dns --default system -p 127.0.0.1:5353` 在同一地址和端口接受 UDP 和 TCP 查询。使用 `-p 127.0.0.1:0` 时，两种传输共享系统分配的端口。TCP 客户端可以复用连接。两种入口使用相同的 `--ip-allow`、`--ip-deny`、hosts、转发规则和缓存。启动时需要两个协议的端口都可用。

HTTP、SOCKS5 和 SPS 直连 TCP 目标时，向 `--dns-address` 并行查询 A 和 AAAA。一族查询超时，只要另一族已返回与出口匹配的地址，代理就用这个地址拨号。若查询失败、应答只有 CNAME，或返回的地址都与指定出口的地址族不符，代理会把原域名和端口交给系统拨号。因此系统 DNS 也可能收到该域名。使用指定解析器返回的 IP 拨号失败时，连接错误直接返回。`--dns-ttl` 控制指定解析器的缓存。

独立的 `http` 服务收到 HTTP/1 CONNECT 时，如果首次查询只有 CNAME，系统也查不到原域名，会在同一请求内再查一次。第二次查到地址并连上目标后才返回 200。两次结果都相同时，客户端收到 EOF。相同的持续失败在 v15.2 免费版的普通 TCP SOCKS5 和 SPS HTTP/1 入口表现不同：原版在系统解析完成前就返回连接成功，随后关闭连接。

SPS 的普通 TCP HTTP/1 CONNECT 在认证、访问规则和并发额度检查完成后，如果自定义 DNS 的 A、AAAA 都返回无地址答复且至少一族有 CNAME，会先发送一次 200，再尝试系统解析。系统解析和拨号失败后直接关闭，不再追加 502。受控观测确认原版同样在系统解析完成前返回 200；客户端已发送数据时观察到 RST，未发送数据时是 EOF，因此本实现不靠强制 TCP linger 模拟复位。此时 200 不能作为目标已经连通的证据。单族查询错误、上级认证、改写目标、HTTP/2 和加密入口不走这条提前响应路径。

独立 `socks` 服务的普通 TCP CONNECT 在相同的完整 CNAME-only 答复条件下，按同样的顺序提前发送一次成功码 0，随后才进行系统拨号。发生错误时关闭连接，不追加第二个 SOCKS 答复。认证和访问规则拒绝、经上级代理的连接、加密入口不提前响应；一族 DNS 查询失败时保留原来的晚响应。成功码不代表目标已经连通。

同一域名的缓存过期后，多个连接可能同时刷新。一个刷新收到空答，另一个刷新取得有效地址时，本项目保留有效地址供当前和后续连接使用。

`--dns-interface` 需要同时指定 `--dns-address`。Linux 会尝试把查询套接字绑定到指定网卡。绑定失败时，仍按系统路由访问配置的解析器。macOS 使用系统路由。HTTP 和 SOCKS5 的智能路由会在首次登记目标时保存探测地址，后续 TCP 探测直接连接这个地址。

流量上报接口只有返回 HTTP 204 才确认收到数据。`fast-global` 在网络错误、非 204 响应或请求构造失败时保留未确认的批次，后续定时冲刷或服务停止冲刷会再次尝试。上报仍采用 best-effort 语义，接口长期不可用时不会阻塞代理连接，但响应在服务端已处理后丢失可能导致重复上报，接收端应按自身业务规则去重或保持幂等。

配置多个上级时，`http` 的普通 TCP 心跳通过系统 DNS 解析上级地址。`socks` 和 `sps` 的普通心跳使用 `--dns-address` 指定的解析器，查询失败或没有可用地址会使该轮探测失败。这些心跳直接连接上级。业务请求仍使用配置的跳板、出口和解析器。显式使用 QUIC 的上级通过 QUIC 探测。

`http`、`socks` 和 `sps` 启动时会校验 `--geosite` 文件中的全部规则。遇到非法正则表达式会停止启动，并报告文件名和行号。`--geosite` 可在不指定 `--geo-country` 时独立生效；GeoIP 国家解析遵循配置的 `--dns-address`；`sps` 的 UDP 流量同样应用 GeoIP/GeoSite 规则。

`http`、`socks` 和 `sps` 支持通过 `--hosts` 加载静态域名解析规则。访问控制参数 `--only` / `--stop` 遵循原手册全局规则：裸域名（如 `a.com`）仅精确匹配该域名本身，单级子域通配使用 `*.taobao.com`，多级后缀通配使用 `**.baidu.com`；路由分流参数 `-b` / `-d` 继续保持后缀匹配语义。同时传入 `-F`（`--auth-file`）和 `-a`（`--auth`）时，两者的认证条目会合并生效，不再忽略 `-a`。

## 认证 API 的每秒连接数

`userqps` 和 `ipqps` 分别按用户名和来源 IP 计数。请求进入对应的限额检查时，只要该限额大于零，就会占用当秒的一个序号，包括因这项限额而被拒的请求。假设同一 IP 在一秒内发起三条新连接，API 依次返回 `ipqps=1`、`1`、`2`，则只有第一条通过。第三条的序号已经是 3。下一秒重新计数。匿名 TCP 连接只检查 `ipqps`。

## 并发连接数

中文手册同时描述免费版和商业版。v15.2 免费版的 `http` 命令没有注册 `--auth-file`、`--ip-limit`、`--auth-url` 和 `--max-conns`。本项目按手册提供这四个选项。

`http`、`socks` 和 `sps` 先认证，再依次查找用户文件、IP 文件、API `userconns`、API `ipconns` 中适用于这条连接的正数额度。都没有时才使用 `--max-conns`。例如全局上限为 2、用户文件给某用户 3 个名额时，该用户可保持 3 条连接。这些连接仍计入服务总数。其他没有独立额度的用户，要等服务中的连接数降到 2 以下才能建立新连接。`--max-conns-rate` 单独控制每秒接受的新连接数。

`socks` 和 `sps` 将已建立的 SOCKS5 `UDP ASSOCIATE` 按一条 TCP 控制连接计数。即使建立时 API 没有给出身份额度，之后为同一用户或 IP 下发 `userconns` 或 `ipconns` 时，也会计入仍然存活的关联。控制连接结束即释放名额。手册未规定这项追溯行为，本实现沿用 TCP 隧道的规则。

## 全局调试、守护与调优参数

- **根命令全局参数与版本查询**：根命令注册持久化参数 `--trace`、`--pprof`、`--debugger` 与 `--debug-dir`，且支持在子命令前传入全局长参数（如 `proxy --nolog http -p 127.0.0.1:8080`）或在任意子命令后传入 `--version`（如 `proxy http --version`）。启用 `--debugger 127.0.0.1:6060` 时同时在 `/proxy/.pprof/` 与 `/debug/pprof/` 提供 pprof 调试端点；启用 `--pprof --debug-dir <dir>` 时在进程退出时自动写出 `cpu.prof`、`memory.prof`、`block.prof`、`goroutine.prof` 与 `threadcreate.prof`。
- **`--daemon` 启动预校验**：后台启动父进程会等待子进程完成配置校验并成功绑定监听后再打印 `daemon started, pid: <pid>` 并以 `0` 退出；监听地址或参数非法时直接返回错误信息和非零退出码。
- **HTTP / SPS / LB / 隧道细粒度参数**：
  - `http` 和 `sps` 支持 `--http-header-buffer`（默认 `4096`）、`--http-header-timeout`（默认 `0`，沿用 `--timeout`）与 `--disable-proxy-host`（转发至 HTTP 上级时默认附加 `Proxy-Host` 头，指定后禁用，且绝不向源站泄漏）。
  - `http`、`tcp` 和 `udp` 支持 `-I`/`--check-parent-interval`（秒，设为 `0` 禁用主动健康检查）。
  - `http`、`socks`、`sps`、`tcp` 与 `rhttp` 的 `--lb-method` 均支持 `batch`（并发探活，优先选择最快响应的健康上级）。
  - `tunnel`（`server`/`client`）的 `--c` 压缩同时覆盖 TCP、桥接 UDP 与 P2P UDP 数据流。
  - `http`、`socks` 和 `sps` 在 `-T ssh` 下支持 `--ssh-known-hosts` 与 `--ssh-host-key-sha256` 显式配置远端主机密钥校验。

## 上级和跳板

`proxy http` 使用 `-P` 设置裸 `host:port` 上级时需要显式指定 `-T`。例如 `./proxy http -p 127.0.0.1:38080 -T tcp -P 127.0.0.1:38081`；当全部 `-P` 均带有显式协议 scheme（如 `http://`、`https://`）时可省略 `-T`（默认回退为 `tcp` 并由 scheme 覆盖）。HTTP 的 `--jumper` 接受 `-T tcp`、`tls`、`ws` 和 `wss`，单独配置跳板时也需要指定类型。

`sps` 配置 `--jumper` 时，会在监听前逐个检查 `-P` 的实际传输类型。以 HTTP 上级为例，`httptcps://127.0.0.1:38081` 选择 TCPS，启动时会拒绝这个跳板组合。URL 加上 `?parent-type=tcp` 就会改用普通 TCP，可以连接接受普通 TCP 的上级。只写地址和端口时沿用 `-T`。

`--lb-onlyha` 会继续使用能建立连接的上级。目标经上级返回拒绝时，后续请求仍使用该上级。连接上级本身失败后，下一次请求优先选健康节点。如果所有备用节点都还没有通过探活，则按配置顺序尝试下一个上级。

安全校验与自定义 CA 行为：

- 全部 12 个支持 TLS 的子命令（`http`、`tcp`、`udp`、`bridge`、`server`、`client`、`tbridge`、`tserver`、`tclient`、`socks`、`sps`、`dns`）均支持 `--ca` 指定自定义 CA 证书校验对端证书；`tcp` 另支持 `--parent-tls-single`。
- `-T ssh` 严格按 `~/.ssh/known_hosts`（或 `--ssh-known-hosts` / `--ssh-host-key-sha256`）校验 SSH 服务端主机密钥，不忽略主机密钥验证。
- `https://` 与 `socks5s://` `--jumper` 使用操作系统根证书校验跳板服务端 TLS 证书，不跳过证书校验。

## WSS 与原版互通

本项目的 `http -t wss` 默认要求客户端出示证书。实测 v15.2 免费版的 `http -T wss` 即使指定了 `-C` 和 `-K`，连接本项目的 WSS 监听端时也没有出示客户端证书，默认握手会失败。

允许只验证服务端身份的部署，可以在本项目的监听端显式启用单向 TLS。以下配置已与原版入口完成代理请求和回包。启用后，监听端不会用客户端证书验证接入方身份。

```sh
./proxy http -p 127.0.0.1:38081 -t wss --local-tls-single -C proxy.crt -K proxy.key
```

## TCPS

`http`、`socks`、`sps` 和 `tcp` 可以分别用 `-t tcps` 接受加密 TCP 连接，用 `-T tcps` 连接上级。以下命令在两个终端运行，`TCPS_PASSWORD` 设置为相同的非空值。客户端使用 `127.0.0.1:38080` 作为 HTTP 代理。

```sh
./proxy http -p 127.0.0.1:38081 -t tcps --local-tcps-method aes-128-ctr --local-tcps-password "${TCPS_PASSWORD:?}"
./proxy http -p 127.0.0.1:38080 --always -P 127.0.0.1:38081 -T tcps --parent-tcps-method aes-128-ctr --parent-tcps-password "${TCPS_PASSWORD:?}"
```

`http`、`socks` 和 `sps` 的 `-w/-W` 分别设置本地和上级 TCPS 口令。`tcp` 命令按每一端的传输类型解释短参数。

| `tcp` 的参数 | 本地端 `-t tcp` 或上级端 `-T tcp` | 对应端使用 `tcps` |
| --- | --- | --- |
| `-z` 本地、`-Z` 上级 | 附加加密的密钥 | TCPS 口令 |
| `-m` 本地、`-M` 上级 | 开启压缩 | 指定 TCPS 算法，需要算法名 |

例如，已有客户端使用普通 TCP 加附加加密，而 `127.0.0.1:38081` 已升级为 TCPS，转发端可以这样启动。

```sh
./proxy tcp -p 127.0.0.1:38080 -t tcp -z="${LOCAL_KEY:?}" \
  -P 127.0.0.1:38081 -T tcps -M aes-128-ctr -Z="${PARENT_PASSWORD:?}"
```

`--local-encrypt`、`--parent-encrypt` 始终指定附加加密，`--local-compress`、`--parent-compress` 始终控制压缩。口令形似命令行选项时，用 `=` 连接参数名和值。TCPS 使用 v15.2 的旧式流加密和公开的默认口令。需要证书认证的连接可以选择 `tls`。

## 多连接 TLS 隧道

本项目三端组成的隧道属于支持范围。下列原版混用结果作为兼容性记录保留，不承诺上游专有隧道协议的完整互通，详见[不支持范围](UNSUPPORTED.md)。这不排除标准 TLS 功能。

按中文手册第 4.2 节转发 Web 服务时，`tserver` 监听入口，`tbridge` 负责中转，`tclient` 连接源站。下表是在 Linux 回环网络用同一份 v15.2 生成的证书、默认客户端名称和 HTTP/1.1 GET 请求测得的结果。成功的组合都在源站收到了完整请求，并把源站独立生成的响应传回入口。

| `tserver` | `tbridge` | `tclient` | 实测结果 |
| --- | --- | --- | --- |
| 本项目 | 本项目 | 本项目 | 成功 |
| 本项目 | v15.2 免费版 | v15.2 免费版 | 先前成功，后续同场景复测在源站接受连接后超时，尚不稳定 |
| v15.2 免费版 | 本项目 | v15.2 免费版 | 成功 |
| v15.2 免费版 | v15.2 免费版 | 本项目 | 源站接受 TCP 连接，12 秒内收到 0 字节请求 |
| v15.2 免费版 | v15.2 免费版 | v15.2 免费版 | 源站接受 TCP 连接，12 秒内收到 0 字节请求 |

另一次受控观测让源站先发送随机就绪数据，入口完整收到后才发送相同 GET。全原版在这个顺序下完成了请求和回包，而立即发送 GET 仍超时；全本项目在两种顺序下均通过。这证明全原版路径对收发顺序敏感，尚不能仅据此确定丢失字节的内部位置。就绪数据来自测试源站，不是 HTTP 服务必须提供的功能，不能用这次通过代替普通 Web 请求验收。

## P2P 混用

本项目两端的 P2P、复用、回退和目标隔离属于支持范围。原版混用的加密流和无确认交接属于[不支持的专有协议边界](UNSUPPORTED.md)，下面保留已测事实。

Linux 单目标 TCP 实测中，保持 bridge 在线，本项目的 server 配原版 client、原版 server 配本项目的 client 都能通过中转收到回包。暂停 bridge 做直连验证时，这两种组合都在 UDP 打洞后卡在第一条加密数据流。给混用的两端传相同的 `--kcp-key` 也未能建立直连。三端都用原版或都用本项目时，默认配置下的直连均通过。

本项目的 server 连接 v15.2 原版 client 时，复用的数据流按领取顺序分配。假设目标 A 已收到请求但仍未回包，此时 server 无法从原版协议确认 A 是否已领取这条流。如果目标 B 也有请求，使用自动 `server-id` 的多路由配置可能会为 B 另做一次发现。

在 Linux 回环互通测试中，server 和 client 都用本项目时，bridge 用本项目或 v15.2 原版均可。预热后封住发现端口，两个静默 TCP 目标各自收到了正确回包，关闭其中一条流后另一条仍可用，UDP 也收到了回包。两种组合封口后的新发现请求数均为零。

原版客户端启动时会从临时 UDP 端点做一次发现探测。严格对照的复用和丢包场景在启动 server 之前核对该套接字属于原版 client，单独记录这次答复为 `startup-1`。本项目的 client 没有这项额外额度。单次发现复用场景仍只允许业务两端各获得一次答复，预热后要求 `hellos-after-seal-0`。仅收到回包可能是走了桥接中转，只有暂停 bridge 后仍能收到正确响应才计为直连成功。

从提交 `87978d1` 起，本项目 P2P 使用口令派生的密钥与此前预发布包不同。使用口令的直连两端应同步升级。普通 KCP 的参考实现测试无法证明原版 P2P 加密流互通。`server` 和 `client` 显式使用相同的 16 字节 `--p2p-key-file` 时无需口令派生。

`tserver` 与 `tclient` 的点对点 TCP 转发使用独立的 KCP 连接。目标写完响应并正常关闭时，发送端会在配置的超时内等待最后一批数据得到 KCP 确认，以便丢包后重传。

## ProxyAdmin 流量统计

独立运行 `proxy server` 对接 ProxyAdmin 时，把面板中对应映射的 ID 传给 `--server-id`。2026-12-04 的 GitHub-hosted 验收使用官方 Free v5.3 面板，经过正常验证码登录，在实际页面配置并启动 bridge，再通过表单创建两条 TCP 映射、读取面板签发的 ID 和保存后的参数。没有直接写入数据库来预置用户、会话、映射或计数。

保持面板和原版 client 不变，分别使用原版 v15.2 server 和本项目 `34d14eb` 安装包中的 server 传输双向随机数据。两者测得的逐映射增量均为 82,886 和 146,478 字节；另一条空闲映射的计数不变，两次持久化观测中的增量稳定。不传 `--server-id` 的反例能够转发，但未计入这两条映射；最终总计数严格等于两轮已测增量之和。

[TCP 托管验收记录](https://github.com/lovitus/gogoproxy/actions/runs/47252577358) 中，Free 任务通过，集群任务失败，整体运行未通过。

随后单独完成了[真实 UDP 映射验收](https://github.com/lovitus/gogoproxy/actions/runs/47255237808)，该次运行通过。通过同样的登录和表单流程创建两条 UDP 映射，每条映射使用两个独立发送端各发送两轮随机数据，源站按逆序回包。实际套接字归属确认数据经过原版 client、面板 bridge 和被测 external server，所有回包内容与接收对象正确。每条映射的双向应用负载为 5,132 字节，原版和候选版的面板计费增量均为 5,452 字节。30 秒及随后 60 秒的持久化快照一致，空闲映射不增加，无 ID 反例不计入这两条映射，最终每条映射的累计值均为 10,904 字节。

这些结果覆盖上述 TCP、UDP 映射、正常登录、匿名访问拒绝和外部 server 计费，不代表错误密码拒绝或整个项目的完整验收。UDP 接收窗口内验证了负载和回包对象，不能据此保证最后一轮之后绝无迟到重复包。原始浏览器会话、配置和日志均加密保存，不公开凭据。

## ProxyAdmin 集群

官方 Cluster 的专有管理协议不在支持承诺内。`proxy agent` 的本项目控制接口、受控控制器测试和 TLS/跳板保护继续保留；它们不能替代官方 Cluster 的实际互通验收。

同一次托管观测为未修改的官方 Cluster v2.3 提供了普通网卡、可写的临时配置目录，以及仅限官方授权服务的 HTTPS 出站网络。程序越过了最初的机器环境检查和 DNS 故障，但授权检查返回 `verify fail, t: invalid response`，没有提供 HTTP 服务。现有证据不能将这个错误解释为许可证无效；真实受保护控制器的 agent 生命周期仍未验收。没有修改许可证、伪造机器身份或绕过授权检查。

## 程序更新

托管构建把发布仓库写入程序。`proxy update` 在已安装最新版时跳过下载，`proxy update -f` 强制重装。更新使用发布记录中的平台文件名和 SHA-256。对于上游 v15.2 免费版的 Linux ARM64，缺少通用包名时使用 `proxy-linux-arm64-v8.tar.gz`。其他发布仓库使用自己的平台包。`UPDATE_MIRROR=false` 可指定直接从 GitHub 下载。

## 验收范围

GitHub workflow `Proxy CLI interop v15.2` 使用 `scope=supported` 验证支持范围（包含 `mux` 的 `plain`/`tls`/`kcp` 及 UDP `--c` 压缩、`p2p` 的 `LUL`/`ULU` 断桥直连，以及 `http`/`socks`/`tcp`/`udp`/`sps`/Shadowsocks/`dns`/`rhttp`/`jumper`/`keygen`/`tools -a s5udp`/`--ca`/`--pprof`/`--daemon` 等真实 `U <-> L` 通信与生命周期验证），使用 `scope=vendor` 显式运行包含已知不兼容专有端点混用（如 `p2p` 的 `LUU`/`UUL`、`multi` 混用）的严格原版互通探测。CLI 矩阵结果保留 `U`（原版）和 `L`（本项目）标签，最后分别给出 `supported-matrix` 或 `vendor-matrix` 判定；二者不能互相冒充。独立的面板、出口绑定、TUN、更新、macOS DNS 与性能基准脚本保留自己的判据，所选 scope 会记入 workflow 记录，但不会把这些独立功能通过包装成严格 vendor 互通通过。

## 性能基准套件

`acceptance/perf_cli_e2e.py`（可通过 GitHub workflow `Proxy CLI interop v15.2` 选择 `family=perf` 或随 `family=all` 末尾执行）在隔离的 Linux 回环容器中对官方 v15.2（`U`）与本项目（`L`）进行 **21 场景**端到端性能与 FD 稳定性对照测试，配合 `acceptance/ssh_cli_e2e.py`、`acceptance/tun_cli_e2e.py` 与 `family=redir` 构成完整的 **24 维基准矩阵**，覆盖 HTTP CONNECT/正向代理、SOCKS5 TCP/UDP（含 `--udp-port-cache` 加速比）、SPS Shadowsocks `aes-256-gcm` TCP/UDP 与协议互转、`tcp`/`udp` 转发、全 10 种传输协议（`tcp`/`tcps`/`tls`/`kcp`/`ws`/`wss`/`quic`/`h2`/`h2c`/`ssh`）、流压缩与流加密、多路复用与多连接内网穿透、断桥（`SIGSTOP`）P2P TCP/UDP 真直连、Linux `tun`/`redir` 透明代理、`dns`、`rhttp`、6 种 LB 算法、`--jumper`、认证/ACL/缓存回调、令牌桶精准限速以及 `keygen`/`tools` 延迟。所有传输均执行完整 SHA-256 或逐包字节校验；由于本项目默认 `--max-conns-rate=20`（v15.2 为 `0`），高吞吐/压测场景对两端统一传入 `--max-conns-rate 0`。完整实测报告与复现说明见 [`docs/BENCHMARKS.md`](./docs/BENCHMARKS.md)。

支持范围验收仍检查 DNS 的独立正确性。原版某项正向基线失败会如实保留 `BASELINE_FAIL`，依赖该基线的比较记为 `BLOCKED`；这不是本项目 DNS 的通过证据。本项目功能失败、有效基线下的差异以及夹具或清理失败仍会使验收失败。

常规 Go 门禁为 `go test -race -tags=with_gvisor ./...`。无确认的原版单次发现探测保留在 `vendor_compat` 标签中；其显式运行方式和当前限制见[不支持范围](UNSUPPORTED.md#保留的诊断)，未实现商业特性与延期处理的低优先级兼容项见[延期任务清单](postponed-tasks.md)。发行包附带这份说明、完整参考/实战/基准文档（`docs/*.md`）、原始手册和不支持文档。
