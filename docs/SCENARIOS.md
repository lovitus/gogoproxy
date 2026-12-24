# GoProxy 开源版全场景实战手册（Scenarios Cookbook）

本手册面向开发、运维与网络工程团队，提供 **15 个生产级实战章节**，覆盖原项目中文手册的全部 18 章核心场景以及本开源实现的新增能力（Linux `TUN` 虚拟网卡、独立 `proxy p2p`、运维工具箱 `proxy tools`、`proxy update` 安全自更新、IPv6 全栈支持、SSH 主机指纹锁定、自定义 `--ca` 校验与在线诊断）。

> [!NOTE]
> 本文档中**所有命令行参数、URL Scheme、配置文件格式与回调契约均已逐一对照本仓库 Go 源码与自动化验收套件核验**。关于全部 19 个子命令的完整参数参考，请查阅 [配置与参数参考手册](./CONFIGURATION.md)；关于多场景端到端吞吐/延迟压测数据，请查阅 [性能基准报告](./BENCHMARKS.md)；关于商业闭源协议与供应商专有特性的排除边界（如 `--luminati`、`tou` 与 ProxyAdmin Cluster v2.3 专有协议），请务必先阅读 [不支持范围与验收边界](../UNSUPPORTED.md) 与 [项目总览](../README.md)。

---

## 目录导航

- [第 1 章：快速上手与守护运行](#第-1-章快速上手与守护运行)
- [第 2 章：HTTP / HTTPS 正向代理与多级加密级联](#第-2-章http--https-正向代理与多级加密级联)
- [第 3 章：SOCKS5 代理（TCP & UDP 完整实践）](#第-3-章socks5-代理tcp--udp-完整实践)
- [第 4 章：多协议统一入口与协议互转（`sps`）](#第-4-章多协议统一入口与协议互转sps)
- [第 5 章：TCP / UDP 端口转发、出口绑定与多跳跳板（`tcp` / `udp` / `--jumper`）](#第-5-章tcp--udp-端口转发出口绑定与多跳跳板tcp--udp----jumper)
- [第 6 章：内网穿透（多路复用通道 `bridge` / `server` / `client`）](#第-6-章内网穿透多路复用通道-bridge--server--client)
- [第 7 章：内网穿透（独立多连接通道 `tbridge` / `tserver` / `tclient`）](#第-7-章内网穿透独立多连接通道-tbridge--tserver--tclient)
- [第 8 章：P2P 点对点直连内网穿透（`p2p` 及 `ptcp://` / `pudp://`）](#第-8-章p2p-点对点直连内网穿透p2p-及-ptcp--pudp)
- [第 9 章：透明代理（Linux iptables `REDIRECT` 与 `TUN` 虚拟网卡）](#第-9-章透明代理linux-iptables-redirect-与-tun-虚拟网卡)
- [第 10 章：智能分流、黑白名单与域名重写](#第-10-章智能分流黑白名单与域名重写)
- [第 11 章：负载均衡、高可用与健康检查](#第-11-章负载均衡高可用与健康检查)
- [第 12 章：DNS 代理与缓存加速（`dns`）](#第-12-章dns-代理与缓存加速dns)
- [第 13 章：反向 HTTP 代理与站点镜像（`rhttp`）](#第-13-章反向-http-代理与站点镜像rhttp)
- [第 14 章：外部鉴权、流量统计与远程控制（Callbacks & `agent`）](#第-14-章外部鉴权流量统计与远程控制callbacks--agent)
- [第 15 章：运维工具箱、安全加固、IPv6 与在线诊断](#第-15-章运维工具箱安全加固ipv6-与在线诊断)

> [!TIP]
> **默认限流提示**：本实现为防突发连接耗尽资源，`http`、`socks`、`sps`、`tcp` 的 `--max-conns-rate` 默认为 `20`（每秒新接受连接数）。在高并发业务或压测场景中，请显式传入 `--max-conns-rate 0` 解除每秒新建连接速率限制。

---

## 第 1 章：快速上手与守护运行

### 1.1 启动首个代理与查看版本

确认二进制可用并启动一个监听在回环地址的 HTTP/HTTPS 代理（默认监听 `:33080`）：

```bash
# 查看版本（支持根命令及任意非 update 子命令后追加 --version）
./proxy --version
./proxy http --version

# 在 127.0.0.1:8080 启动基础 HTTP/HTTPS 正向代理
./proxy http -t tcp -p 127.0.0.1:8080
```

多端口监听支持逗号分隔与端口范围展开（适用于 `http`、`socks`、`sps`、`tcp`、`udp`、`p2p` 等）：

```bash
# 同时监听 8081、8082 以及 9000~9002 共 5 个端口
./proxy http -t tcp -p "127.0.0.1:8081,127.0.0.1:8082,127.0.0.1:9000-9002"
```

**端到端验证**：

```bash
curl -x http://127.0.0.1:8080 -I https://example.com
```

### 1.2 使用 `@proxy.conf` 配置文件运行

所有命令行参数都可以放入文本文件，通过 `@<文件路径>` 展开执行。解析器支持 `#` 行注释、单/双引号包裹含空格的参数、多行拆分以及嵌套 `@other.conf`（最大嵌套深度 64、总展开上限 16 MiB / 65,536 个参数，并自动检测循环引用）。

创建 `proxy.conf`：

```text
# proxy.conf - HTTP 代理示例配置
http
-t tcp
-p 127.0.0.1:8080
-a alice:StrongPass123
--max-conns-rate 0
--log /var/log/goproxy-http.log
```

加载配置文件运行，也可在命令行追加覆盖参数：

```bash
./proxy @proxy.conf
# 追加调试日志（全局长参数既可写在子命令前，也可写在配置后）
./proxy --debug @proxy.conf
```

### 1.3 `--daemon` 后台守护与启动就绪握手

使用 `--daemon`（多数子命令简写为 `-D`；**注意 `socks` 子命令中 `-D` 被 `--ssh-pass` 占用，请使用长参 `--daemon`**）可让进程转入后台运行。

与传统直接 `fork` 后立即退出不同，本实现的 `--daemon` 具备**同步启动预校验握手**：父进程会通过管道等待后台子进程完成全部参数校验并成功绑定监听端口（超时 15 秒），确认就绪后才打印 `daemon started, pid: <pid>` 并以退出码 `0` 退出；若监听端口被占用、证书不存在或参数非法，父进程会直接向 `stderr` 回显错误并以非零退出码返回，非常适合 CI/CD 与 `systemd`/运维脚本调用。

```bash
# 启动并输出 PID（确认监听成功才返回 0）
./proxy http -t tcp -p 127.0.0.1:8080 --daemon --log ./http.log
# 预期输出：daemon started, pid: 12345

# 验证端口已监听
./proxy tools -a port -H 127.0.0.1 -p 8080
```

### 1.4 `-f` / `--forever` 崩溃自启守护

`-f` / `--forever` 会启动一个轻量级父监督进程，在工作子进程异常退出时等待 **5 秒** 后自动拉起，并在收到 `SIGINT`/`SIGTERM`/`SIGHUP`/`SIGQUIT` 时优雅退出。

> [!WARNING]
> 在 `proxy dns` 子命令中，`-f` 表示 `--cache-file`（DNS 持久化缓存文件），**开启崩溃自启必须使用完整长参数 `--forever`**。其余服务子命令（`http`、`socks`、`sps`、`tcp`、`udp`、`bridge`、`server`、`client`、`tbridge`、`tserver`、`tclient`、`rhttp`、`tun`、`p2p`、`agent`）均支持 `-f` / `--forever`。

同时组合后台化与崩溃自启：

```bash
./proxy http -t tcp -p 127.0.0.1:8080 --daemon --forever --log ./http.log
```

### 1.5 使用 `proxy keygen` 签发自签名证书与自定义 CA 证书链

加密传输（`tls`、`wss`、`h2`、`quic`）依赖 TLS 证书。`proxy keygen` 拒绝覆盖已存在的输出文件，避免误覆生产密钥。

```mermaid
flowchart LR
    CA["1. 签发根 CA (ca.crt / ca.key)"] --> SRV["2. 签发服务端证书 (server.crt / server.key)"]
    CA --> CLI["3. 签发客户端证书 (client.crt / client.key)"]
    SRV --> MTLS["mTLS 双向校验 (--ca ca.crt)"]
    CLI --> MTLS
```

**场景 A：快速签发单组自签名证书（双端共享同一组 cert/key 做证书指纹钉扎 mTLS）**

```bash
# 生成 proxy.crt 和 proxy.key，CN/SAN 为 127.0.0.1，有效期 365 天（默认 36500 天）
./proxy keygen -C proxy -n 127.0.0.1 -d 365
```

**场景 B：签发独立 CA 并由 CA 分别签发服务端/客户端叶证书（推荐生产环境）**

```bash
# 1) 生成自定义根 CA（输出 ca.crt / ca.key）
./proxy keygen -C ca -n "MyInternalCA" -d 3650

# 2) 用 CA 签发服务端证书（兼容 -C <ca> -c <child> 写法，也可用 --ca ca -C server）
./proxy keygen -s -C ca -c server -n proxy.example.internal -d 365

# 3) 用同一 CA 签发客户端证书
./proxy keygen -s --ca ca -C client -n client-01.internal -d 365
```

**证书内容核验**：

```bash
openssl x509 -in server.crt -noout -subject -issuer -dates -ext subjectAltName
openssl verify -CAfile ca.crt server.crt client.crt
```

**内联 `base64://` 传参（无证书文件落地部署）**：

所有支持 `-C`/`-K`/`--ca` 的子命令都接受 `base64://` 前缀直接传入 PEM 内容的 Base64 编码：

```bash
CERT_B64="base64://$(base64 < server.crt | tr -d '\n')"
KEY_B64="base64://$(base64 < server.key | tr -d '\n')"
CA_B64="base64://$(base64 < ca.crt | tr -d '\n')"

./proxy http -t tls -p 127.0.0.1:38443 -C "$CERT_B64" -K "$KEY_B64" --ca "$CA_B64"
```

---

## 第 2 章：HTTP / HTTPS 正向代理与多级加密级联

### 2.1 架构拓扑与级联规则

```mermaid
flowchart LR
    C["客户端 (curl / 浏览器)"] -->|"HTTP/HTTPS 明文"| L1["本地一级代理 (proxy http -p 127.0.0.1:8080)"]
    L1 -->|"加密隧道 (tls/tcps/ws/wss/kcp/quic/h2/h2c/ssh)"| L2["远端二级代理 (proxy http -p :38081)"]
    L2 -->|"出站请求"| T["目标站点 (HTTPS / HTTP)"]
```

> [!IMPORTANT]
> - `proxy http` 指定裸 `host:port` 上级（如 `-P 10.0.0.2:38081`）时**必须显式传入 `-T`**；当全部 `-P` 均带有显式协议 scheme（如 `-P https://10.0.0.2:38081`）时可省略 `-T`。
> - `proxy http` 级联时，默认受智能分流或路由表控制；如需**所有请求强制走上级**，请加上 `--always`。
> - 在 `proxy http` 中，`-A` 是 `--ssh-pass` 的短参数；配置上级 HTTP Proxy Basic 认证应使用 **`--parent-auth user:pass`** 或直接写在 URL 中（`-P http://user:pass@host:port`）。

### 2.2 基础 HTTP/HTTPS 正向代理与 Basic 认证

**命令行多用户（`-a`）与认证文件（`-F` / `--auth-file`）**：

当同时传入 `-F` 与 `-a` 时，两者条目会**合并生效**（文件内同名用户优先）。认证文件每 10 秒自动检测 `mtime` 热重载，格式为 `user:pass[:conns[:rate[:upstream]]]`。

```bash
cat > users.txt <<'EOF'
# 用户名:密码:最大并发连接数:单连接限速:专属上级
alice:AlicePass!2026:50:2M:
bob:BobPass!2026:10:500K:
EOF

./proxy http -t tcp -p 127.0.0.1:8080 -F users.txt -a ops:OpsPass!2026 --max-conns-rate 0
```

**验证**：

```bash
# 正确凭据 -> 200
curl -x http://alice:AlicePass!2026@127.0.0.1:8080 -I https://example.com
# 错误凭据 -> 407 Proxy Authentication Required
curl -x http://alice:wrong@127.0.0.1:8080 -I https://example.com
```

### 2.3 两跳加密级联全协议实战

以下示例均在**两台节点（或本地两个终端）**可直接复现：远端二级节点监听 `:38081`，本地一级节点监听 `127.0.0.1:8080` 并强制转发（`--always`）。

#### 1) `tls`：mTLS 双向认证（推荐）与单向 TLS

**mTLS（自定义 CA 分别签发服务端/客户端证书）**：

```bash
# 远端节点（校验客户端证书由 ca.crt 签发）
./proxy http -t tls -p 0.0.0.0:38081 -C server.crt -K server.key --ca ca.crt --max-conns-rate 0

# 本地节点（携带客户端证书，并用 ca.crt 校验服务端证书）
./proxy http -t tcp -p 127.0.0.1:8080 --always \
  -T tls -P proxy.example.internal:38081 -C client.crt -K client.key --ca ca.crt --max-conns-rate 0
```

**单向 TLS（服务端仅向客户端证明身份，不校验客户端证书）**：

```bash
# 远端节点
./proxy http -t tls --local-tls-single -p 0.0.0.0:38081 -C server.crt -K server.key

# 本地节点（使用 --parent-tls-single，若为自签名 CA 则追加 --ca ca.crt）
./proxy http -t tcp -p 127.0.0.1:8080 --always \
  -T tls --parent-tls-single -P proxy.example.internal:38081 --ca ca.crt
```

> [!TIP]
> 也可以用 URL Scheme 表达：`https://host:port` 默认表示单向 TLS（`parent-tls-single=true`），`https2://host:port` 表示双向 mTLS（`parent-tls-single=false`）。

#### 2) `tcps`：轻量流加密 TCP

`http`/`socks`/`sps` 中 `-w`/`-W` 分别是本地与上级 TCPS 口令短参数（默认算法 `aes-192-cfb`，生产请始终显式指定强口令）：

```bash
export TCPS_PASS="S3cur3-Tcps-Pass-2026"

# 远端节点
./proxy http -t tcps -p 0.0.0.0:38081 \
  --local-tcps-method aes-128-ctr -w "$TCPS_PASS"

# 本地节点
./proxy http -t tcp -p 127.0.0.1:8080 --always \
  -T tcps -P 127.0.0.1:38081 --parent-tcps-method aes-128-ctr -W "$TCPS_PASS"
```

#### 3) `ws` / `wss`：WebSocket 与 TLS WebSocket 隧道

`ws`/`wss` 底层先执行 HTTP Upgrade 握手，再建立流加密隧道（默认方法 `aes-192-cfb`）。本实现 `wss` 监听端**默认启用 mTLS**；如需与仅支持单向 TLS 的旧客户端（含原版 v15.2 `http -T wss`）互通，在监听端显式加 `--local-tls-single`。

```bash
export WS_PASS="WsTunnelSecret2026"

# 方式 A：ws（明文 HTTP Upgrade + 流加密）
./proxy http -t ws -p 0.0.0.0:38081 --local-ws-method aes-256-cfb --local-ws-password "$WS_PASS"
./proxy http -t tcp -p 127.0.0.1:8080 --always \
  -T ws -P 127.0.0.1:38081 --parent-ws-method aes-256-cfb --parent-ws-password "$WS_PASS"

# 方式 B：wss（TLS + WebSocket，单向校验示例）
./proxy http -t wss --local-tls-single -p 0.0.0.0:38081 -C server.crt -K server.key \
  --local-ws-method aes-256-cfb --local-ws-password "$WS_PASS"
./proxy http -t tcp -p 127.0.0.1:8080 --always \
  -T wss --parent-tls-single -P proxy.example.internal:38081 --ca ca.crt \
  --parent-ws-method aes-256-cfb --parent-ws-password "$WS_PASS"
```

#### 4) `kcp`：高丢包弱网 UDP 加速级联

KCP 运行在 UDP 之上，内置 FEC 前向纠错与 smux 多路复用（详细 17 项调优参数见 [第 15.6 节](#156-kcp-调优参数与加密算法速查覆盖原手册第-7-章)）：

```bash
# 远端节点（监听 UDP 38081）
./proxy http -t kcp -p 0.0.0.0:38081 --kcp-key "KcpSecret2026" --kcp-method aes --kcp-mode fast2

# 本地节点
./proxy http -t tcp -p 127.0.0.1:8080 --always \
  -T kcp -P 127.0.0.1:38081 --kcp-key "KcpSecret2026" --kcp-method aes --kcp-mode fast2
```

#### 5) `quic`：现代 UDP 多路复用加密传输

```bash
# 远端节点（UDP 38081）
./proxy http -t quic -p 0.0.0.0:38081 -C server.crt -K server.key --ca ca.crt

# 本地节点
./proxy http -t tcp -p 127.0.0.1:8080 --always \
  -T quic -P proxy.example.internal:38081 -C client.crt -K client.key --ca ca.crt
```

#### 6) `h2` / `h2c`：HTTP/2 与明文 HTTP/2 级联

```bash
# h2（TLS + ALPN h2）
./proxy http -t h2 -p 0.0.0.0:38081 -C server.crt -K server.key --ca ca.crt
./proxy http -t tcp -p 127.0.0.1:8080 --always \
  -T h2 -P proxy.example.internal:38081 -C client.crt -K client.key --ca ca.crt

# h2c（明文 HTTP/2，适用于内网可信链路或前置 TLS 网关后）
./proxy http -t h2c -p 127.0.0.1:38082
./proxy http -t tcp -p 127.0.0.1:8080 --always -T h2c -P 127.0.0.1:38082
```

#### 7) `ssh`：通过 OpenSSH 跳板中转（强制校验主机指纹）

本实现严格校验远端 SSH 服务端主机密钥（默认读 `~/.ssh/known_hosts`，或显式传入 `--ssh-known-hosts` / `--ssh-host-key-sha256`），**绝不跳过主机密钥校验**。

```bash
# 获取并核对远端 SSH 主机指纹
ssh-keyscan -p 22 203.0.113.10 2>/dev/null | ssh-keygen -lf - -E sha256
# 假设输出 SHA256:abcdef1234567890...

# 方式 A：私钥认证 + SHA-256 指纹锁定（推荐）
./proxy http -t tcp -p 127.0.0.1:8080 --always \
  -T ssh -P 203.0.113.10:22 -u ops -S ~/.ssh/id_ed25519 -s "KeyPassphrase" \
  --ssh-host-key-sha256 "SHA256:abcdef1234567890..."

# 方式 B：密码认证 + 独立 known_hosts 文件
./proxy http -t tcp -p 127.0.0.1:8080 --always \
  -T ssh -P 203.0.113.10:22 -u ops -A "SshUserPass" \
  --ssh-known-hosts /etc/goproxy/known_hosts
```

**端到端验证（适用于上述全部 7 种级联）**：

```bash
curl -x http://127.0.0.1:8080 -v https://httpbin.org/ip
```

### 2.4 `Proxy-Host`、Header 缓冲与超时调优、网关防环路

1. **`Proxy-Host` 与 `--disable-proxy-host`**：
   - 将明文 HTTP 请求转发给上级 HTTP 代理时，本实现默认附加 `Proxy-Host` 请求头（且会在转发给最终源站前由 hop-by-hop 清理移除，**绝不向源站泄漏**）。
   - 若上游商业/第三方 HTTP 代理拒绝未知头，传入 `--disable-proxy-host` 禁用发送。
2. **Header 缓冲与读头超时**：
   - `--http-header-buffer`（默认 `4096` 字节）：控制单次读取 HTTP 请求头的缓冲大小，含大 Cookie/JWT 的企业内网可上调至 `16384` 或 `65536`。
   - `--http-header-timeout`（默认 `0`，沿用 `--timeout`，裸数字单位毫秒）：限制慢速发头攻击（Slowloris）。
3. **网关地址与出口防环路**：
   - `-g` / `--gateway`：指定公网网关 IP/主机（用于绕过上级直连非监听端口，并在请求指向自身监听端口时拒绝回环）。
   - `--local-bind-ips`：可重复指定额外的本机公网 NAT IP，防止代理连接自身形成死循环。

```bash
./proxy http -t tcp -p 0.0.0.0:8080 --always \
  -T tcp -P 10.0.0.2:38081 \
  --disable-proxy-host \
  --http-header-buffer 16384 \
  --http-header-timeout 3000 \
  --timeout 10000 \
  -g 203.0.113.5 \
  --local-bind-ips 203.0.113.5
```

---

## 第 3 章：SOCKS5 代理（TCP & UDP 完整实践）

### 3.1 SOCKS5 TCP / UDP 服务与认证

> [!CAUTION]
> 在 `proxy socks` 子命令中：
> - `-D` 是 `--ssh-pass`（SSH 密码），**后台运行必须写完整参数 `--daemon`**；
> - `-A` 是 `--parent-auth`（上级 SOCKS5 凭据 `user:pass`）；
> - 启用 `UDP ASSOCIATE` 需要传 `--udp` 或指定 `--udp-port`。

```bash
# 启动带用户名/密码认证与 UDP 中继的 SOCKS5 服务
./proxy socks -t tcp -p 127.0.0.1:1080 \
  -a alice:StrongPass123 \
  --udp --udp-port 0 --bind-listen \
  --max-conns-rate 0
```

**参数要点**：
- 省略 `--udp-port` 时，每次 `UDP ASSOCIATE` 握手动态分配独立 UDP 套接字。
- `--udp-port 0`：启动时由操作系统分配一个**全局共享 UDP 中继端口**，所有会话复用该端口。
- `--udp-port 1081`：固定共享 UDP 中继端口为 `1081`（方便防火墙精确放行 UDP 端口，且同样支持 IPv6 监听如 `-p [::1]:1080 --udp-port 1081`）。
- `--udp-compat`：开启非 RFC 1928 严格客户端兼容模式（例如不按规范声明客户端 UDP 源端口的旧工具）。
- `--udp-gc 120`：UDP 会话在无待回包后的空闲回收时间（裸数字为秒，默认 `2m`）。

### 3.2 加密上级级联与 UDP 端口缓存（`--udp-port-cache` / `--udp-key-rule`）

```mermaid
flowchart LR
    C["客户端 (TCP + UDP)"] -->|"SOCKS5 TCP/UDP"| L1["本地 SOCKS5 (127.0.0.1:1080)"]
    L1 -->|"TLS 加密控制流 + 复用 UDP 关联缓存"| L2["上级 SOCKS5 (203.0.113.20:38081)"]
    L2 -->|"出站 TCP / UDP"| DST["目标服务 / DNS (8.8.8.8:53)"]
```

在级联两跳 SOCKS5 UDP 时，若每个 UDP 请求都新建上级 `UDP ASSOCIATE` 会话，会产生显著握手开销。开启 `--udp-port-cache` 后，一级代理会按客户端流缓存并复用已建立的上级 UDP 关联（根据基准测试可带来约 2.8x~3.1x 的 UDP 吞吐提升，见 [BENCHMARKS.md](./BENCHMARKS.md)）。

```bash
# 远端上级 SOCKS5（开启 TLS + 固定 UDP 端口 + 认证）
./proxy socks -t tls -p 0.0.0.0:38081 -C server.crt -K server.key --ca ca.crt \
  -a relay:RelayPass2026 --udp --udp-port 38082 --max-conns-rate 0

# 本地一级 SOCKS5（TLS 级联 + 开启 UDP 关联缓存）
./proxy socks -t tcp -p 127.0.0.1:1080 --always \
  -T tls -P proxy.example.internal:38081 -C client.crt -K client.key --ca ca.crt \
  -A relay:RelayPass2026 \
  --udp --udp-port 0 \
  --udp-port-cache --udp-key-rule src-local \
  --max-conns-rate 0
```

**`--udp-key-rule` 缓存键粒度**：
- `src`（默认）：按客户端源 IP/流键复用上级关联（同客户端共享，适合单入口场景）。
- `src-local`：同时纳入本地监听入口地址，适合多 IP / 多端口入口（配合 `--bind-listen` 或 `--bind-ip`）下严格隔离不同入口的出口关联。

> [!NOTE]
> `proxy socks -T ssh` 仅支持 TCP 转发（RFC 4254 `direct-tcpip` 不含 UDP 隧道）；若同时需要 UDP 转发，请使用 `tls`/`tcps`/`kcp`/`ws`/`wss` 等传输级联上级 SOCKS5。
> 当在 `sps` 中同时开启 SOCKS5 UDP 与 Shadowsocks UDP（`--ssudp`）时，可用 `--ssudp-addr` 为 SS UDP 指定独立监听地址，避免与 `--udp-port` 冲突（详见第 4 章）。

### 3.3 使用 `curl` 与 `proxy tools -a s5udp` 端到端验证

```bash
# 1) 验证 SOCKS5 TCP（使用 socks5h 让远端代理执行 DNS 解析）
curl --socks5-hostname alice:StrongPass123@127.0.0.1:1080 -I https://example.com

# 2) 使用内置工具端到端验证 SOCKS5 UDP（通过 SOCKS5 UDP 中继发起真实 DNS 查询）
./proxy tools -a s5udp \
  --s5addr "socks5://alice:StrongPass123@127.0.0.1:1080" \
  --s5dns 8.8.8.8:53 \
  --s5domain example.com

# 等价子命令写法：
./proxy tools s5udp --s5addr "alice:StrongPass123@127.0.0.1:1080" --s5dns 1.1.1.1:53 --s5domain example.com
```

预期输出包含目标域名的 A 记录（如 `example.com. 300 IN A 93.184.216.34`）且退出码为 `0`。

---

## 第 4 章：多协议统一入口与协议互转（`sps`）

`proxy sps`（Super Proxy Server）可以在**同一个监听端口**自动探测并同时受理 **HTTP(S)、SOCKS5、Shadowsocks** 三种客户端协议，并按需转换为任意上游协议（HTTP、SOCKS5、Shadowsocks、H2/H2C、TLS、WS/WSS、TCPS、KCP、QUIC、SSH）。

```mermaid
flowchart LR
    H["HTTP(S) 客户端"] --> SPS["proxy sps (:33080)"]
    S5["SOCKS5 客户端 (TCP+UDP)"] --> SPS
    SS["Shadowsocks 客户端 (TCP+UDP)"] --> SPS
    SPS -->|"转换/直连"| U1["HTTP / HTTPS 上级"]
    SPS -->|"转换/直连"| U2["SOCKS5 上级"]
    SPS -->|"转换/直连"| U3["Shadowsocks AEAD 上级"]
```

### 4.1 单端口同时提供 HTTP + SOCKS5 + Shadowsocks（含双 UDP）

> [!WARNING]
> `sps` 的出厂默认 Shadowsocks 参数为 `-h aes-256-cfb -j sspassword`（公开默认值，仅为兼容原版 CLI）。**生产环境务必改用现代 AEAD 算法**（`aes-256-gcm`、`aes-128-gcm` 或 `chacha20-ietf-poly1305`）并设置高强度密钥，或用 `--disable-ss` 关闭不需要的协议！
> 另外注意在 `sps` 中：`-h` 是 `--ss-method`（查看帮助请用 `--help`），`-J` 是 `--parent-ss-key`（配置跳板请用长参 `--jumper`）。

```bash
# 单端口 :33080 同服 HTTP + SOCKS5(TCP/UDP) + Shadowsocks(TCP/UDP)
# 为避免 SS UDP 与 SOCKS5 UDP 端口冲突，显式用 --udp-port 和 --ssudp-addr 分离
./proxy sps -p 0.0.0.0:33080 \
  -a user1:PassWord2026 \
  -h aes-256-gcm -j "StrongSSKey!2026" \
  --udp --udp-port 33081 \
  --ssudp --ssudp-addr 0.0.0.0:33082 \
  --max-conns-rate 0
```

按需禁用特定入口协议：
- `--disable-http`：关闭 HTTP(S) 入口
- `--disable-socks`：关闭 SOCKS5 入口
- `--disable-ss`：关闭 Shadowsocks 入口

### 4.2 协议互转实战与“认证转无认证”

#### 场景 A：HTTP / SOCKS5 / SS 统一转为上游 SOCKS5

```bash
./proxy sps -p 127.0.0.1:8080 -S socks -P socks5://upuser:uppass@203.0.113.30:1080 --udp
```

#### 场景 B：SOCKS5 / SS 转为上游 HTTP(S)

```bash
./proxy sps -p 127.0.0.1:8080 -S http -P http://upuser:uppass@203.0.113.30:3128
```

#### 场景 C：HTTP / SOCKS5 转为上游 Shadowsocks AEAD（支持 URL 写法与参数写法）

```bash
# 写法 1：直接在 -P URL 中指定加密算法与密码
./proxy sps -p 127.0.0.1:8080 \
  -P "ss://chacha20-ietf-poly1305:MyAeadSecret2026@203.0.113.30:8388" \
  --udp

# 写法 2：通过 -S ss + -H/-J 指定裸地址上级
./proxy sps -p 127.0.0.1:8080 \
  -S ss -H aes-256-gcm -J "MyAeadSecret2026" -P 203.0.113.30:8388 --udp
```

#### 场景 D：有认证上游转为无认证本地入口（原手册第 17 章）

适用于不支持代理认证的老旧客户端/容器，将带认证的远端代理转为本地免密入口（务必仅绑定在 `127.0.0.1` 或受信任内网网卡！）：

```bash
./proxy sps -p 127.0.0.1:7777 -P "http://abc:123@203.0.113.40:8888"
```

> [!IMPORTANT]
> **商业供应商边界说明（Luminati / Bright Data，原手册第 16 章）**：若上游提供标准 HTTP CONNECT 代理，可用普通 `-P http://user:pass@host:port` 转发；但本实现**明确不支持**专有的 `--luminati` 参数与上级 URL 中的 `luminati=true`，调用时会直接返回 unsupported 错误而不会静默降级。详见 [UNSUPPORTED.md](../UNSUPPORTED.md)。

### 4.3 Snappy 流压缩（`-M` / `-m`）与 AES 流加密（`-Z` / `-z`）

在纯 TCP 或其他流传输之上，可以叠加 Snappy 压缩与轻量级 AES-256 流加密（适用于 `http`、`socks`、`sps`）：
- 上游端（接收端）用 **小写** `-m`（`--local-compress`）和 `-z`（`--local-key` / `--local-encrypt`）；
- 下游端（拨号端）用 **大写** `-M`（`--parent-compress`）和 `-Z`（`--parent-key` / `--parent-encrypt`）。

```bash
# 远端节点（接收带 Snappy 压缩 + AES 流加密的链路）
./proxy sps -t tcp -p 0.0.0.0:38081 -m -z "StreamAesKey2026" --max-conns-rate 0

# 本地入口（向远端拨号时开启对称压缩与加密，对外提供标准免密 HTTP+SOCKS5）
./proxy sps -t tcp -p 127.0.0.1:8080 -S http -T tcp -P 203.0.113.50:38081 \
  -M -Z "StreamAesKey2026" --max-conns-rate 0
```

**端到端验证**：

```bash
# 同时测试同一端口的 HTTP 与 SOCKS5 协议转换
curl -x http://127.0.0.1:8080 -I https://example.com
curl --socks5-hostname 127.0.0.1:8080 -I https://example.com
```

---

## 第 5 章：TCP / UDP 端口转发、出口绑定与多跳跳板（`tcp` / `udp` / `--jumper`）

### 5.1 TCP 端口转发与加密隧道（`proxy tcp`）

#### 1) 普通 TCP 转发与多端口镜像

```bash
# 单端口转发：本地 :13306 -> 远端数据库 10.0.1.50:3306
./proxy tcp -p 127.0.0.1:13306 -P 10.0.1.50:3306 --max-conns-rate 0

# 多端口镜像：本地 8000~8002 自动对应转发到 10.0.1.50 的 8000~8002
./proxy tcp -p "0.0.0.0:8000-8002" -P 10.0.1.50:0

# 锁定目标端口（--lock-port）：本地 8000~8002 全部汇聚到 10.0.1.50:8080
./proxy tcp -p "0.0.0.0:8000-8002" -P 10.0.1.50:8080 --lock-port
```

#### 2) 两跳 TLS 加密 TCP 隧道

```bash
# 远端解包端（TLS 监听 :38443 -> 转发给内网目标 127.0.0.1:5432）
./proxy tcp -t tls -p 0.0.0.0:38443 -C server.crt -K server.key --ca ca.crt \
  -T tcp -P 127.0.0.1:5432

# 本地入口端（TCP 监听 127.0.0.1:15432 -> TLS 加密连接远端 :38443）
./proxy tcp -t tcp -p 127.0.0.1:15432 \
  -T tls -P proxy.example.internal:38443 -C client.crt -K client.key --ca ca.crt
```

> [!WARNING]
> **`proxy tcp` 短参数避坑指南**：在 `tcp` 子命令中，`-m`/`-M`/`-z`/`-Z` 会根据对应端是否为 `tcps` 切换含义：
> - 当该端为**非 `tcps`**（如 `tcp`/`tls`/`ws`）：`-m`/`-M` = `--local-compress`/`--parent-compress`，`-z`/`-Z` = `--local-encrypt`/`--parent-encrypt`；
> - 当该端为 **`tcps`**：`-m`/`-M` = `--local-tcps-method`/`--parent-tcps-method`，`-z`/`-Z` = `--local-tcps-password`/`--parent-tcps-password`；
> - 如需无歧义或同时叠加流加密，始终使用长参数 `--local-encrypt` / `--parent-encrypt` / `--local-compress` / `--parent-compress` / `--local-tcps-method` / `--local-tcps-password`。

### 5.2 UDP 端口转发与 UDP-over-TLS/TCP/KCP 加密隧道（`proxy udp`）

```mermaid
flowchart LR
    C["UDP 客户端"] -->|"UDP"| U1["本地 proxy udp (-p :10053 -T tls)"]
    U1 -->|"TLS 加密帧隧道"| T2["远端 proxy tcp (-t tls -p :38443 -T udp)"]
    T2 -->|"UDP"| S["目标 UDP 服务 (8.8.8.8:53)"]
```

**场景 A：普通 UDP 端口转发**

```bash
# 本地 UDP :10053 转发至 8.8.8.8:53，空闲流 60s 回收（-i），超时 5000ms（-t）
./proxy udp -p 127.0.0.1:10053 -P 8.8.8.8:53 -T udp -i 60 -t 5000
```

**场景 B：UDP-over-TLS 加密隧道（跨公网可靠加密传输 UDP 流量）**

`proxy udp` 支持 `-T tcp|tls|kcp` 将 UDP 数据报封装为带地址帧的加密流，对端使用 `proxy tcp -T udp` 解包还原为 UDP：

```bash
# 远端解包端（TLS 接收 -> UDP 发出至目标 8.8.8.8:53）
./proxy tcp -t tls -p 0.0.0.0:38443 -C server.crt -K server.key --ca ca.crt \
  -T udp -P 8.8.8.8:53

# 本地入口端（监听 UDP :10053 -> TLS 加密发送给远端）
./proxy udp -p 127.0.0.1:10053 \
  -T tls -P proxy.example.internal:38443 -C client.crt -K client.key --ca ca.crt
```

**验证**：

```bash
dig @127.0.0.1 -p 10053 example.com A +short
```

### 5.3 通过 `--jumper` 穿越前置跳板机

当本节点无法直连上级代理或目标，必须经由前置企业代理/跳板机出站时，可使用 `--jumper`（`http`/`tcp`/`server`/`client`/`tserver`/`tclient` 支持 `-J`；`socks`/`sps` 请用长参 `--jumper`；`agent` 用 `-u`/`--jumper`；**`udp` 子命令不支持 `--jumper`**）。

支持的跳板 URL Scheme：
- `http://[user:pass@]host:port`
- `https://[user:pass@]host:port`（严格使用系统根证书校验服务端 TLS，不跳过校验）
- `socks5://[user:pass@]host:port` / `socks5h://[user:pass@]host:port`
- `socks5s://[user:pass@]host:port`（严格校验 TLS 证书）
- `ss://method:password@host:port`（如 `ss://aes-256-gcm:secret@10.0.0.5:8388`）

支持的底层上级传输类型：`tcp`、`tls`、`ws`、`wss`、`h2`、`h2c`（`http` 的 `--jumper` 仅支持 `tcp|tls|ws|wss`；`kcp`/`quic`/`tcps` 等非流式或独立封装不支持经过跳板）。

```bash
# 示例 1：tcp 转发经由带认证的 SOCKS5 跳板连接远端 TLS 隧道
./proxy tcp -p 127.0.0.1:15432 \
  -T tls -P proxy.example.internal:38443 -C client.crt -K client.key --ca ca.crt \
  -J "socks5://jumpuser:jumppass@10.0.0.10:1080"

# 示例 2：http 代理经由前置 HTTP 跳板连接二级 WSS 代理
./proxy http -t tcp -p 127.0.0.1:8080 --always \
  -T wss --parent-tls-single -P proxy.example.internal:38081 --ca ca.crt \
  -J "http://corpuser:corppass@10.0.0.2:3128"

# 示例 3：sps 经由 Shadowsocks 跳板连接远端上级（注意 sps 须用 --jumper）
./proxy sps -p 127.0.0.1:8080 -P "http://203.0.113.50:3128" \
  --jumper "ss://aes-256-gcm:JumpSSKey2026@10.0.0.5:8388"
```

### 5.4 出口 IP 绑定与拨号/多 IP VPS 实战（覆盖原手册第 13/14/15 章）

`http`、`socks`、`sps`、`tcp`、`udp` 均支持精细出口 IP 控制：
- `--bind-listen`（`udp` 可简写 `-B`）：尽量使用客户端连入的那个本机监听 IP 作为出站源 IP。
- `--bind-ip "<选择器>:<监听端口或*>"`（可重复指定）：选择器支持**精确 IP**、**IPv6 字面量 `[2001:db8::1]`**、**网卡名/别名通配**（如 `pppoe_*`、`eth0:*`）、**IP 通配**（如 `10.1.0.*`）或**逗号分隔多候选池**（每次连接从可用匹配地址中随机选取）。
- `--bind-refresh`（默认 `5s`，裸数字为秒）：动态刷新系统网卡 IP 快照的周期，非常适合 PPPoE 重拨换 IP 场景。

#### 场景 A：单台拨号 VPS（原手册第 13 章）

主网卡 `eth0` 负责对外接收连接，多路 PPPoE 拨号网卡命名为 `pppoe_*`，每次请求随机从拨号 IP 池出站：

```bash
./proxy sps -p 0.0.0.0:7777 \
  --bind-ip "pppoe_*:7777" \
  --bind-refresh 3 \
  -a user1:Pass1 -a user2:Pass2 \
  --max-conns-rate 0
```

#### 场景 B：多 IP / 子网卡站群 VPS（原手册第 14 章）

`eth0` 配置了 `eth0:1` ~ `eth0:255` 子网卡 IP，按端口精确绑定或通配随机：

```bash
# 方式 1：7777 端口随机使用 eth0:* 子网卡出口
./proxy sps -p 0.0.0.0:7777 --bind-ip "eth0:*:7777" -a user1:Pass1

# 方式 2：多入口 IP 一一对应出口（192.0.2.10:8080 进 -> 192.0.2.10 出）
./proxy sps -p "192.0.2.10:8080,192.0.2.11:8080" --bind-listen -a user1:Pass1
```

#### 场景 C：拨号 VPS 集群统一入口（原手册第 15 章）

```mermaid
flowchart LR
    C["客户端"] -->|"1 统一入口 :8888"| GW["入口网关 VPS (2.2.2.2)"]
    GW -->|"LB 轮询"| D1["拨号 VPS #1 (pppoe_*)"]
    GW -->|"LB 轮询"| D2["拨号 VPS #2 (pppoe_*)"]
    D1 --> OUT["动态公网出口"]
    D2 --> OUT
```

```bash
# 各拨号节点（x.x.x.1, x.x.x.2 ...）：仅放行入口网关 IP
./proxy sps -p 0.0.0.0:7777 --bind-ip "pppoe_*:7777" --ip-allow "str://2.2.2.2" --max-conns-rate 0

# 入口网关 VPS（2.2.2.2）：统一鉴权 + 负载均衡分发至拨号节点池
./proxy sps -p 0.0.0.0:8888 \
  -a user1:Pass1 -a user2:Pass2 \
  -P http://198.51.100.1:7777 \
  -P http://198.51.100.2:7777 \
  --lb-method roundrobin --max-conns-rate 0
```

**端到端验证**：

```bash
# 连续请求出口 IP 查询接口，观察返回的不同拨号/多 IP 出口地址
for i in 1 2 3; do
  curl -s -x http://user1:Pass1@127.0.0.1:7777 https://api.ipify.org
  echo
done
```

---

## 第 6 章：内网穿透（多路复用通道 `bridge` / `server` / `client`）

> [!NOTE]
> **架构说明**：在 GoProxy 体系与本仓库源码中，`bridge` / `server` / `client` 实现的是**基于 `smux` 的多路复用隧道**（单条/多条长连接上复用任意并发业务流，默认 `-n/--session-count 10`），适合长连接、多端口集中暴露与低握手开销场景；而 `tbridge` / `tserver` / `tclient`（第 7 章）实现的是**独立多连接隧道**（按请求新建连接，避免多路复用单流队头阻塞）。二者不要混用。

### 6.1 拓扑原理与角色分工

```mermaid
flowchart LR
    U["公网/家庭访问者"] -->|"访问 :28080"| S["server 入口节点 (暴露端口 -r)"]
    S -->|"TLS / smux 复用连接"| B["公网 bridge 桥接节点 (:33080)"]
    C["内网 client 节点 (位于 NAT 后)"] -->|"主动出站 TLS 连接"| B
    C -->|"内网直连"| APP["内网目标服务 (127.0.0.1:80 / :53)"]
```

- **`bridge`**：部署在公网 VPS，默认 `-t tls` 监听 `:33080`，按 `--k`（客户端 Key）配对 `server` 与 `client`。支持传输协议：`tcp`、`tcps`、`tls`、`kcp`、`ws`、`wss`（**注意**：原版专有 `tou` 传输协议未复刻，详见 [UNSUPPORTED.md](../UNSUPPORTED.md)）。
- **`client`**：部署在内网（NAT 后），主动向外连接 `bridge`，按 `server` 指示连接内网目标服务。
- **`server`**：可与 `bridge` 同机部署（公网直接暴露端口），也可部署在**家中/办公网机器**（公网 VPS 上不开放业务端口，仅作加密中转，对应原手册“高级用法一”）。

### 6.2 TCP 与 UDP 穿透实战（TLS 双向认证）

先使用第 1.5 节签发好的证书（共享自签名 `proxy.crt`/`proxy.key`，或自定义 CA 签发的 `server.crt`/`client.crt` + `--ca ca.crt`）。

#### 场景 A：公网暴露内网 Web / SSH（含多端口与自定义 Key）

`-r` 完整格式为：`[PROTOCOL://][LOCAL_IP]:LOCAL_PORT@[[CLIENT_KEY]][CLIENT_HOST]:CLIENT_PORT`
- `PROTOCOL` 可选 `tcp`、`udp`、`ptcp`、`pudp`（省略时默认 `tcp`；传 `-u`/`--udp` 时默认 `udp`）；
- `LOCAL_IP` 省略默认 `0.0.0.0`，`CLIENT_HOST` 省略默认 `127.0.0.1`；
- `[CLIENT_KEY]` 省略默认取 `--k`（默认 `default`）。

```bash
# 1) 公网 VPS (203.0.113.22)：启动 bridge 并启用客户端 Key 白名单
./proxy bridge -t tls -p 0.0.0.0:33080 \
  -C server.crt -K server.key --ca ca.crt \
  --client-keys "str://office-a,office-b"

# 2) 公网 VPS（或家中电脑）：启动 server 一次暴露多个端口到不同内网客户端
./proxy server -T tls -P 127.0.0.1:33080 \
  -C client.crt -K client.key --ca ca.crt \
  --k office-a \
  -r "tcp://:28080@:80" \
  -r "tcp://:22222@192.168.1.10:22" \
  -r "tcp://:29090@[office-b]127.0.0.1:8080"

# 3) 内网机器 A（office-a）：主动连接公网 bridge
./proxy client -T tls -P 203.0.113.22:33080 \
  -C client.crt -K client.key --ca ca.crt \
  --k office-a
```

#### 场景 B：内网 HTTP 虚拟主机与本地微信回调开发（`--http-host`）

当内网 Nginx / 本地开发服务依赖 HTTP `Host` 请求头匹配虚拟主机时，在 `server` 上加 `--http-host <目标Host[:端口]>@<监听端口>`。本实现会自动重写 HTTP/1.x 的 `Host` 头，并附加 `X-Forwarded-For` 与 `X-Real-IP` 传递真实访问者 IP：

```bash
# 公网 VPS 80 端口穿透至本地笔记本 80 端口，并重写 Host 为 wx-dev.example.com
./proxy server -T tls -P 127.0.0.1:33080 \
  -C client.crt -K client.key --ca ca.crt \
  -r ":80@127.0.0.1:80" \
  --http-host "wx-dev.example.com@80"
```

#### 场景 C：UDP 穿透与 `--c` Snappy 压缩（同时覆盖 TCP / 桥接 UDP / P2P UDP）

> [!IMPORTANT]
> 在多路复用模式（`bridge`/`server`/`client`）中，`--c`（`--compress`）工作在 `server` 与 `client` 之间的端到端业务流上（包含 TCP、桥接 UDP 与 P2P UDP），**`server` 与 `client` 必须同时开启或同时关闭**，`bridge` 无需开启 `--c`。

```bash
# 1) 公网 VPS 启动 bridge
./proxy bridge -t tls -p 0.0.0.0:33080 -C server.crt -K server.key --ca ca.crt

# 2) 公网 VPS 启动 server（UDP 穿透内网 DNS :53，并开启 --c Snappy 压缩）
./proxy server -T tls -P 127.0.0.1:33080 -C client.crt -K client.key --ca ca.crt \
  -r "udp://:10053@127.0.0.1:53" --k dns-node --c

# 3) 内网节点启动 client（同步开启 --c）
./proxy client -T tls -P 203.0.113.22:33080 -C client.crt -K client.key --ca ca.crt \
  --k dns-node --c
```

#### 场景 D：`server` / `client` 通过跳板机连接 `bridge`

内网或访问端必须经由企业代理才能出网时，追加 `-J` / `--jumper`：

```bash
./proxy client -T tls -P 203.0.113.22:33080 -C client.crt -K client.key --ca ca.crt \
  --k office-a -J "http://corpuser:corppass@10.0.0.2:3128"
```

### 6.3 端到端验证、连接保活与排障

```bash
# 验证 TCP 穿透
curl -v http://203.0.113.22:28080/
# 验证 UDP 穿透
dig @203.0.113.22 -p 10053 internal.example.com A +short
```

**保活与排障要点**：
- **连接池数量（`-n` / `--session-count`）**：默认 `10` 条复用底层通道；弱网长连接断开后会自动重建。若仅单路由轻量使用可调小为 `-n 2` 降低闲置连接数。
- **超时（`-i` / `--timeout`）**：默认 `10s`（裸数字单位毫秒，如 `-i 15000`）。高延迟跨洲链路适当增大可避免握手超时。
- **Client Key 白名单（`--client-keys`）**：支持纯文件路径、`file://`、`base64://`、`str://k1,k2`；未在白名单内的 `client`/`server` 连接会被 `bridge` 静默断开。
- **常驻运行**：生产部署建议追加 `--daemon --forever --log /var/log/proxy-tunnel.log`。

---

## 第 7 章：内网穿透（独立多连接通道 `tbridge` / `tserver` / `tclient`）

### 7.1 架构原理与对比选型

```mermaid
flowchart LR
    U["外部访问者"] -->|"每个新连接"| TS["tserver 入口节点"]
    TS -->|"按需新建独立 TCP/TLS/KCP 连接"| TB["公网 tbridge 中转节点 (:33080)"]
    TC["内网 tclient 节点"] -->|"1 条控制长连接 + 按需新建独立数据连接"| TB
    TC -->|"内网直连"| APP["内网 Web / 数据库服务"]
```

| 对比维度 | `bridge` / `server` / `client`（第 6 章） | `tbridge` / `tserver` / `tclient`（第 7 章） |
| --- | --- | --- |
| 底层数据通道 | `smux` 流多路复用（复用 `-n` 条连接池） | **每条业务连接独立新建底层连接**（1 条控制通道 + 按需数据通道） |
| 队头阻塞（HOL） | 单条 TCP 复用多流时在丢包链路存在队头阻塞 | **无单流队头阻塞**，各 HTTP/短连接彼此独立 |
| 支持传输协议 | `tcp`、`tcps`、`tls`、`kcp`、`ws`、`wss` | `tcp`、`tls`、`kcp` |
| 压缩参数 `--c` | 端到端在 `server` + `client` 启用（含 UDP/P2P） | 传输层在 `tbridge` + `tserver` + `tclient` **三端同步启用** |
| 超时短参数 | 三端均支持 `-i` / `--timeout` | `tserver`/`tclient` 支持 `-t`；**`tbridge` 的 `-t` 为 `--local-type`，超时请用 `--timeout`** |
| 适用场景 | 长连接、SSH、数据库、复杂 P2P（`ptcp`/`pudp`）及多传输穿透 | 短连接 Web/API 高并发突增、隔离大文件下载与小请求 |

> [!WARNING]
> **互通边界**：本项目三端（`tbridge` + `tserver` + `tclient` 均使用本开源版）的 TCP、UDP、TLS 与 KCP 穿透均在 CI 自动化验收中稳定通过。请勿将本项目的 `tbridge`/`tserver`/`tclient` 与闭源原版 v15.2 任意混用，原版专有多连接协议存在已知收发时序问题（详见 [UNSUPPORTED.md](../UNSUPPORTED.md)）。

### 7.2 高并发 Web（TCP）与 UDP 穿透实战

#### 场景 A：TLS 加密暴露内网 Web 服务（含 `--http-host`）

```bash
# 1) 公网 VPS (203.0.113.22)：启动 tbridge
./proxy tbridge -t tls -p 0.0.0.0:33080 \
  -C server.crt -K server.key --ca ca.crt \
  --client-keys "str://web-prod" \
  --timeout 10000

# 2) 公网 VPS：启动 tserver（暴露 :8080 -> 内网 127.0.0.1:80）
./proxy tserver -T tls -P 127.0.0.1:33080 \
  -C client.crt -K client.key --ca ca.crt \
  --k web-prod \
  -r ":8080@127.0.0.1:80" \
  --http-host "app.example.internal@8080"

# 3) 内网应用服务器：启动 tclient
./proxy tclient -T tls -P 203.0.113.22:33080 \
  -C client.crt -K client.key --ca ca.crt \
  --k web-prod
```

#### 场景 B：多连接隧道 UDP 穿透

> [!NOTE]
> 在 `tserver` 与 `tclient` 中转发 UDP 时，两端都需要开启 `-u` / `--udp`（或在 `tserver` 的 `-r` 中使用 `udp://` 并在 `tclient` 加上 `-u`）：

```bash
# 1) 公网 VPS 启动 tbridge
./proxy tbridge -t tls -p 0.0.0.0:33080 -C server.crt -K server.key --ca ca.crt

# 2) 公网 VPS 启动 tserver（-u 开启 UDP）
./proxy tserver -T tls -P 127.0.0.1:33080 -C client.crt -K client.key --ca ca.crt \
  -u -r "udp://:10053@127.0.0.1:53" --k udp-prod

# 3) 内网节点启动 tclient（-u 开启 UDP）
./proxy tclient -T tls -P 203.0.113.22:33080 -C client.crt -K client.key --ca ca.crt \
  -u --k udp-prod
```

#### 场景 C：三端对称开启 Snappy 压缩（`--c`）

```bash
./proxy tbridge -t tcp -p 0.0.0.0:33080 --c
./proxy tserver -T tcp -P 127.0.0.1:33080 -r ":8080@127.0.0.1:80" --k comp --c
./proxy tclient -T tcp -P 203.0.113.22:33080 --k comp --c
```

**端到端验证**：

```bash
# 并发 16 个 HTTP 请求验证多连接无阻塞转发
seq 1 16 | xargs -P 16 -I{} curl -s -o /dev/null -w "%{http_code}\n" http://203.0.113.22:8080/healthz
```

---

## 第 8 章：P2P 点对点直连内网穿透（`p2p` 及 `ptcp://` / `pudp://`）

本实现支持两种 P2P 打洞直连方式：
1. **Bridge 协助自动打洞 + 失败自动回退中转**（`bridge`/`server`/`client` + `--p2p` + `ptcp://`/`pudp://`）：最推荐用于生产，打洞成功流量直连不耗公网 VPS 带宽，打洞失败自动降级经 Bridge 中转保障可用性。
2. **独立 `proxy p2p` 子命令**（基于公共 STUN 手动交换反射地址）：零公网 Bridge 依赖，适合临时双端直连文件传输或远程维护。

### 8.1 先测 NAT 类型：`proxy tools -a nattype`

UDP 打洞成功率取决于两端 NAT 的映射（Mapping）与过滤（Filtering）行为。使用内置 RFC 5780 STUN 探测工具检查两端网络：

```bash
./proxy tools -a nattype -s stun.voipgate.com:3478 -t 3s
# 典型输出：
# MAPPING    endpoint independent
# FILTERING  address and port dependent
# EXTERNAL   198.51.100.77:51820
```

| A 端 MAPPING \ B 端 MAPPING | `endpoint independent`（锥型） | `address dependent` | `address and port dependent`（对称型） |
| --- | --- | --- | --- |
| `endpoint independent`（锥型） | 极高概率直连成功 | 高概率直连成功 | 视对端过滤策略，部分可通 |
| `address dependent` | 高概率直连成功 | 中等概率 | 难以直连，建议走 Bridge 回退 |
| `address and port dependent`（对称型） | 视对端过滤策略 | 难以直连 | **无法常规打洞**（自动回退 Bridge 中转） |

### 8.2 模式一：Bridge 协助打洞（`ptcp://` 与 `pudp://`）

```mermaid
flowchart TB
    B["公网 bridge (--p2p, TCP:33080 + UDP发现端口)"]
    S["访问端 server (--p2p, -r ptcp:// / pudp://)"]
    C["内网 client (--p2p)"]
    S -.->|"1. 控制注册与 UDP 端点发现"| B
    C -.->|"1. 控制注册与 UDP 端点发现"| B
    S <==>|"2. UDP 打洞直连 (KCP+AES 加密数据面, 不经 Bridge)"| C
    S -.->|"3. 打洞失败时自动回退中转"| B
```

> [!IMPORTANT]
> - 启用 P2P 时，`bridge` 除监听 TCP/TLS 端口（默认 `:33080`）外，还会在**同一端口号（或 `--p2p-port` 指定端口）监听 UDP 发现端口**，请务必在云防火墙同时放行该 UDP 端口！
> - **安全建议**：两端默认基于 `--kcp-key` 派生直连流加密密钥；也可在两端显式配置同一份 **16 字节随机原始密钥文件**（`--p2p-key-file`）替代口令派生。
> - **兼容性边界**：两端（`server` 与 `client`）应均使用本开源版以保证加密流直连成功；与闭源原版混用 P2P 加密流不在支持范围（详见 [UNSUPPORTED.md](../UNSUPPORTED.md)）。

```bash
# 生成 16 字节共享 P2P 密钥（可选，安全分发至 server 与 client）
head -c 16 /dev/urandom > p2p.key && chmod 600 p2p.key

# 1) 公网 VPS (203.0.113.22)：启动 bridge（放行 TCP 33080 与 UDP 33081）
./proxy bridge -t tls -p 0.0.0.0:33080 \
  -C server.crt -K server.key --ca ca.crt \
  --p2p --p2p-port 33081

# 2) 内网目标端：启动 client
./proxy client -T tls -P 203.0.113.22:33080 \
  -C client.crt -K client.key --ca ca.crt \
  --k home-nas --p2p --p2p-port 33081 --p2p-key-file ./p2p.key

# 3) 访问端电脑：启动 server，同时暴露 ptcp://（TCP 直连）和 pudp://（UDP 直连）
./proxy server -T tls -P 203.0.113.22:33080 \
  -C client.crt -K client.key --ca ca.crt \
  --k home-nas --p2p --p2p-port 33081 --p2p-retry 1 --p2p-key-file ./p2p.key \
  -r "ptcp://127.0.0.1:28080@127.0.0.1:80" \
  -r "pudp://127.0.0.1:10053@127.0.0.1:53"
```

### 8.3 验证流量真正直连（不再经由 Bridge 中转）

仅看到回包并不足以证明走的是 P2P（因为打洞失败会自动回退 Bridge 中转）。**标准验证方法如下**：

```bash
# 1) 发起一次预热请求，触发打洞并建立直连复用会话
curl -s http://127.0.0.1:28080/healthz

# 2) 在公网 VPS 上挂起（暂停）bridge 进程，使其无法转发任何数据包
kill -STOP "$(pgrep -f 'proxy bridge')"

# 3) 再次验证 TCP 与 UDP 请求依然成功且数据完整 -> 证明 100% 直连不经 Bridge！
curl -s http://127.0.0.1:28080/healthz
dig @127.0.0.1 -p 10053 internal.example.com A +short

# 4) 验证完毕后恢复 bridge 进程
kill -CONT "$(pgrep -f 'proxy bridge')"
```

也可在公网 VPS 上执行 `tcpdump -ni any port 33080 or port 33081` 观察大文件传输期间 Bridge 流量接近零。

### 8.4 模式二：独立 `proxy p2p` 子命令（无 Bridge 纯 STUN 直连）

当手头没有公网 Bridge 时，双方可通过公共 STUN 服务器探测各自公网反射地址，再同步执行打洞并建立 KCP + smux 加密 TCP 转发隧道：

```bash
# 步骤 1：A 端和 B 端各自固定本地 UDP 端口做一次性 STUN 地址发现（--discover / -d）
# A 端（访问方）：
./proxy p2p --discover --stun stun.l.google.com:19302 -p 40001
# 输出示例：Public address: 198.51.100.11:40001

# B 端（被访问方，提供 127.0.0.1:22 SSH 服务）：
./proxy p2p --discover --stun stun.l.google.com:19302 -p 40002
# 输出示例：Public address: 203.0.113.88:40002

# 步骤 2：交换公网地址后，双方在 NAT 映射过期前（通常 30 秒内）同时启动打洞：
# A 端（本地监听 127.0.0.1:12222，转发到 B 端）：
./proxy p2p --stun stun.l.google.com:19302 -p 40001 \
  --peer 203.0.113.88:40002 --kcp-key "P2PSharedSecret2026" \
  -l 127.0.0.1:12222 --timeout 20s

# B 端（将收到的 P2P 流转发到本机 127.0.0.1:22）：
./proxy p2p --stun stun.l.google.com:19302 -p 40002 \
  --peer 198.51.100.11:40001 --kcp-key "P2PSharedSecret2026" \
  -l 127.0.0.1:0 -T 127.0.0.1:22 --timeout 20s

# 步骤 3：看到 "Hole-punch succeeded!" 后，在 A 端直接连接本地端口
ssh -p 12222 user@127.0.0.1
```

---

## 第 9 章：透明代理（Linux iptables `REDIRECT` 与 `TUN` 虚拟网卡）

本章介绍两种无需在应用内逐个配置代理参数的 Linux 全透明代理方案：
- **9.1 iptables `REDIRECT`（TCP 透明代理）**：内核 netfilter 劫持 TCP 流量并重定向至 `sps --redir` 或 `http`，轻量、无虚拟网卡开销；
- **9.2 `proxy tun`（L3 虚拟网卡全局 TCP + UDP 透明代理）**：创建 TUN 设备并自动安装 Linux 策略路由 + 防环路 `fwmark`，天然接管所有 TCP 与 UDP 流量（含 DNS、QUIC 等）。

### 9.1 Linux iptables `REDIRECT`（`sps --redir` 与 `http`）

```mermaid
flowchart LR
    APP["局域网设备 / 本机应用"] -->|"原始目标 IP:Port"| IPT["Linux netfilter (nat 表 PROXY 链 REDIRECT)"]
    IPT -->|"重定向至本地 :8888 (保留 SO_ORIGINAL_DST)"| SPS["proxy sps --redir -p :8888"]
    SPS -->|"加密转发 (如 wss/tls/socks5)"| UP["远端上级代理 (203.0.113.50:38081)"]
```

> [!IMPORTANT]
> - `sps --redir` 仅支持 **Linux**（IPv4 读取 `SO_ORIGINAL_DST`，IPv6 读取 `IP6T_SO_ORIGINAL_DST`），且要求本地为无包装纯 TCP 监听（`-t tcp`，不能开启本地流加密或压缩），非 Linux 启动会立即报错拒绝。
> - `proxy http` 在普通 TCP 监听下同样支持透明 HTTP/TLS（自动嗅探 HTTP `Host` / TLS `SNI`，HTTP/1.0 无 Host 时回落 `SO_ORIGINAL_DST`）。
> - **程序不会自行安装 `iptables`/`nftables` 规则**，需按下方脚本配置并排除上级代理 IP 以防路由环路。

**步骤 1：启动透明代理监听进程（以 `:8888` 为例）**

```bash
# 方式 A：使用 sps --redir（任意 TCP 协议均可透明转发）
./proxy sps --redir -t tcp -p 0.0.0.0:8888 \
  -P "httpwss://203.0.113.50:38081?parent-tls-single=true" \
  --ca ca.crt --max-conns-rate 0 --daemon --log /var/log/sps-redir.log

# 方式 B：使用 proxy http（仅需透明代理 80/443 HTTP/TLS，且支持 blocked/direct/geo 分流）
./proxy http -t tcp -p 0.0.0.0:8888 --always \
  -T tls -P 203.0.113.50:38081 -C client.crt -K client.key --ca ca.crt
```

**步骤 2：配置 Linux `iptables` NAT 重定向规则（确保端口与上面 `-p` 一致！）**

```bash
# 上级代理服务器公网 IP（务必放行直连，防止代理自身流量回环！）
PROXY_SERVER_IP="203.0.113.50"
# 本地 proxy 监听端口（与上面 -p :8888 严格一致）
PROXY_LOCAL_PORT="8888"

# 1) 创建自定义链 PROXY
sudo iptables -t nat -N PROXY

# 2) 放行上级代理 IP 及本机/私网/组播保留网段
sudo iptables -t nat -A PROXY -d "$PROXY_SERVER_IP" -j RETURN
for cidr in 0.0.0.0/8 10.0.0.0/8 127.0.0.0/8 169.254.0.0/16 \
            172.16.0.0/12 192.168.0.0/16 224.0.0.0/4 240.0.0.0/4; do
  sudo iptables -t nat -A PROXY -d "$cidr" -j RETURN
done

# 3) 将其余 TCP 流量重定向到本地代理端口（若只代理 Web 可加 --dport 80 / 443）
sudo iptables -t nat -A PROXY -p tcp -j REDIRECT --to-ports "$PROXY_LOCAL_PORT"

# 4) 挂载到 PREROUTING（局域网转发流量）与 OUTPUT（本机出站流量）
sudo iptables -t nat -A PREROUTING -p tcp -j PROXY
sudo iptables -t nat -A OUTPUT -p tcp -j PROXY
```

> [!TIP]
> 若需同时支持 IPv6 透明重定向，需在 `ip6tables -t nat` 中排除 `::1/128`、`fe80::/10`、`fc00::/7` 与上级 IPv6 地址，并确保 `sps` 监听在 `[::]:8888`（或同时 `-p 0.0.0.0:8888,[::]:8888`）。

**步骤 3：验证与清理规则**

```bash
# 验证：无需设置任何 HTTP_PROXY 环境变量，直接 curl 走透明代理
curl -v https://httpbin.org/ip

# 查看命中计数
sudo iptables -t nat -L PROXY -nv

# 卸载恢复
sudo iptables -t nat -D PREROUTING -p tcp -j PROXY
sudo iptables -t nat -D OUTPUT -p tcp -j PROXY
sudo iptables -t nat -F PROXY
sudo iptables -t nat -X PROXY
```

### 9.2 `proxy tun` 虚拟网卡全局透明代理（TCP + UDP）

`proxy tun` 基于 `sing-tun` 在操作系统中创建 L3 虚拟网卡，将全部 TCP 与 UDP 流量直接出站或转发给上游 SOCKS5 代理（支持带认证的 `--socks5`）。

```mermaid
flowchart LR
    APP["任意应用 (TCP / UDP / DNS)"] -->|"默认路由表 100000+ifindex"| TUN["TUN 虚拟网卡 (默认 198.18.0.1/30, MTU 9000)"]
    TUN -->|"system / mixed / gvisor 协议栈"| SVC["proxy tun (出站 Socket 打 fwmark 0x20000000 绕过回环)"]
    SVC -->|"SOCKS5 TCP + UDP (支持认证)"| S5["上游 SOCKS5 (127.0.0.1:1080)"]
    S5 --> NET["物理网卡 (eth0) 出站"]
```

**三种网络栈（`--stack`）对比**：
- `system`：纯内核协议栈转发，零用户态 TCP 协议栈开销，吞吐最高；
- `mixed`：TCP 走内核 `system` 栈 + UDP 走 `gvisor` 栈（需带 `-tags=with_gvisor` 编译，官方发行包已内置）；
- `gvisor`：全用户态 gVisor 协议栈，隔离性与跨环境兼容性最佳（同样需 `-tags=with_gvisor`）。

**Linux 策略路由与自动防环路原理**：
当启用 `-A` / `--auto-route` 时，`proxy tun` 在 Linux 上自动完成以下动作，无需手写 `iptables`：
1. 创建非持久独占 TUN 设备（进程异常崩溃时内核自动销毁设备与关联路由）；
2. 在独立路由表 `100000 + ifindex` 安装 IPv4/IPv6 默认路由指向 TUN，并在 `ip rule` 安装策略规则：仅对**未携带标记 `0x20000000`（`1<<29`）** 的流量查该表；
3. `proxy tun` 自身打开的上游 SOCKS5 / 直连出站套接字全部自动设置 `SO_MARK = 0x20000000`，因此精准命中主路由表经物理网卡出站，彻底杜绝流量回环；
4. 收到 `SIGTERM`/`SIGINT` 优雅退出时，自动撤销所有自建 `ip rule` 并恢复原有网络路由（保留用户原有其他策略规则）。

**实战示例（带认证 SOCKS5 上游 + 常驻守护）**：

```bash
# 1) 启动上游 SOCKS5（须开启 --udp 以支持 TUN 的 UDP 与 DNS 转发）
./proxy socks -t tcp -p 127.0.0.1:1080 -a tunuser:TunPass2026 --udp --udp-port 0 --max-conns-rate 0 --daemon

# 2) 使用 mixed 栈启动全局 TUN（需 root 或 CAP_NET_ADMIN 权限）
sudo ./proxy tun \
  --name goproxy0 \
  --stack mixed \
  --inet4 198.18.0.1/30 \
  --mtu 9000 \
  --auto-route \
  --socks5 "socks5://tunuser:TunPass2026@127.0.0.1:1080" \
  --udp-timeout 60s \
  --daemon --forever --log /var/log/proxy-tun.log

# 若偏好纯用户态 gVisor 栈（并支持 IPv6 双栈）：
sudo ./proxy tun \
  --name goproxy0 \
  --stack gvisor \
  --inet4 198.18.0.1/30 \
  --inet6 fd00:198:18::1/126 \
  --auto-route \
  --socks5 "tunuser:TunPass2026@127.0.0.1:1080"
```

> [!WARNING]
> **切勿给 `--inet4` 传入 `/32` 掩码**（例如 `198.18.0.1/32`），`system`/`mixed` 栈需要至少 `/30` 来分配对端地址；若同时启用 `--inet6`，`--mtu` 不得低于 `1280`。

**端到端验证**：

```bash
# 1) 确认路由已指向 TUN 网卡
ip route get 1.1.1.1
# 预期输出包含：dev goproxy0 ...

# 2) 查看自动安装的策略路由规则与防环路 fwmark
ip rule show

# 3) 验证全局 TCP（含半关闭）与 UDP（DNS）均已接管
curl -s https://httpbin.org/ip
dig @1.1.1.1 example.com A +short
```

---

## 第 10 章：智能分流、黑白名单与域名重写

### 10.1 参数总览与准确对照

> [!IMPORTANT]
> 请严格以本仓库实际注册的 CLI 标志为准（本实现**不注册** `--ip-block`、`--ip-direct` 或 `--ip-only` 参数，而是通过下表组合实现完整的客户端/目标访问控制与智能分流）：

| 能力类别 | 实际 CLI 参数 | 适用子命令 | 匹配语义与优先级 |
| --- | --- | --- | --- |
| 域名分流（走上级 / 直连） | `-b`/`--blocked`、`-d`/`--direct`、`--intelligent` | `http`、`socks` | **右后缀匹配**（`baidu.com` 匹配自身及所有子域）；`blocked` 优先于 `direct`，未命中按 `--intelligent`（`parent` / `direct` / `intelligent`）决定 |
| 域名访问控制（放行 / 拦截） | `--only`、`--stop`、`--stop-port` | `http`、`socks`、`sps` | 裸域名**精确匹配**；`*.a.com` 单级通配；`**.a.com` 多级后缀通配；若同时设 `--only` 与 `--stop`，仅 `--only` 生效 |
| 客户端 IP / CIDR 策略 | `--ip-allow`、`--ip-deny`、`--ip-limit` | 全系代理与隧道支持 allow/deny；`http`/`socks`/`sps` 支持 `ip-limit` | 支持单 IP、IPv6、CIDR（如 `10.0.0.0/8`）与通配符（如 `192.168.1.*`）；`--ip-limit` 按最长前缀匹配绑定并发、限速与专属上级 |
| GeoIP / GeoSite 地理分流 | `--geoip`、`--geo-country`、`--geosite` | `http`、`socks`、`sps` | `http`/`socks` 命中走上级，其余交 `--intelligent`；`sps` 命中走上级，**其余自动直连**；`sps` 的 UDP 同样生效 |
| 目标/路径改写 | `--rewrite`（`--rewriter-rules`） | `sps`（目标 `host:port` 重定向）、`rhttp`（URL 路径前缀改写） | `sps` 支持通配符 `**.b.com:80 10.0.0.2:80` |
| 静态 Hosts 覆盖 | `--hosts` | `http`、`socks`、`sps`、`dns` | 支持标准 hosts、`ip@domain` 内联、`file://`、`base64://`、`str://` |

**通用值来源语法**：`--blocked`、`--direct`、`--only`、`--stop`、`--stop-port`、`--ip-allow`、`--ip-deny`、`--rewrite`、`--hosts`、`--client-keys` 均支持 4 种写法：
1. 普通文件路径（如 `/etc/goproxy/blocked.txt`）
2. `file:///etc/goproxy/blocked.txt`
3. `str://a.com,b.com`（英文逗号分隔内联规则）
4. `base64://<Base64编码的规则文本>`

### 10.2 `blocked` / `direct` / `intelligent` 智能分流与域名黑白名单

```bash
# blocked.txt：命中则走上级（后缀匹配）
cat > blocked.txt <<'EOF'
google.com
github.com
EOF

# direct.txt：命中则直连（后缀匹配）
cat > direct.txt <<'EOF'
baidu.com
internal.corp
EOF

# stop.txt：禁止访问的域名（裸域精确匹配，多级通配用 **）
cat > stop.txt <<'EOF'
ads.example.com
**.malware-domain.test
EOF

# stop-port.txt：禁止访问的目标端口（防滥用发垃圾邮件）
cat > stop-port.txt <<'EOF'
25
465
587
EOF

# 启动智能模式 HTTP 代理：未收录域名先直连探测（3s 超时），不通则自动切换走上级并缓存结果
./proxy http -t tcp -p 127.0.0.1:8080 \
  -T tls -P proxy.example.internal:38081 -C client.crt -K client.key --ca ca.crt \
  -b blocked.txt -d direct.txt \
  --intelligent intelligent --http-timeout 3000 --interval 10 \
  --stop stop.txt --stop-port stop-port.txt
```

**仅放行白名单（`--only`）示例**（例如内网爬虫/支付网关只允许访问指定域名）：

```bash
./proxy http -t tcp -p 127.0.0.1:8080 \
  --only "str://api.stripe.com,*.weixin.qq.com,**.alipay.com"
```

### 10.3 客户端 IP CIDR 访问控制与精细策略（`--ip-allow` / `--ip-deny` / `--ip-limit`）

```bash
# ip-allow.txt：只允许内网网段与指定办公出口访问
cat > ip-allow.txt <<'EOF'
127.0.0.1
10.20.0.0/16
192.168.1.*
2001:db8:1::/48
EOF

# ip-limit.txt：按源 IP / CIDR（最长前缀优先）分配独立并发数、单连接限速与专属上级
# 格式：ip_or_cidr:conns:rate:upstream（IPv6 需用方括号 [2001:db8::1]:conns:rate:upstream）
cat > ip-limit.txt <<'EOF'
10.20.1.50:200:10M:http://vip-up.internal:3128
10.20.0.0/16:20:2M:http://std-up.internal:3128
[2001:db8:1::10]:50:5M:
EOF

./proxy sps -p 0.0.0.0:8080 \
  --ip-allow ip-allow.txt \
  --ip-limit ip-limit.txt \
  -P http://default-up.internal:3128 \
  --max-conns-rate 0
```

> [!TIP]
> `--ip-limit` 文件每 10 秒自动热重载，修改后无需重启服务。如果既配置了 `--ip-allow` 又配置了 `--ip-deny`，出于安全默认仅校验 `--ip-allow` 白名单。

### 10.4 GeoIP + GeoSite 国内外智能分流

```mermaid
flowchart TD
    REQ["代理请求 (域名 / IP)"] --> GS{"命中 --geosite 规则?"}
    GS -->|"是"| UP["经上级代理出站"]
    GS -->|"否"| GI{"解析 IP 命中 --geo-country?"}
    GI -->|"是"| UP
    GI -->|"否"| DIR["http/socks: 交 --intelligent 处理 / sps: 自动直连"]
```

`--geosite` 支持 4 种规则前缀，且在**启动时严格编译校验全部正则**（非法正则会报错并精确指出文件名与行号）：
- 裸域名或 `domain:example.com`：匹配自身与所有子域；
- `full:www.example.com`：严格精确匹配；
- `keyword:google`：包含子串匹配；
- `regexp:^.*\.openai\.com$`：Go 正则匹配。

```bash
cat > geosite-proxy.txt <<'EOF'
# 强制走上级的目标域名规则
domain:github.com
domain:docker.io
full:api.openai.com
keyword:googleapis
regexp:^.*\.cloudfront\.net$
EOF

# 示例：海外域名/美国 IP 走上级，其余（如国内流量）直连
# 注意：GeoIP 解析域名 IP 时遵循 --dns-address；--geosite 也可不配 --geo-country 单独使用
./proxy sps -p 127.0.0.1:8080 \
  -P "socks5://203.0.113.50:1080" \
  --geosite geosite-proxy.txt \
  --geoip /etc/goproxy/GeoLite2-Country.mmdb \
  --geo-country US \
  --dns-address 223.5.5.5:53 \
  --udp
```

### 10.5 目标重定向（`sps --rewrite`）与静态 Hosts（`--hosts`）

**1) `sps --rewrite`（透明重写连接目标 `host:port`）**：

```bash
cat > rewrite.rules <<'EOF'
# 源目标(支持通配)          实际重定向目标
api.staging.local:80        10.0.0.12:8080
**.preview.internal:443     10.0.0.20:8443
192.168.0.11:80             10.0.0.12:8080
EOF

./proxy sps -p 127.0.0.1:8080 --rewrite rewrite.rules
# 验证：客户端请求 api.staging.local:80，实际透明连接 10.0.0.12:8080
curl -x http://127.0.0.1:8080 http://api.staging.local/status
```

**2) `--hosts` 静态域名解析覆盖**：

支持标准 `/etc/hosts` 格式与原版内联 `ip@domain` 写法（适用于 `http`、`socks`、`sps`、`dns`）：

```bash
# 内联写法（支持 IPv4 与 [IPv6]）
./proxy http -t tcp -p 127.0.0.1:8080 \
  --hosts "10.0.0.88@db.internal,[::1]@local6.test"

# 文件写法
cat > custom.hosts <<'EOF'
10.0.0.88  db.internal cache.internal
2001:db8::88 ipv6.internal
EOF
./proxy sps -p 127.0.0.1:8080 --hosts custom.hosts
```

---

## 第 11 章：负载均衡、高可用与健康检查

`http`、`socks`、`sps`、`tcp`、`rhttp` 均内置多上级负载均衡与后台探活健康检查（`udp` 同样支持多 `-P` 轮询与 `-I` 探活），只需重复指定 `-P`（`rhttp` CLI 为 `-b` 或 TOML `upstream`）即可启用。

```mermaid
flowchart LR
    C["客户端请求"] --> LB["proxy 负载均衡器 (--lb-method)"]
    LB -->|"探活 / 分发"| P1["上级节点 #1 (Healthy, RTT 12ms)"]
    LB -->|"探活 / 分发"| P2["上级节点 #2 (Healthy, RTT 28ms)"]
    LB -.->|"连续 3 次探测失败 -> 自动摘除"| P3["上级节点 #3 (Unavailable)"]
```

### 11.1 全部 6 种负载均衡算法实战

| 算法值（`--lb-method`） | 调度策略 | 适用场景 |
| --- | --- | --- |
| `roundrobin`（默认） | 在所有健康节点间顺序轮询 | 后端节点规格一致的通用流量分发 |
| `leastconn` | 选择当前活跃连接数最少的健康节点 | 长连接（WebSocket、数据库、大文件下载） |
| `leasttime` | 选择最近测得 RTT 延迟最低的健康节点 | 跨地域多线路自动择优低延迟节点 |
| `hash` | 对来源客户端 IP 做一致性哈希映射；追加 `--lb-hashtarget` 可改为按**目标域名/地址**哈希 | 需要会话粘滞（同一客户端或同一目标站固定出口 IP） |
| `weight` | 按 `当前连接数 / 权重` 最小优先调度（支持 `#权重` 或 `?weight=N` / `?w=N`） | 异构机器规格按比例分配流量 |
| `batch` | **每次请求并发探测全部健康候选节点，首个响应者胜出** | 对单次建连延迟敏感或弱网多线竞速场景 |

#### 1) 轮询 / 最少连接 / 最低延迟

```bash
# 最低延迟（leasttime）+ 强制走上级
./proxy http -t tcp -p 127.0.0.1:8080 --always \
  -P http://10.0.0.11:3128 \
  -P http://10.0.0.12:3128 \
  -P http://10.0.0.13:3128 \
  --lb-method leasttime --max-conns-rate 0
```

#### 2) 哈希亲和（客户端 IP 哈希与 `--lb-hashtarget` 目标哈希）

```bash
# 按目标主机哈希：访问同一目标站点始终走同一上级，避免目标站触发风控
./proxy sps -p 127.0.0.1:8080 \
  -P socks5://10.0.0.11:1080 \
  -P socks5://10.0.0.12:1080 \
  --lb-method hash --lb-hashtarget --max-conns-rate 0
```

#### 3) 权重调度（`weight`）

> [!IMPORTANT]
> 使用 `--lb-method weight` 时，**所有 `-P` 上级都必须配置正整数权重**（支持 `url#权重`、`?weight=N` 或 `?w=N` 写法）；若其中任意一个上级未设权重或权重 `<= 0`，权重会被统一回退为 `1`。

```bash
# 节点 1 权重 30，节点 2 权重 10（约 3:1 负载比例）
./proxy sps -p 127.0.0.1:8080 \
  -P "http://10.0.0.11:3128?weight=30" \
  -P "http://10.0.0.12:3128?weight=10" \
  --lb-method weight --max-conns-rate 0

# 裸地址也可使用 #权重 写法（适用于 tcp / http / socks）
./proxy tcp -p 127.0.0.1:13306 \
  -P "10.0.0.11:3306#3" \
  -P "10.0.0.12:3306#1" \
  --lb-method weight
```

#### 4) 并发竞速（`batch`）

```bash
# http / socks / sps / tcp / rhttp 全系支持 batch
./proxy http -t tcp -p 127.0.0.1:8080 --always \
  -P http://10.0.0.11:3128 \
  -P http://10.0.0.12:3128 \
  --lb-method batch --lb-timeout 2000 --max-conns-rate 0
```

### 11.2 健康检查、故障摘除与主备高可用（`--lb-onlyha`）

**核心探活与容错机制（源码行为）**：
- **主动健康检查间隔**：
  - `http`、`tcp`、`udp` 支持 `-I` / `--check-parent-interval`（默认 `5s`，裸数字单位为**秒**）；**设为 `0` 时禁用后台主动探活**并直接将所有上级标记为可用。
  - 全部支持负载均衡的子命令均支持 `--lb-retrytime`（默认 `5s`，**裸数字单位为毫秒**，如 `3000` 或 `3s`）和 `--lb-timeout`（默认继承 `--timeout`，裸数字单位为毫秒）。
- **防抖摘除与恢复状态机**：单节点需**连续 3 次探测失败**才标记为不可用并摘除，故障恢复后需**连续 2 次探测成功**才重新加回健康池；同时真实业务拨号失败/成功也会实时更新节点状态与 RTT。
- **纯主备高可用（`--lb-onlyha`）**：正常时所有流量只走当前主节点；当主节点建连失败时，下一次请求自动切至健康的备用节点（若备节点尚未完成 2 次探活，也会按配置顺序尝试下一节点）；目标站通过上级返回业务拒绝（如 403/404）不会误触发上级摘除。

```bash
# 主备高可用示例：主节点 10.0.0.11，备节点 10.0.0.12，每 3 秒探活一次，探活超时 1.5 秒
./proxy http -t tcp -p 127.0.0.1:8080 --always \
  -P http://10.0.0.11:3128 \
  -P http://10.0.0.12:3128 \
  --lb-onlyha -I 3 --lb-timeout 1500
```

**端到端故障转移验证**：

```bash
# 1) 正常请求命中主节点 10.0.0.11
curl -x http://127.0.0.1:8080 -s https://httpbin.org/ip

# 2) 停止主节点 10.0.0.11 后再次请求，验证自动无感切换至备节点 10.0.0.12
curl -x http://127.0.0.1:8080 -s https://httpbin.org/ip
```

---

## 第 12 章：DNS 代理与缓存加速（`dns`）

`proxy dns` 在**同一监听地址与端口上同时受理 UDP 与 TCP DNS 查询**（默认 `:53`，使用 `-p 127.0.0.1:0` 时双协议自动共享同一个系统分配端口），支持穿透加密上级代理实现防污染解析、多上游并发竞速、自定义分流转发规则、静态 `--hosts` 覆盖及磁盘持久化缓存。

```mermaid
flowchart LR
    C["客户端 / dig (UDP 或 TCP :5353)"] --> DNS["proxy dns (本地缓存 + --hosts + --forward)"]
    DNS -->|"proxy 规则 / --default proxy"| UP["加密上级代理 (TLS/KCP HTTP/SOCKS5)"]
    UP -->|"TCP DNS 并发竞速 (-q)"| R1["1.1.1.1:53 / 8.8.8.8:53 / 9.9.9.9:53"]
    DNS -->|"direct 规则 / 指定 IP:Port"| R2["本地/内网 DNS (223.5.5.5:53)"]
```

### 12.1 穿透加密上级防污染解析实战

```bash
# 场景 A：通过 TLS 加密的上级 HTTP 代理并发查询 1.1.1.1 / 8.8.8.8 / 9.9.9.9（最快响应胜出）
./proxy dns -p 127.0.0.1:5353 \
  -S http -T tls -P proxy.example.internal:38081 \
  -C client.crt -K client.key --ca ca.crt \
  -A proxyuser:ProxyPass \
  -q "1.1.1.1:53,8.8.8.8:53,9.9.9.9:53" \
  -e 300 -f ./dns-cache.dat \
  --default proxy

# 场景 B：通过 KCP 加密的上级 SOCKS5 代理查询（弱网防丢包）
./proxy dns -p 127.0.0.1:5353 \
  -S socks -T kcp -P 203.0.113.50:38081 \
  --kcp-key "KcpSecret2026" --kcp-mode fast2 \
  -q "1.1.1.1:53,8.8.8.8:53" \
  -e 0 -f ./dns-cache.dat
```

> [!WARNING]
> **参数提醒**：在 `proxy dns` 中，`-f` 表示 `--cache-file`（持久化缓存文件路径，传 `-f ""` 关闭落盘），**开启崩溃自启必须使用完整参数 `--forever`**；`-i` 为 `--timeout`（默认 `15s`，裸数字为毫秒）。

### 12.2 `--forward` 分流解析、`--hosts` 覆盖与缓存 TTL 机制

**1) `--forward`（别名 `--resolve-rules`）分流文件格式**：

每行 `<域名或通配模式> <解析器列表>`；若下一行仅写域名模式，则自动继承上一行的解析器组。解析器支持 `proxy`、`direct`、`system` 或显式 `IP:Port`（逗号或空格分隔并发竞速）：

```bash
cat > resolve.rules <<'EOF'
# 国内外分流示例
*.cn              223.5.5.5:53,119.29.29.29:53
*.corp.internal   10.0.0.53:53
*.google.com      proxy
*.github.com
EOF

# 自定义静态 hosts（支持 IPv4、IPv6、通配符，文件模式每 30 秒自动热重载）
cat > dns.hosts <<'EOF'
10.0.0.100  git.corp.internal
10.0.0.101  *.dev.internal
2001:db8::1 ipv6.corp.internal
EOF

./proxy dns -p 127.0.0.1:5353 \
  -S socks -T tcp -P 127.0.0.1:1080 \
  --forward resolve.rules \
  --hosts dns.hosts \
  --default direct \
  -q "223.5.5.5:53" \
  -e 0 -f ./dns-cache.dat \
  --ip-allow "str://127.0.0.1,10.0.0.0/8"
```

**2) 缓存与安全保护细节**：
- **`-e` / `--dns-ttl`**：默认 `300` 秒（`5m`），采用**命中滑动续期**（普通正答空闲超过该时长后过期）；设为 `-e 0` 时以应答首条记录的 TTL 作为空闲时长（若首条 TTL 为 0 则取 300s）；携带 DNSSEC/AD 标记的应答采用固定到期时间。
- **防泄漏保护**：当精确域名规则走 `proxy` 且上级认证被拒或连接异常时，本实现**绝不会降级直连或泄漏查询给系统 DNS**；仅在精确规则通过认证但收到空应答时按规则回退一次 `--default`。需要全部查询强制走上级时始终保持 `--default proxy`。

### 12.3 `dig` 端到端实测（UDP / TCP / 缓存命中）

```bash
# 1) 验证 --hosts 静态覆盖（UDP）
dig @127.0.0.1 -p 5353 git.corp.internal A +short
# 预期输出：10.0.0.100

# 2) 验证 TCP DNS 入口（支持连接复用）
dig +tcp @127.0.0.1 -p 5353 example.com A +stats | grep -E "ANSWER SECTION|Query time"

# 3) 连续执行两次 UDP 查询，对比第一次（回源）与第二次（缓存命中 0~1 msec）延迟
dig @127.0.0.1 -p 5353 example.com A | grep "Query time"
dig @127.0.0.1 -p 5353 example.com A | grep "Query time"
```

---

## 第 13 章：反向 HTTP 代理与站点镜像（`rhttp`）

`proxy rhttp` 提供 HTTP/HTTPS 反向代理、TLS 终止、多域名 SNI 路由、路径前缀白名单/黑名单、URL 路径重写、多后端负载均衡（含 `--lb-method batch`）以及站点镜像加速（覆盖原手册第 12 章与第 18 章）。

```mermaid
flowchart LR
    U["浏览器 / 客户端"] -->|"HTTPS :443 (SNI 路由)"| RH["proxy rhttp (-c rhttp.toml / -b)"]
    RH -->|"--lb-method batch / roundrobin"| B1["后端应用 #1 (10.0.1.10:8080)"]
    RH -->|"自动故障摘除"| B2["后端应用 #2 (10.0.1.11:8080)"]
```

### 13.1 方式一：命令行快捷启动（多后端 + 路径重写 + `batch` 负载）

适用于单服务快速反向代理与压测，支持重复传入 `-b`（`--backend`）与 `--rewrite src=dst`：

```bash
# 启用 HTTPS 终止，路径 /v1 改写为 /api/v1，使用 batch 并发竞速选最快后端
./proxy rhttp \
  -p 0.0.0.0:8443 \
  -C server.crt -K server.key \
  -b http://10.0.1.10:8080 \
  -b http://10.0.1.11:8080 \
  --rewrite "/v1=/api/v1" \
  --lb-method batch \
  --lb-retrytime 5000 \
  --lb-timeout 3000 \
  --timeout 15000
```

### 13.2 方式二：TOML 配置文件（多域名 SNI、路径保护与反向暴露内网服务）

通过 `-c` / `--config`（别名 `--conf`）加载 TOML 配置，支持在一个进程内同时承载多个虚拟主机（`[[host]]`）：

```toml
# rhttp.toml - 完整虚拟主机配置示例

# 虚拟主机 1：HTTPS 终止 + 多后端 + 路径前缀放行 + 正则 403 拦截 + 域名别名
[[host]]
bind = "https://app.example.com:443"
tlscert = "/etc/goproxy/app.crt"       # 若设为 "default" 且未传 -C/-K，将自动生成自签名 ECDSA 证书
tlskey  = "/etc/goproxy/app.key"
target  = "http://10.0.1.10:8080"
upstream = "10.0.1.10:8080 10.0.1.11:8080"
timeout = 10000                        # 单位：毫秒
bind-alias = [
  "https://app.example.com:443 www.example.com:443 m.example.com:443"
]
bind-path = ["/api/", "/static/", "/healthz"]
403 = ["^/api/internal/", "\\.env$"]

# 虚拟主机 2：同一 :443 端口上按 SNI 路由到另一套后端与证书
[[host]]
bind = "https://docs.example.com:443"
tlscert = "/etc/goproxy/docs.crt"
tlskey  = "/etc/goproxy/docs.key"
target  = "http://10.0.2.20:3000"
upstream = "10.0.2.20:3000"
timeout = 10000
```

启动并配合 `--lb-method batch` 与客户端 IP 访问控制：

```bash
./proxy rhttp -c rhttp.toml --lb-method batch --ip-deny "str://198.51.100.99" --daemon --log /var/log/rhttp.log
```

### 13.3 实战案例：反向镜像加速远端 HTTPS 站点（原手册第 18 章）

在网络通畅的 VPS 上将远端 HTTPS 站点反向代理为本地 HTTP/HTTPS 镜像入口：

```toml
# mirror.toml
[[host]]
bind = "http://203.0.113.22:7777"
target = "https://github.com"
upstream = "github.com:443"
timeout = 10000
```

```bash
./proxy rhttp -c mirror.toml --daemon --log /var/log/mirror.log
```

**端到端验证**：

```bash
# 验证虚拟主机 SNI 与 Host 路由
curl --resolve app.example.com:443:127.0.0.1 --cacert ca.crt -i https://app.example.com/healthz

# 验证 403 路径保护（预期返回 403 Forbidden）
curl --resolve app.example.com:443:127.0.0.1 --cacert ca.crt -i https://app.example.com/api/internal/secret

# 验证镜像入口
curl -I http://203.0.113.22:7777/
```

---

## 第 14 章：外部鉴权、流量统计与远程控制（Callbacks & `agent`）

本章覆盖生产多租户代理平台最核心的 4 套外部控制闭环：`--auth-url` 动态鉴权与策略下发、`--traffic-url` 流量计量上报（及 ProxyAdmin Free v5.3 映射计费）、`--control-url` 实时强踢断连，以及 `proxy agent` 远端进程托管。

```mermaid
flowchart TB
    C["代理客户端"] --> P["proxy (http / socks / sps)"]
    P -->|"1. GET --auth-url (返回 204 + 策略头)"| AUTH["外部鉴权 API"]
    P -->|"2. GET/POST --traffic-url (返回 204)"| TRF["流量计量收集 API"]
    P -->|"3. POST --control-url (返回待断连 JSON)"| CTL["实时连接控制 API"]
    AG["proxy agent -c https://..."] <-->|"register / poll / report"| CTRL["自建 HTTP(S) JSON 控制器"]
    AG -->|"拉起 / 停止子进程"| P
```

### 14.1 外部认证回调（`--auth-url` + `--auth-cache`）

**请求契约（`http`、`socks`、`sps`）**：
- `proxy` 向 `--auth-url` 发送 `HTTP GET`，附带查询参数：`user`、`pass`、`ip`、`client_addr`、`local_addr`、`target`（SOCKS5 为空）、`service`（`http` 或 `socks`）、`sps`（`1` 或 `0`）。
- **仅 HTTP `204 No Content` 代表放行**，其他状态码（或超时/网络错误）均拒绝；**绝不跟随 3xx 重定向**。
- 当配置 `--auth-nouser` 时，允许客户端不传凭据但仍调用 `--auth-url`（此时 `user`/`pass` 为空，便于基于源 IP 白名单或动态策略鉴权）。
- 认证缓存：`--auth-cache 60` 缓存成功结果 60 秒，`--auth-fail-cache 10` 缓存失败结果 10 秒（裸数字为秒，默认 `0` 关闭）。

**支持的全部 12 个动态策略响应头（HTTP 204 时生效）**：

| 响应头 | 含义与单位 |
| --- | --- |
| `userconns` / `ipconns` | 用户 / 客户端 IP 最大并发连接数（正整数，`0` 或省略不限） |
| `userrate` / `iprate` | 用户 / 客户端 IP 单连接限速（字节/秒） |
| `userTotalRate` / `ipTotalRate` / `portTotalRate` | 用户 / 客户端 IP / 监听端口维度**总带宽上限**（字节/秒，优先级 `userTotalRate > ipTotalRate > portTotalRate`） |
| `userqps` / `ipqps` | 用户 / 客户端 IP 每秒新建连接数限制（含被拒请求计序，匿名连接仅计 `ipqps`） |
| `upstream` | 动态上级 URL，多个用 `;` 分隔，支持 `?weight=10` 权重与 `parent-type`/`ca`/`cert`/`key`/`timeout` 查询覆盖 |
| `outgoing` | 直连出口 IP（仅 `upstream` 为空时生效），支持单 IPv4/IPv6、CIDR、范围 `a-b` 及逗号分隔池 |
| `RotationTime` | `outgoing` 池随机切换的保持周期（秒） |

**可运行的最小鉴权 + 流量 + 控制回调示例（Python 3）**：

```python
# callback_server.py - 演示 --auth-url / --traffic-url / --control-url 三个接口
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse
import json

USERS = {"alice": "Pass2026"}
REVOKED_USERS = set()  # 将欠费/到期用户名加入此集合即可被 --control-url 主动断开

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path == "/auth":
            user, passw = q.get("user", [""])[0], q.get("pass", [""])[0]
            if USERS.get(user) == passw and user not in REVOKED_USERS:
                self.send_response(204)
                self.send_header("userconns", "20")
                self.send_header("userrate", "2097152")       # 2 MB/s 单连接
                self.send_header("userTotalRate", "10485760") # 10 MB/s 总带宽
                self.send_header("userqps", "10")
                self.end_headers()
            else:
                self.send_response(403)
                self.end_headers()
            return
        if u.path == "/traffic":
            print("[TRAFFIC GET]", {k: v[0] for k, v in q.items()}, flush=True)
            self.send_response(204)
            self.end_headers()
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        if self.path == "/traffic":
            records = json.loads(body.decode())
            print(f"[TRAFFIC BATCH] count={len(records)} sample={records[:1]}", flush=True)
            self.send_response(204)
            self.end_headers()
            return
        if self.path == "/control":
            form = parse_qs(body.decode())
            active = [x for x in form.get("user", [""])[0].split(",") if x]
            kick = [x for x in active if x in REVOKED_USERS]
            resp = json.dumps({"user": ",".join(kick), "ip": "", "conns": []}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)
            return
        self.send_response(404)
        self.end_headers()

ThreadingHTTPServer(("127.0.0.1", 19000), Handler).serve_forever()
```

启动 `proxy sps` 对接上述三个回调（若回调 API 需经代理访问，可加 `--auth-proxy http://...`）：

```bash
python3 callback_server.py &

./proxy sps -p 127.0.0.1:8080 \
  --auth-url http://127.0.0.1:19000/auth \
  --auth-cache 60 --auth-fail-cache 10 \
  --traffic-url http://127.0.0.1:19000/traffic \
  --traffic-mode fast --traffic-interval 5 --fast-global \
  --sniff-domain \
  --control-url http://127.0.0.1:19000/control \
  --control-sleep 15 \
  --max-conns-rate 0
```

### 14.2 流量统计模式与 ProxyAdmin Free v5.3 对接

1. **三种流量上报模式**（`http`、`socks`、`sps`、`tcp`、`udp`）：
   - `--traffic-mode normal`（默认）：连接结束时向 `--traffic-url` 发 `GET`。
   - `--traffic-mode fast --traffic-interval 5`：每个连接每 5 秒增量 `GET` 上报。
   - `--traffic-mode fast --fast-global`（高并发推荐）：所有连接汇总为单一后台批次，每 5 秒以 `POST application/json` 发送 JSON 数组 `[{...}, {...}]`；仅 HTTP `204` 确认消费，失败批次带指数退避自动重试（接收端建议做好幂等去重）。
   - `sps --sniff-domain` 开启后，即便客户端本地解析 DNS 只给 IP，上报字段仍会附带从 HTTP Host / TLS SNI 嗅探到的 `sniff_domain`。
2. **对接 ProxyAdmin Free v5.3（已验收）**：
   独立启动 `proxy server` 对接官方 ProxyAdmin Free v5.3 面板的 bridge 进行逐映射 TCP/UDP 流量计费时，需传入面板为该映射分配的 ID：

```bash
./proxy server -T tls -P 127.0.0.1:33080 -C proxy.crt -K proxy.key \
  -r ":28080@127.0.0.1:80" \
  --server-id "<ProxyAdmin映射ID>"
```

> [!WARNING]
> **商业版与集群版边界**：上述 `--server-id` 计费仅针对已实测验证的 **ProxyAdmin Free v5.3** 映射统计（详见 [README.md](../README.md#proxyadmin-流量统计)）。官方 **ProxyAdmin 商业版 / VIP 版与 Cluster v2.3** 的专有授权与集群编排协议**不在支持承诺内**，请查阅 [UNSUPPORTED.md](../UNSUPPORTED.md)。

### 14.3 主动断开用户连接（`--control-url`）

- `proxy` 每隔 `--control-sleep` 秒（默认 30s）向 `--control-url` POST `user`、`ip`、`conns`（JSON 数组 `[{"id","client","server","user"}]`）；高连接数时可加 `--control-gzip` 开启 Gzip 压缩请求体。
- 控制端返回 `{"user":"u1,u2","ip":"1.2.3.4","conns":["conn_id"]}`：若 `conns` 非空，优先精确断开指定连接 ID（忽略 `user`/`ip`）；否则断开匹配用户或 IP 的所有连接，并**立即失效其认证缓存**，防止断连瞬间借旧缓存重连。

### 14.4 远端托管：`proxy agent` 与自建 HTTP(S) JSON 控制器

本项目的 `proxy agent` 支持对接**自建 HTTP(S) JSON 控制器**（无需依赖官方闭源集群面板），适合批量运维多节点代理进程。

**自建 HTTP(S) JSON 控制器接口契约**：
- 每次请求自动携带请求头：`X-Proxy-Agent-Key: <key>` 与 `X-Proxy-Agent-ID: <id>`。
- `POST /agent/register`：节点启动注册，Body 为节点状态 JSON（`id`、`hostname`、`os`、`arch`、`go_version`、`procs`）。
- `POST /agent/poll`：按 `--interval`（默认 `5s`）轮询指令，控制器返回指令数组：
  ```json
  [
    {
      "id": "act-001",
      "type": "start",
      "name": "edge-http",
      "args": ["http", "-t", "tcp", "-p", "127.0.0.1:8080", "--max-conns-rate", "0"]
    },
    {
      "id": "act-002",
      "type": "start",
      "name": "nat-client",
      "args": ["client", "-T", "tls", "-P", "203.0.113.22:33080", "--k", "{AGENT_ID}"]
    }
  ]
  ```
  其中 `type` 支持 `start`、`stop`、`restart`、`status`；`args` 首位必须为合法服务子命令，且支持 `{AGENT_ID}` 占位符自动替换为本节点 `-i` 值（解决多节点共享同一份 `client` 模板时 Key 冲突问题）。子进程会通过就绪通道确认监听成功才回报 `ok: true`。
- `POST /agent/report`：上报单条指令执行结果（`id`、`ok`、`error`、`status`）。

**启动 `proxy agent`（带安全约束）**：

```bash
# 1) 远端控制器强制要求 HTTPS（仅本机回环直连允许 http://）
./proxy agent \
  -c https://controller.example.internal \
  -k "AgentClusterSecret2026" \
  -i node-hk-01 \
  --interval 5s \
  --daemon --forever --log /var/log/proxy-agent.log

# 2) 通过跳板代理连接远端控制器（使用 -u/--jumper 时必须显式指定 -i/--id！）
./proxy agent \
  -c https://controller.example.internal \
  -k "AgentClusterSecret2026" \
  -i node-edge-02 \
  -u "socks5://jumpuser:jumppass@10.0.0.10:1080" \
  --daemon --forever --log /var/log/proxy-agent.log
```

---

## 第 15 章：运维工具箱、安全加固、IPv6 与在线诊断

### 15.1 运维工具箱（`proxy tools`）

全部 4 个内置诊断工具均支持**子命令风格**（`proxy tools <name>`）与**经典 `-a` 风格**（`proxy tools -a <name>`）：

```bash
# 1) TCP 端口连通性探测（输出 OPEN 或 CLOSED）
./proxy tools port -H 203.0.113.22 -p 33080 -t 3s
./proxy tools -a port -H 203.0.113.22 -p 33080 -t 3s

# 2) 查询本机默认出站路由 IP
./proxy tools ip
./proxy tools -a ip

# 3) RFC 5780 STUN NAT 映射与过滤类型探测（评估 P2P 打洞可行性）
./proxy tools nattype -s stun.voipgate.com:3478 -t 3s
./proxy tools -a nattype -s stun.voipgate.com:3478 -t 3s

# 4) 端到端测试 SOCKS5 UDP 中继（支持凭据、自定义 DNS 与测试域名）
./proxy tools s5udp --s5addr "socks5://alice:Pass@127.0.0.1:1080" --s5dns 8.8.8.8:53 --s5domain example.com -t 3s
./proxy tools -a s5udp --s5addr "127.0.0.1:1080" --s5dns 1.1.1.1:53 --s5domain example.com
```

### 15.2 在线升级与安全校验（`proxy update`）

`proxy update` 内置多重完整性与安全防护：
- 校验官方 Release 元数据中的 **SHA-256 摘要**（或手工 `--sha256` 锁定）；
- 解压 `.tar.gz` 时完整验证 gzip CRC 尾部、限制解压大小并拒绝多二进制歧义包；
- 替换前解析并校验可执行文件头（**ELF / Mach-O / PE** 架构与入口段有效性），任何一步失败均**绝不覆写现有二进制**；
- Windows 替换失败时自动从 `.proxy-backup-*` 回滚原程序；
- 远程下载要求 HTTPS，仅本机回环地址或显式指定 `--sha256` 时允许明文 HTTP。

```bash
# 1) 检查并更新至最新 Release（若版本相同自动跳过）
./proxy update

# 2) 直连 GitHub 下载（跳过镜像）或强制重装指定版本
UPDATE_MIRROR=false ./proxy update --version v15.2.0 -f

# 3) 离线内网/自建制品库安全升级（必须携带 --sha256 校验）
./proxy update -f \
  --url "https://artifacts.corp.internal/goproxy/proxy-linux-amd64.tar.gz" \
  --sha256 "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
```

### 15.3 安全加固清单

#### 1) SSH 上游主机指纹严格校验（`http` / `socks` / `sps`）

本实现绝不跳过 SSH 主机密钥校验。生产推荐在命令行直接用 `--ssh-host-key-sha256` 锁定指纹，或用 `--ssh-known-hosts` 指定只读 `known_hosts`：

```bash
# 获取 OpenSSH SHA256 指纹
FP="$(ssh-keyscan -p 22 203.0.113.10 2>/dev/null | ssh-keygen -lf - -E sha256 | awk '{print $2; exit}')"

./proxy socks -t tcp -p 127.0.0.1:1080 --always \
  -T ssh -P 203.0.113.10:22 -u ops -S ~/.ssh/id_ed25519 \
  --ssh-host-key-sha256 "$FP"
```

#### 2) 全 12 个 TLS 子命令的自定义 CA 校验（`--ca`）

以下全部 12 个子命令均支持 `--ca <ca.crt 或 base64://...>` 验证对端证书链：
`http`、`socks`、`sps`、`tcp`、`udp`、`dns`、`bridge`、`server`、`client`、`tbridge`、`tserver`、`tclient`。

- 当未传 `--ca` 且非单向 TLS 时，客户端使用**证书精确指纹钉扎**（仅信任与自身 `-C` 完全相同的证书）；
- 当传入 `--ca ca.crt` 时，使用标准 X.509 证书链校验（服务端校验客户端证书由该 CA 签发，客户端校验服务端证书由该 CA 签发且 SAN/CN 与目标主机匹配）。

#### 3) 限速与连接风暴保护

- **单连接限速（`-r` / `--rate-limit` 或别名 `-l` / `--limit`）**：支持裸字节数及 `K`/`M`/`G`/`KB`/`MB`/`GB`/`KiB`/`MiB`/`GiB`（按 1024 进制换算，如 `-l 2M` = 2 MiB/s）。
- **并发与新建速率保护**：
  - `--max-conns`：对无独立用户/IP 配额的请求施加服务级最大并发连接数（默认 `0` 不限）；
  - `--max-conns-rate`：每秒最大新建连接数（默认 `20` 防连接风暴；压测或高吞吐网关按需设为 `0` 或具体阈值）；
  - `tcp` / `udp` 额外支持 `--ip-rate`（单客户端 IP 总带宽）与 `--port-rate`（单监听端口总带宽）。

```bash
# 示例：单连接限速 2 MiB/s、全局并发上限 500、每秒新建连接上限 100
./proxy http -t tcp -p 0.0.0.0:8080 -F users.txt \
  -l 2M --max-conns 500 --max-conns-rate 100

# 示例：tcp 转发同时按单连接、单 IP、单端口分层限速
./proxy tcp -p 0.0.0.0:18080 -P 10.0.1.50:8080 \
  -l 1M --ip-rate 5M --port-rate 50M --max-conns 200 --max-conns-rate 50
```

### 15.4 IPv6 监听、代理与跨地址族出口绑定

所有网络服务子命令均原生支持 IPv6 字面量 `[addr]:port`：

```bash
# 1) 纯 IPv6 监听 HTTP 代理
./proxy http -t tcp -p "[::1]:8080" --max-conns-rate 0

# 2) 纯 IPv6 监听 SOCKS5 并固定 IPv6 UDP 中继端口
./proxy socks -t tcp -p "[::1]:38080" --udp --udp-port 38081 --max-conns-rate 0

# 3) 双栈监听 + IPv4/IPv6 跨族混合出口池（按目标地址族自动匹配对应出口源 IP）
./proxy tcp -p "127.0.0.1:18080,[::1]:18080" \
  -P "[2001:db8::50]:443" \
  --bind-ip "[2001:db8::10],192.0.2.10:*"
```

**端到端验证**：

```bash
# 使用 curl -g 关闭方括号 globbing 测试 IPv6 代理入口
curl -g -x "http://[::1]:8080" -I https://example.com

# 测试 IPv6 固定端口 SOCKS5 UDP
./proxy tools s5udp --s5addr "socks5://[::1]:38080" --s5dns 8.8.8.8:53 --s5domain example.com
```

### 15.5 在线诊断与性能剖析（`--trace` / `--pprof` / `--debugger` / `--debug-dir`）

以下 4 个诊断参数注册在根命令持久化标志中，**适用于全部服务子命令，且可写在子命令之前或之后**：

```bash
# 1) 实时 HTTP pprof 调试服务（传纯端口 6060 自动安全绑定 127.0.0.1:6060，避免误暴露公网！）
./proxy --debugger 6060 --trace http -t tcp -p 127.0.0.1:8080 --max-conns-rate 0

# 2) 退出自动落盘 5 份性能 Profile（目录权限自动设为 0700，文件权限 0600，拒绝符号链接覆写）
./proxy --pprof --debug-dir ./profiles sps -p 127.0.0.1:33080 --max-conns-rate 0
# 按 Ctrl+C 或发送 SIGTERM 优雅退出后，./profiles 下自动生成：
# cpu.prof / memory.prof / block.prof / goroutine.prof / threadcreate.prof
```

**实时采集与离线分析**：

```bash
# 同时兼容原版 /proxy/.pprof/ 与标准 /debug/pprof/ 路径
curl -s http://127.0.0.1:6060/proxy/.pprof/goroutine?debug=1 | head -n 30
curl -s http://127.0.0.1:6060/debug/pprof/heap > heap.out

# 使用 Go 原生 pprof 分析热点 CPU 与内存分配
go tool pprof -top ./profiles/cpu.prof
go tool pprof -top -alloc_space ./profiles/memory.prof
```

### 15.6 KCP 调优参数与加密算法速查（覆盖原手册第 7 章）

凡支持 `-t kcp` / `-T kcp` 或 `proxy p2p` 的子命令均共用以下 KCP 调优标志：

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--kcp-key` | `secrect` | 预共享口令（**生产环境必须修改**） |
| `--kcp-method` | `aes` | 13 种加密：`aes`、`aes-128`、`aes-192`、`salsa20`、`blowfish`、`twofish`、`cast5`、`3des`、`tea`、`xtea`、`xor`、`sm4`、`none` |
| `--kcp-mode` | `fast` | 预设档位：`normal`(0/40/2/1)、`fast`(0/30/2/1)、`fast2`(1/20/2/1)、`fast3`(1/10/2/1)、`manual`（手工覆盖下述四项） |
| `--kcp-nodelay` / `--kcp-interval` / `--kcp-resend` / `--kcp-nc` | `0`/`50`/`0`/`0` | 仅 `--kcp-mode manual` 生效（别名 `--nodelay`/`--resend`/`--nc`） |
| `--kcp-mtu` | `1350` | UDP 最大传输单元（上限 1500） |
| `--kcp-sndwnd` / `--kcp-rcvwnd` | `1024` / `1024` | 发送/接收窗口包数（高带宽高延迟链路可调至 `2048`） |
| `--kcp-ds` / `--kcp-ps` | `10` / `3` | Reed-Solomon FEC 数据分片 / 冗余校验分片（设为 `0`/`0` 关闭 FEC 降开销） |
| `--kcp-sockbuf` | `4194304` | UDP 套接字收发缓冲大小（字节，默认 4 MiB） |
| `--kcp-acknodelay` / `--kcp-dscp` / `--kcp-keepalive` | `false` / `0` / `10` | 立即回 ACK / DSCP 标记 / 保活兼容参数 |
| `--kcp-nocomp` | `false` | CLI 兼容空操作参数（本项目 `kcp-go v5` 无内置压缩层，见 [UNSUPPORTED.md](../UNSUPPORTED.md)） |

---

## 延伸阅读

- **项目总览与发行包验收说明**：[../README.md](../README.md)
- **全部 19 个子命令完整参数参考手册**：[./CONFIGURATION.md](./CONFIGURATION.md)
- **多场景端到端性能与内存/FD 压测报告**：[./BENCHMARKS.md](./BENCHMARKS.md)
- **商业闭源协议与专有特性排除边界**：[../UNSUPPORTED.md](../UNSUPPORTED.md)
- **延期任务与向后兼容契约清单**：[../postponed-tasks.md](../postponed-tasks.md)
