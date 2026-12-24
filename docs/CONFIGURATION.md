# GoProxy 配置与命令行参数完整参考手册

本手册为本开源 GoProxy v15.2 兼容实现的权威配置参考文档，所有命令行标志、短参数、默认值、URL Scheme、Query 覆盖项、外部规则文件格式与 HTTP/JSON 回调契约均直接对照仓库 Go 源码核验。

> **相关文档导航**
> - 项目总览与验收记录：[README.md](../README.md)
> - 生产场景实战指南：[SCENARIOS.md](./SCENARIOS.md)
> - 性能基准与对照数据：[BENCHMARKS.md](./BENCHMARKS.md)
> - 不支持范围与验收边界：[UNSUPPORTED.md](../UNSUPPORTED.md)
> - 延期任务清单与向后兼容契约：[postponed-tasks.md](../postponed-tasks.md)

> **支持边界声明**：本项目为开源可自建实现，**不包含**闭源商业版授权体系、Luminati/Bright Data 供应商专有模式（`--luminati` 与上级 URL 中的 `luminati=true` 均会显式返回不支持错误）、官方 ProxyAdmin Cluster v2.3 闭源管理协议、原版专有 `tou`（TCP-over-UDP）传输及商业更新通道。涉及排除项时一律以 [UNSUPPORTED.md](../UNSUPPORTED.md) 与 [postponed-tasks.md](../postponed-tasks.md) 为准。

---

## 目录

1. [概览、命令行与配置文件语法](#1-概览命令行与配置文件语法)
2. [外部配置、规则与值来源格式全集](#2-外部配置规则与值来源格式全集)
3. [上级代理 URL（`-P` / `--parent`）、10 种传输协议与多级跳板（`--jumper`）](#3-上级代理-url-p----parent10-种传输协议与多级跳板--jumper)
4. [全部 19 个子命令参数完整参考](#4-全部-19-个子命令参数完整参考)
5. [外部 HTTP / JSON 回调与远端托管契约](#5-外部-http--json-回调与远端托管契约)
6. [关键性能、安全与诊断参数速查](#6-关键性能安全与诊断参数速查)

---

## 1. 概览、命令行与配置文件语法

### 1.1 命令结构与全部 19 个子命令总览

可执行程序入口为 `proxy`，支持如下三种调用形式：

```sh
proxy [全局长参数...] <subcommand> [子命令参数...]
proxy @configfile [覆盖参数...]
proxy --version | proxy -v | proxy <subcommand> --version
```

仓库 `cmd/*.go` 共注册 **19 个一级子命令**（其中 `tools` 另含 **4 个二级子命令**）：

| 分类 | 子命令 | 定位与职责 | 默认监听 / 模式 |
| --- | --- | --- | --- |
| 正向与全能代理 | `http` | HTTP/HTTPS 正向代理（支持智能分流、多级级联、认证与限速） | `:33080` (`tcp`) |
| 正向与全能代理 | `socks` | SOCKS5 代理（TCP + 可选 UDP ASSOCIATE、端口共享与缓存） | `:33080` (`tcp`) |
| 正向与全能代理 | `sps` | 全能协议入口与互转（单端口同时支持 HTTP + SOCKS5 + Shadowsocks + 透明代理） | `:33080` (`tcp`) |
| 四层转发 | `tcp` | TCP 端口转发（支持传输加密、压缩、端口镜像、跳板与 LB） | `:33080` (`tcp`) |
| 四层转发 | `udp` | UDP 端口转发（支持流空闲回收、TCP/TLS/KCP 隧道封装） | `:33080` (`udp` 上级) |
| 内网穿透（多路复用） | `bridge` | 多路复用内网穿透桥接端（支持 P2P 辅助发现） | `:33080` (`tls`) |
| 内网穿透（多路复用） | `server` | 多路复用内网穿透入口服务端（支持 ProxyAdmin `--server-id` 与 P2P） | 依赖 `-r` 路由 |
| 内网穿透（多路复用） | `client` | 多路复用内网穿透内网客户端 | 连接 `-P` 桥接端 |
| 内网穿透（多连接） | `tbridge` | 多连接内网穿透桥接端 | `:33080` (`tls`) |
| 内网穿透（多连接） | `tserver` | 多连接内网穿透入口服务端 | 依赖 `-r` 路由 |
| 内网穿透（多连接） | `tclient` | 多连接内网穿透内网客户端 | 连接 `-P` 桥接端 |
| 点对点与透明网络 | `p2p` | 独立 STUN UDP 打洞与 P2P 加密 TCP 转发 | `:12345`（本地 TCP） |
| 点对点与透明网络 | `tun` | TUN 虚拟网卡透明代理（需 `root` / `CAP_NET_ADMIN`） | `198.18.0.1/30` |
| DNS 与反向代理 | `dns` | 安全 DNS 代理（同端口 TCP+UDP、持久化缓存、分流规则） | `:53` |
| DNS 与反向代理 | `rhttp` | TOML 或命令行驱动的 HTTP/HTTPS 反向代理 | `:8080` |
| 运维与管理 | `agent` | 远端控制端代理进程（管理本地子代理生命周期） | 连接 `-c` 控制端 |
| 运维与管理 | `keygen` | ECDSA P-256 自签名 CA 与子证书签发工具 | 生成 `proxy.crt/.key` |
| 运维与管理 | `tools` | 诊断工具箱，含 `port`、`ip`、`nattype`（别名 `nat`）、`s5udp` | 支持 `-a` 或二级子命令 |
| 运维与管理 | `update` | 从配置发布仓库或指定 URL 校验 SHA-256 并原地升级二进制 | `latest` |

---

### 1.2 全局持久化标志、参数位置与 `--version` 行为

根命令（`cmd/root.go`）注册了以下 **4 个持久化标志（`PersistentFlags`）**，所有 19 个子命令及其二级子命令均自动继承，外加根命令版本号标志：

| 标志 | 短参数 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `--trace` | 无 | `bool` | `false` | 开启追踪级（TRACE）日志，自动隐含 `--debug`（含毫秒时间戳与源码位置） |
| `--pprof` | 无 | `bool` | `false` | 开启性能剖析；进程优雅退出时写出 5 份 `.prof` 文件到 `--debug-dir` |
| `--debugger` | 无 | `string` | `""` | 启动 HTTP pprof 调试服务器；传纯端口号（如 `6060`）时安全绑定 `127.0.0.1:6060` |
| `--debug-dir` | 无 | `string` | `""` | `--pprof` 剖析文件输出目录（为空时使用当前工作目录 `.`） |
| `--version` | `-v` | `bool` | `false` | 输出 `proxy version <Version>`（默认 `"1.0.0"`，发布构建通过 `-ldflags` 注入） |

#### 全局参数前置重排规则（`normalizeRootArgs`）

本实现允许将常用全局**长参数**写在子命令**之前**，程序会在交给 Cobra 解析前自动将其挪至子命令之后（支持 `--flag value` 与 `--flag=value` 两种写法）：

- **支持前置的全局布尔长参数**：`--debug`、`--trace`、`--warn`、`--nolog`、`--daemon`、`--forever`、`--pprof`
- **支持前置的全局带值长参数**：`--log`、`--debugger`、`--debug-dir`

```sh
# 合法：全局长参数写在子命令之前（自动规范化为 proxy http --nolog --debugger 6060 -p :8080）
proxy --nolog --debugger 6060 http -p :8080

# 注意：短参数（如 -D、-f、-L）不支持写在子命令之前，必须写在子命令之后
proxy http -D -f -L proxy.log -p :8080
```

#### `--version` 与子命令的交互规则

- `proxy --version` 与 `proxy -v` 均直接输出 `proxy version <Version>` 后退出。
- 对除 `update` 外的**任意子命令**，在参数中（`--` 之前）传入 `--version`（例如 `proxy http --version` 或 `proxy --nolog http -p :8080 --version`）同样直接输出 `proxy version <Version>` 并退出。
- `proxy update --version v15.2` 中的 `--version` 保留为 `update` 子命令自身参数（指定目标发布标签），不会触发版本打印。
- 参数分隔符 `--` 之后的 `--version` 不再被识别为版本查询。

---

### 1.3 `@configfile` 配置文件语法与展开规则

依据 `cmd/config.go` 与 `utils/configargs.go`，命令行中任何以 `@` 开头且长度大于 1 的参数（如 `@proxy.conf`）都会在参数解析前被读取并**原位展开**为命令行参数列表。

#### 词法与语法规则

1. **BOM 与空白**：自动忽略首行 UTF-8 BOM（`\ufeff`）；空格、Tab（`\t`）、回车（`\r`）和换行均作为参数分隔符。
2. **注释规则**：仅在**字段边界（未处于参数内部）**出现的 `#` 开启行尾注释。位于参数内部的 `#` 会原样保留，例如 DNS 非标准端口 `-q 8.8.8.8#5353` 或上级权重 `-P http://1.2.3.4:8080#10` 不会被截断。
3. **引号规则**：
   - 单引号 `'...'`：内部所有字符（包括 `\`、`"`、`#`、空格）均按字面值保留，直至闭合单引号。
   - 双引号 `"..."`：内部空格与 `#` 保留为参数一部分；反斜杠可转义 `\`、`"`、`'`、`#`、空格与 `\t`。
   - 跨行未闭合的引号会报错并精确提示行号（`line N: unterminated quote`）。
4. **反斜杠转义与 Windows UNC 路径**：
   - 在非单引号模式下，`\` 仅对其后的 `\`、`"`、`'`、`#`、空格、`\t` 进行转义；其余普通路径字符（如 Windows 路径 `C:\proxy\cert.crt` 中的 `\p`）按字面保留。
   - 参数起始、`@` 后或 `=` 后的双反斜杠（如 `\\server\share\proxy.conf`、`@\\server\share\base.conf`、`--cert=\\server\share\a.crt`）会保留双反斜杠前缀以兼容 UNC 路径。
5. **嵌套包含与安全限制**：
   - 配置文件内部可继续写 `@other.conf`；其中的相对路径以**当前配置文件所在目录**为基准解析。
   - 展开器会通过符号链接规范化检测循环引用（`recursive config file reference`）。
   - 安全硬上限：最大嵌套深度 **64 层**；所有展开文件总字节预算 **16 MiB**（重复包含同文件同样计入预算）；展开后参数总数上限 **65,536 个**；单行最大长度 **1 MiB**。

#### 展开顺序与命令行覆盖优先级

`@configfile` 按出现位置原位展开，再交由 `pflag` 从左向右解析：
- **单值参数**：后出现的覆盖先出现的。将覆盖项写在 `@file` 之后即可覆盖配置文件默认值。
- **可重复参数**（如 `-P`、`-a`、`-r`、`--bind-ip`、`--local-bind-ips`）：多次出现会按顺序追加合并。

```conf
# proxy.conf 示例（支持 # 整行注释与字段后的行尾注释）
http
-p :33080
-t tcp
-P http://user:pass@10.0.0.2:8080#10   # 此处 #10 在参数内部不会被当作注释
-q 1.1.1.1#5353
--max-conns-rate 0
--log "/var/log/goproxy/http access.log"
@common-tls.conf
```

```sh
# 命令行后置 -p 覆盖配置文件中的 -p :33080
proxy @proxy.conf -p 127.0.0.1:18080
```

---

### 1.4 通用地址展开、速率与时长写法

| 格式类型 | 解析函数 | 支持语法与示例 |
| --- | --- | --- |
| 监听地址与端口范围 | `utils.ExpandAddrSpecs` | 支持多次传 `-p` 或逗号分隔，支持 `起始-结束` 闭区间展开（范围 `1..65535`）：<br>`:8081,:9000-9002` → `:8081` `:9000` `:9001` `:9002`<br>`127.0.0.1:8000-8001`、`[::1]:8080-8081` |
| 字节速率 | `utils.ParseByteRate` | `0` 或空字符串表示不限速。支持裸数字（B/s）及大小写不敏感后缀：<br>`K`/`KB`/`KiB`（`1024`）、`M`/`MB`/`MiB`（`1024²`）、`G`/`GB`/`GiB`（`1024³`）。<br>支持浮点数（如 `1.5M`、`512K`），非零值须 ≥ `1` B/s。 |
| 毫秒基时长 | `durationMillisFlag` | 用于 `--timeout`、`--http-timeout`、`--http-header-timeout`、`--lb-retrytime`、`--lb-timeout` 等。<br>裸非负整数按**毫秒**解释（如 `5000` = `5s`）；同时接受标准 Go 时长单位（如 `500ms`、`5s`、`1m30s`）。 |
| 秒基时长 | `durationSecondsFlag` | 用于 `--dns-ttl`、`--auth-cache`、`--auth-fail-cache`、`--traffic-interval`、`--control-sleep`、`--bind-refresh`、`--udp-gc`、`--gc-interval`、`--interval`（`http`/`socks`）、`-I`/`--check-parent-interval`。<br>裸非负整数按**秒**解释（如 `30` = `30s`）；同时接受标准 Go 时长单位（如 `2m`、`500ms`）。 |
| 标准 Go 时长 | `pflag.Duration` | 用于 `p2p --timeout`、`tun --udp-timeout`、`agent --interval`、`tools --timeout`。<br>必须带单位（如 `3s`、`15s`、`1m`），`0` 除外。 |

---

## 2. 外部配置、规则与值来源格式全集

### 2.1 发行包自带全部 12 个样本配置文件详解

`.github/workflows/build.yml` 与 `acceptance/package_cli_e2e.py` 校验发行包根目录包含全部 **12 个样本配置文件**（另附带 `LICENSE.upstream`、`NOTICE.examples`、`licenses/kcp-go/*`、`README.md`、`UNSUPPORTED.md`、`postponed-tasks.md`、`readme-original-project-cn.md` 及 `docs/*.md`）：

| # | 文件名 | 关联标志与子命令 | 热重载 | 核心用途 |
| --- | --- | --- | --- | --- |
| 1 | `direct` | `-d`/`--direct`（`http`、`socks`） | 启动加载 | 命中即直连（绕过上级）的域名/IP 列表 |
| 2 | `blocked` | `-b`/`--blocked`（`http`、`socks`） | 启动加载 | 命中即强制走上级的域名/IP 列表 |
| 3 | `hosts` | `--hosts`（`http`、`socks`、`sps`、`dns`） | `dns` 每 30s 重载；其余启动加载 | 静态域名到 IP 映射覆盖 |
| 4 | `resolve.rules` | `--forward`/`--resolve-rules`（`dns`） | 启动加载 | DNS 域名分流转发规则表 |
| 5 | `rewriter.rules` | `--rewrite`/`--rewriter-rules`（`sps`） | 启动加载 | 目标 `host:port` 地址重写规则 |
| 6 | `stop` | `--stop`（`http`、`socks`、`sps`） | 启动加载 | 禁止访问的目标域名/IP 黑名单 |
| 7 | `only` | `--only`（`http`、`socks`、`sps`） | 启动加载 | 仅允许访问的目标域名/IP 白名单（优先于 `--stop`） |
| 8 | `ip.allow` | `--ip-allow`（除 `client`/`tclient`/`p2p`/`tun`/`agent`/`keygen`/`tools`/`update` 外全部服务） | 启动加载 | 客户端来源 IP 白名单（优先于 `--ip-deny`） |
| 9 | `ip.deny` | `--ip-deny`（同 `--ip-allow`） | 启动加载 | 客户端来源 IP 黑名单 |
| 10 | `ip.limit` | `--ip-limit`（`http`、`socks`、`sps`） | 每 10s 按 mtime 重载 | 基于来源 IP/CIDR 的并发、限速与指定上级策略 |
| 11 | `auth-file` | `-F`/`--auth-file`（`http`、`socks`、`sps`） | 每 10s 按 mtime 重载 | 本地账号密码、每用户并发、限速与指定上级策略 |
| 12 | `rhttp.toml` | `-c`/`--config`/`--conf`（`rhttp`） | 启动加载 | 反向 HTTP/HTTPS 虚拟主机与后端路由配置 |

下面逐一给出每个文件对照源码的精确格式、语义与示例。

---

#### (1) `direct` 与 (2) `blocked` — 域名路由分流列表

- **解析代码**：`filter/filter.go`（`NewDomainFilter` / `matchDomain`）、`cmd/http.go`（`httpRoutingList`）。
- **自动发现行为（仅 `http`）**：未显式传入 `-b`/`-d` 时，`http` 会依次探测当前目录的 `blocked.txt` → `blocked`、`direct.txt` → `direct`；文件不存在则忽略。若显式指定了路径但文件不可读，则进入 fail-closed 安全态（默认走上级）。`socks` 仅在显式传 `-b`/`-d` 时加载。
- **匹配语义**：
  - 忽略空行与 `#` 开头注释行；不区分大小写，自动去除目标端口与末尾根点 `.`。
  - **裸域名采用右后缀匹配**：`example.com` 同时匹配 `example.com`、`www.example.com`、`a.b.example.com`。
  - **支持通配符**：`*.a.com`（精确单级子域）、`**.a.com`（至少一级或多级子域，不含裸域 `a.com`）、`?.a.com`（单字符）、`*` / `**`（匹配任意非空主机）。
  - **支持精确 IP**：如 `1.2.3.4`、`2001:db8::1`。
  - **优先级**：`blocked` 优先于 `direct`；均未命中时交由 GeoSite → GeoIP → `--intelligent`（默认 `parent`）决定。

```text
# blocked 示例：命中走上级代理
google.com
*.openai.com
**.github.io

# direct 示例：命中直连
cn
baidu.com
192.168.1.10
```

---

#### (3) `hosts` — 静态域名解析映射

- **解析代码**：`http`/`socks`/`sps` 使用 `utils/hosts.go`（`ParseHosts`）；`dns` 使用 `services/dns/service.go`（`loadHosts`）。
- **语法格式（两种风格均可混用）**：
  - 标准 hosts 行：`IP host1 [host2 ...]`
  - v15.2 行内 `@` 风格：`IP@host`（`http`/`socks`/`sps` 命令行可直接传 `--hosts 1.1.1.1@a.com,2.2.2.2@b.com` 无需 `str://` 前缀；支持 IPv6 如 `[::1]@local.test`）
- **子命令差异**：
  - `http`/`socks`/`sps`：仅精确主机名匹配，支持 `file://`、`base64://`、`str://`、行内 `ip@host,...` 及普通路径；同一域名可关联多个 IP（未绑定源地址族时优先 IPv4）。
  - `dns`：仅支持标准 `IP host1 [host2 ...]` 行（支持 `file://`/`base64://`/`str://`/路径），但**额外支持 glob 通配符**（如 `192.0.2.20 **.internal`、`192.0.2.10 *.lan`）以及 DNS 表现形式转义（如 `\.`、`\042`），并每 **30 秒**自动热重载磁盘文件，返回固定 TTL `3600` 的 `A` 或 `AAAA` 应答。

```text
# hosts 示例（兼容 # 行内注释）
127.0.0.1       localhost api.internal
192.168.10.20   db.corp.local cache.corp.local
2001:db8::10    ipv6.corp.local

# 仅 proxy dns 支持通配符主机：
# 192.168.10.99 *.dev.local **.staging.local
```

---

#### (4) `resolve.rules` — DNS 转发分流规则

- **解析代码**：`services/dns/service.go`（`loadForwards` / `dnsRuleFields`）。
- **加载方式**：`proxy dns --forward resolve.rules`（别名 `--resolve-rules`），支持 `file://`、`base64://`、`str://`。
- **行语法**：`<域名或glob模式> [解析目标1[,解析目标2] ...]`
  - 解析目标支持关键字 `proxy`（经 `-P` 上级转发）、`direct`（直连 `-q` 列表最快竞速）、`system`（操作系统解析器，自动避开本监听端口防环路），或显式上游 DNS 地址 `IP`（默认端口 53）、`IP:port`、`IP#port`（逗号或空格分隔多上游并行竞速）。
  - **多行分组继承**：若某行仅写域名模式而省略解析目标，则继承上一条有效规则的解析目标组。
  - **通配符与转义**：支持 `*`、`?`、`[...]`、`{a,b}` 与 `**`（基于 `gobwas/glob`，以 `.` 为分隔符）；`#` 仅在空白后的字段边界开启注释，因此 `8.8.8.8#5353` 不会被截断；支持 DNS 字面量转义（如 `a\.b.test` 匹配单个含点标签）。
  - **精确规则空答回退**：仅当精确域名规则（非通配）走 `proxy` 成功通过认证且全部上游仅返回空答时，会回退执行一次 `--default`；通配规则空答、认证失败或代理通信出错均不回退。

```text
# resolve.rules 示例
*.cn              direct
cn                direct
corp.internal     10.0.0.53,10.0.0.54#5353
*.corp.internal                             # 继承上一行解析器组 10.0.0.53,10.0.0.54:5353
*.google.com      proxy
exact.local.test  system
```

---

#### (5) `rewriter.rules` — SPS 目标地址改写规则

- **解析代码**：`filter/filter.go`（`LoadRewriter` / `targetMatch`）。
- **加载方式**：`proxy sps --rewrite rewriter.rules`（别名 `--rewriter-rules`），支持 `file://`、`base64://`、`str://`。
- **行语法**：`<源模式> <目标host:port>` 或 `<源模式>=<目标host:port>`
  - 源模式支持不区分大小写精确匹配及 `*`/`?` 通配符（当源模式带 `:端口` 时分别匹配主机和端口，如 `**.example.com:443` 或 `*.test:*`；不带端口时整体匹配 `host:port` 字符串）。
  - **目标地址必须包含有效端口号**（`NormalizeHTTPAuthority(dst, 0)`，不允许省略端口，IPv6 用 `[::1]:8080`）。
  - 按文件从上到下**首条命中生效**。

```text
# rewriter.rules 示例
demo.com:80          127.0.0.1:8080
**.example.com:443   10.0.0.8:8443
api.old.local:80=10.0.0.9:18080
```

---

#### (6) `stop` 与 (7) `only` — 目标域名访问控制（及 `--stop-port`）

- **解析代码**：`filter/filter.go`（`NewAccessFilter` / `matchAccessHost`）。
- **加载方式**：`--stop`、`--only`、`--stop-port`（`http`、`socks`、`sps`），均支持 `file://`、`base64://`、`str://`。
- **匹配规则（与 `blocked`/`direct` 的关键区别！）**：
  - **裸域名仅精确匹配自身**（`a.com` 只匹配 `a.com`，**不匹配** `www.a.com`）！
  - 单级子域通配：`*.taobao.com`（匹配 `www.taobao.com`，不匹配 `a.b.taobao.com` 或 `taobao.com`）。
  - 多级子域通配：`**.baidu.com`（匹配任意层子域 `www.baidu.com`、`a.b.baidu.com`，不匹配裸域 `baidu.com`）。
  - 单字符通配：`?.qq.com`。
  - 精确 IP 或 IP 通配：`192.0.2.*`、`2001:db8::1`。
- **互斥与安全原则**：
  - 同时配置 `--only` 与 `--stop` 时，**仅检查 `--only` 白名单**，`--stop` 被忽略。
  - `--stop-port` 每行一个端口号（`1..65535`），与 `--only`/`--stop` 同时生效（先检查端口禁止列表）。
  - **Fail-Closed**：任一文件读取失败或 `--stop-port` 存在非法端口值时，访问过滤器进入 `invalid=true`，拒绝全部请求。

```text
# stop 示例（禁止访问目标）
evil.example.com
*.ads.example
**.tracker.net

# only 示例（仅允许访问白名单）
api.company.com
*.company.com
**.partner.org
```

---

#### (8) `ip.allow` 与 (9) `ip.deny` — 客户端来源 IP 过滤

- **解析代码**：`filter/filter.go`（`NewIPFilter` / `matchIP`）。
- **加载方式**：`--ip-allow`、`--ip-deny`，支持 `file://`、`base64://`、`str://`。
- **支持条目格式**：
  - 精确 IPv4 / IPv6：`127.0.0.1`、`2001:db8::1`（可带方括号）
  - CIDR 网段：`10.0.0.0/8`、`192.168.1.0/24`、`fd00::/8`
  - 通配符模式（仅允许十六进制字符、`.`、`:`、`*`、`?`）：`192.168.*.*`、`10.0.1?.1`
- **优先级与 Fail-Closed**：同时配置 `--ip-allow` 与 `--ip-deny` 时**仅检查白名单**；文件读取失败或任一条目格式非法时拒绝全部客户端连接。

```text
# ip.allow 示例
127.0.0.1
::1
10.0.0.0/8
192.168.*.*
```

---

#### (10) `ip.limit` — 来源 IP/CIDR 策略文件

- **解析代码**：`auth/auth.go`（`IPLimit` / `parseIPRule` / `splitIPRule`）。
- **加载方式**：`--ip-limit`（`http`、`socks`、`sps`）；支持每 **10 秒**检测文件修改时间（mtime）热重载（重载失败保留旧策略并输出 WARN 日志）。文件上限 16 MiB，单行上限 1 MiB。
- **行格式**：
  - IPv4 或 CIDR：`ip_or_cidr:conns[:rate[:upstream]]`
  - IPv6（须用方括号包裹）：`[ipv6_or_cidr]:conns[:rate[:upstream]]`
  - 字段说明：
    1. `ip_or_cidr`：精确 IP 或 CIDR 网段（精确 IP 优先于 CIDR；多个 CIDR 匹配时按**最长前缀掩码优先**）。
    2. `conns`：非负整数，该 IP 最大并发连接数（空或 `0` 表示不设独立上限）。
    3. `rate`：单连接单向字节速率上限，支持 `K`/`M`/`G` 后缀（空或 `0` 表示不限制）。
    4. `upstream`：为该来源 IP 指定的专属上级代理（支持完整上级 URL 与 `;` 分隔多上级加权列表，空表示沿用全局 `-P`）。

```text
# ip.limit 示例（# 注释行）
# 格式: ip:max-connections:bytes-per-second:upstream
192.168.1.10:20:512K:http://10.0.0.2:8080
10.0.0.0/24:100:2M:http://10.0.0.3:8080#2;http://10.0.0.4:8080#1
[2001:db8::1]:10:1M:
```

---

#### (11) `auth-file` — 本地用户认证与策略文件

- **解析代码**：`auth/auth.go`（`FileAuth` / `LocalAuth` / `parseUserRule`）。
- **加载方式**：`-F`/`--auth-file`（`http`、`socks`、`sps`）；每 **10 秒**按 mtime 自动热重载。与 `-a`/`--auth` 同传时两者**合并生效**，若同一用户名同时存在于文件与 `-a`，以 `auth-file` 为准（密码错误直接拒绝，不回退 `-a`）。同一文件或 `-a` 内出现重复用户名会报错。
- **行格式**：`username:password[:max-connections[:bytes-per-second[:upstream]]]`
  - 密码比对采用常量时间比较（`subtle.ConstantTimeCompare`）。
  - `-a`/`--auth` 同样使用 `parseUserRule` 解析，因此命令行 `-a` 也支持 `user:pass:conns:rate:upstream` 五段写法。
  - `upstream` 字段可包含冒号（因使用 `SplitN(..., ":", 5)`），可直接写完整 `http://user:pass@host:port` 或 `;` 分隔的多上级列表。

```text
# Format: username:password:max-connections:bytes-per-second:upstream
alice:s3cr3t
bob:p@ssw0rd:10:1M
vip:vippass:50:10M:socks5://u:p@10.0.0.8:1080#3;socks5://u:p@10.0.0.9:1080#1
```

---

#### (12) `rhttp.toml` — 反向 HTTP/HTTPS 代理配置文件

- **解析代码**：`services/rhttp/service.go`（`tomlConfig` / `tomlHost` / `addHost`）。
- **加载方式**：`proxy rhttp -c rhttp.toml`（别名 `--config` / `--conf`）。
- **配置结构**：由一个或多个 `[[host]]` TOML 数组表构成，字段如下：

| 字段 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `bind` | `string` | 是 | 监听与虚拟主机 URL（`http://host[:port]` 或 `https://host[:port]`），多个用空格分隔；仅使用 scheme 与字面量 authority（路径部分忽略），不接受凭据/Query/Fragment |
| `target` | `string` | 是 | 上游源站目标 URL（`http://...` 或 `https://...`，可带基准路径前缀）；决定转发时的 `Host` 请求头与 HTTPS SNI |
| `upstream` | `string` | 否 | 实际拨号后端地址列表（空格分隔，支持 `#weight` 或 `?w=` 权重，省略时默认取 `target` 的主机与端口） |
| `tlscert` | `string` | `https` 时必填 | 服务端 TLS 证书文件路径或 `base64://...`；填 `"default"` 时若命令行未传 `-C`/`-K`，自动生成 365 天有效期 ECDSA P-256 自签名证书（含主域名与全部 `bind-alias` SAN） |
| `tlskey` | `string` | `https` 时必填 | 服务端 TLS 私钥文件路径或 `base64://...` |
| `bind-alias` | `[]string` | 否 | 虚拟主机别名列表，每项格式 `"<bind_url> <alias_host:port> [alias2:port ...]"`（别名必须显式带端口） |
| `bind-path` | `[]string` | 否 | 允许放行的请求路径前缀白名单；配置后未匹配任一前缀的请求返回 `400`（`<h1>Bad Request</h1>`） |
| `403` | `[]string` | 否 | 禁止访问的路径 Go 正则表达式列表；命中返回 `403`（`<h1>Forbidden</h1>`） |
| `timeout` | `int` | 否 | 后端拨号、TLS 握手与响应头超时（**毫秒**）；`<= 0` 时继承命令行 `--timeout`（默认 `30s`） |

- **重要运行时规则**：
  - 若后面出现相同 `scheme://bindHost` 的 `[[host]]`，**后者完全替换前者的路由与 403/路径规则**，但保留此前绑定的 `bind-alias`。
  - 命令行同时传 `-c rhttp.toml -p 127.0.0.1:18080` 时，`-p` 会覆盖 TOML 监听地址，同时仍按 TOML 中声明的字面量 `Host`（区分大小写及是否带默认端口）匹配虚拟主机。
  - 请求路径包含 `.` 或 `..` 路径段时直接返回 `400 Invalid path`。

```toml
[[host]]
bind = "http://127.0.0.1:8080/"
bind-alias = ["http://127.0.0.1:8080 mirror.example.com:8080"]
bind-path = ["/public/", "/api/"]
target = "https://origin.example.com/"
upstream = "10.0.0.11:443#2 10.0.0.12:443#1"
timeout = 5000
403 = ["^/api/admin(/|$)"]

[[host]]
bind = "https://mirror.example.com:8443/"
tlscert = "frontend.crt"
tlskey = "frontend.key"
target = "https://origin.example.com/v2/"
upstream = "10.0.0.11:443"
timeout = 5000
```

---

#### 补充：`--client-keys` 隧道密钥列表格式

`bridge` 与 `tbridge` 的 `--client-keys`（可重复）由 `utils/keylist.go`（`ParseKeySet`）解析：
- 不传 `--client-keys` 时不限制客户端 key；传入但解析结果为空集时拒绝全部客户端。
- 支持 `file://<path>`、`str://<k1,k2>`、`base64://<data>`、含逗号的内联列表 `k1,k2`、单个明文 key 或自动识别的本地文件路径（含 `/`、`\`、`.` 时按必需文件读取）。
- 文件或 `base64://` 内容支持按行与逗号分隔，`#` 起为注释；单条 key 上限 4096 字节，总集合上限 65,536 条，单文件上限 16 MiB。

---

### 2.2 GeoIP 与 GeoSite 路由规则配置

适用子命令：`http`、`socks`、`sps`（核对 `geoip/geoip.go`、`geosite/geosite.go` 及各服务 `service.go`）。

| 标志 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `--geoip` | `string` | `""` | MaxMind MMDB 数据库文件路径（如 `GeoLite2-Country.mmdb`），读取 `country.iso_code` |
| `--geosite` | `string` | `""` | v2fly 风格 GeoSite 纯文本域名规则文件路径（上限 32 MiB，单行上限 1 MiB） |
| `--geo-country` | `string` | `""` | ISO 3166-1 alpha-2 两位国家代码（不区分大小写，如 `CN`、`US`）；配合 `--geoip` 使用 |

#### GeoSite 文件语法（每行一条规则，忽略空行与 `#` 注释）

| 规则形式 | 示例 | 匹配行为 |
| --- | --- | --- |
| 无前缀或 `domain:` | `google.com` 或 `domain:google.com` | 域名自身及全部子域名（后缀匹配） |
| `full:` | `full:www.example.com` | 严格完全匹配该域名 |
| `keyword:` | `keyword:analytics` | 主机名包含该子串（不区分大小写） |
| `regexp:` | `regexp:^.*\.cdn[0-9]+\.example\.com$` | Go `regexp` 正则匹配（**启动时全量预编译校验**，遇到非法正则直接拒绝启动并报告 `文件:行号`） |

#### 路由优先级与行为细节

1. **`--geosite` 可脱离 `--geo-country` 独立生效**；`--geoip` 需搭配 `--geo-country` 才触发国家代码判定。
2. **自定义 DNS 协同**：GeoIP 查询域名时优先使用 `--dns-address` / `--hosts` 指定的解析器（单次解析+查库超时 3 秒），未配置时使用系统 DNS。
3. **在 `http` / `socks` 中的决策顺序**：`--always` → `blocked` / `direct` → `--geosite`（命中走上级）→ `--geoip` + `--geo-country`（命中走上级）→ 策略 `upstream` 覆盖 → `--intelligent`（`parent`/`direct`/`intelligent` 探测）→ `http -g` 网关直连。
4. **在 `sps` 中的行为**：`sps` 配置了 `-P` 且启用了 `--geosite` 或 `--geo-country` 时，**命中 GeoSite 或命中 `--geo-country` 的流量走上级，未命中的流量强制直连**；该规则同时覆盖 `sps` 的 TCP、SOCKS5 UDP 与 Shadowsocks UDP 流量（认证策略下发的专属 `upstream` 仍优先）。

---

### 2.3 通用值来源前缀语法：`file://`、`base64://`、`str://`

本实现在多类配置参数上支持统一的外部/内联值来源前缀，便于容器编排、无落盘部署与自动化下发。不同参数的精确支持范围与上限如下：

| 参数组 | 支持的前缀形式 | 大小上限与编码要求 |
| --- | --- | --- |
| `filter` 规则类：`--blocked`、`--direct`、`--stop`、`--only`、`--stop-port`、`--ip-allow`、`--ip-deny`、`--rewrite`/`--rewriter-rules`、`--forward`/`--resolve-rules` | 普通路径、`file://<path>`、`base64://<std-b64>`、`str://<line1,line2>` | 内容上限 **16 MiB**，单行上限 **1 MiB**；`str://` 将逗号 `,` 展开为换行；`base64://` 支持自动补齐 `=` 填充 |
| 静态解析 `--hosts`（`http`/`socks`/`sps`） | 普通路径、`file://<path>`、`base64://<std-b64>`、`str://<entries>`、裸行内 `ip@host,...` | 上限 **16 MiB**；`base64://` 要求标准 Base64 填充（`base64.StdEncoding`）；`str://` 逗号转为换行 |
| 静态解析 `--hosts`（`dns`） | 普通路径、`file://<path>`、`base64://<std-b64>`、`str://<entries>` | 复用 `filter.LoadFromSpecStrict`（上限 16 MiB，支持 glob 通配符） |
| 隧道密钥 `--client-keys`（`bridge`/`tbridge`） | 普通路径、`file://<path>`、`base64://<std-b64>`、`str://<k1,k2>`、裸逗号列表、单 key | 文件/Base64 上限 **16 MiB**；标准 Base64 填充；总计 ≤ 65,536 条 |
| TLS 证书与密钥 `-C`/`--cert`、`-K`/`--key`、`--ca`（含 `rhttp` 的 `tlscert`/`tlskey`） | 普通文件路径、`base64://<std-b64-pem>`（**不支持** `file://`、`str://`） | 解码后上限 **4 MiB**；要求标准 Base64 填充；证书与私钥可独立混用路径与 `base64://` |
| 上级 URL Query 的 `cert`、`key`、`ca` | 仅原始标准 Base64 字符串（**不带** `base64://` 前缀，需 URL 转义 `+`/`/`/`=`） | 解码后上限 **4 MiB** |

---

## 3. 上级代理 URL（`-P` / `--parent`）、10 种传输协议与多级跳板（`--jumper`）

### 3.1 `-P` / `--parent` URL Scheme、凭据与 Query 覆盖全集

核对 `utils/upstream.go` 及 `services/http`、`services/socks5`、`services/sps`、`services/dns`：

#### 全部 18 种 URL Scheme 与裸地址对照表

| URL 写法 | 解析后代理协议 (`Proto`) | 选定传输层 (`Transport`) | TLS 模式 | 适用子命令 |
| --- | --- | --- | --- | --- |
| `host:port`（裸地址） | 沿用服务默认（`http`/`socks`/`sps -S`） | 沿用 `-T` | 沿用 `-T` 与 `--parent-tls-single` | `http`、`socks`、`sps`、`tcp`、`udp`、`dns` |
| `http://[u:p@]host:port` | `http` | 沿用 `-T` | — | `http`、`sps` |
| `https://[u:p@]host:port` | `http` | `tls` | **单向 TLS**（`TLSSingle=true`） | `http`、`sps` |
| `https2://[u:p@]host:port` | `http` | `tls` | **双向 mTLS**（`TLSSingle=false`） | `http`、`sps` |
| `socks://[u:p@]host:port` | `socks` | 沿用 `-T` | — | `socks`、`sps` |
| `socks5://[u:p@]host:port` | `socks` | 沿用 `-T` | — | `socks`、`sps` |
| `socks5s://[u:p@]host:port` | `socks` | `tls` | **单向 TLS**（`TLSSingle=true`） | `socks`、`sps` |
| `socks5s2://[u:p@]host:port` | `socks` | `tls` | **双向 mTLS**（`TLSSingle=false`） | `socks`、`sps` |
| `httpws://[u:p@]host:port[/path]` | `http` | `ws` | 无 | `http`、`sps` |
| `httpwss://[u:p@]host:port[/path]` | `http` | `wss` | 沿用 `--parent-tls-single` | `http`、`sps` |
| `socks5ws://[u:p@]host:port[/path]` | `socks` | `ws` | 无 | `socks`、`sps` |
| `socks5wss://[u:p@]host:port[/path]` | `socks` | `wss` | 沿用 `--parent-tls-single` | `socks`、`sps` |
| `httptcps://[u:p@]host:port` | `http` | `tcps` | 无（TCPS 流加密） | `http`、`sps` |
| `socks5tcps://[u:p@]host:port` | `socks` | `tcps` | 无（TCPS 流加密） | `socks`、`sps` |
| `ss://method:password@host:port` | `ss` | 沿用 `-T` | — | `sps` |
| `vmess://:<uuid>@host:port` | `vmess` | 沿用 `-T` | — | `sps`（固定 `aes-128-gcm`、`AlterId=0`） |
| `trojan://:<password>@host:port` | `trojan` | `tls` | 沿用 `--parent-tls-single` | `sps` |
| `h2://[u:p@]host:port` | `h2` | `h2` | TLS + ALPN `h2` | `http`、`sps` |
| `h2c://[u:p@]host:port` | `h2c` | `h2c` | 明文 HTTP/2 | `http`、`sps` |

> **关键写法与约束**
> 1. **裸地址禁止带凭据**：写成 `user:pass@1.2.3.4:8080` 会报错 `upstream userinfo requires a URL scheme`；必须附带 Scheme（如 `http://user:pass@1.2.3.4:8080`）或改用 `--parent-auth user:pass`。
> 2. **`http` 省略 `-T` 规则**：当 `proxy http` 的全部 `-P` 均带有显式 `scheme://` 时，可省略 `-T`（自动回落为 `tcp` 并由 scheme 或 `?parent-type=` 决定实际传输）；只要存在裸 `host:port` 上级，就必须显式传 `-T`。
> 3. **`vmess://` 与 `trojan://` 凭据位**：`sps` 读取 URL userinfo 中的**密码字段**（即冒号右侧 `endpoint.pass`），因此写作 `vmess://:<uuid>@host:port` 与 `trojan://:<password>@host:port`。
> 4. **`sps` 凭据优先级**：URL 内嵌凭据 > `-A`/`--parent-auth` >（仅当命中 `-P` 池、未配置本地账号认证且上级为 `http`/`socks` 时）透传客户端提供的 Proxy-Authorization / SOCKS5 凭据。
> 5. **`dns` 上级**：`dns -P` 接收 `host:port` 地址，由 `-S`/`--parent-service-type`（`http`/`socks`/`dns`）、`-A`/`--parent-auth` 与 `-T`（`tcp`/`tls`/`kcp`）控制协议与传输。

#### 全部 Query 覆盖参数（`utils/upstream.go`）

可在任意带 Scheme（或 `host:port?key=val`）的上级 URL 后附加以下 Query 参数覆盖全局命令行选项（支持多上级异构配置）：

| Query 键 | 可选值 / 类型 | 作用说明 |
| --- | --- | --- |
| `parent-type` | `tcp`/`tcps`/`tls`/`kcp`/`ws`/`wss`/`h2`/`h2c`/`quic`/`ssh` | 覆盖该上级的传输层类型（设为 `tls` 时自动开启 TLS） |
| `parent-tls-single` | `true`/`false`（Go `strconv.ParseBool`） | 覆盖该上级的单向/双向 TLS 模式（可覆写 `https://` 或 `https2://` 默认值） |
| `timeout` | 正整数（**毫秒**） | 覆盖该上级的拨号/握手超时 |
| `cert` | 标准 Base64 编码 PEM（≤ 4 MiB） | 覆盖该上级专用的客户端证书（注意 URL 编码 `+`/`/`/`=`） |
| `key` | 标准 Base64 编码 PEM（≤ 4 MiB） | 覆盖该上级专用的客户端私钥 |
| `ca` | 标准 Base64 编码 PEM（≤ 4 MiB） | 覆盖该上级专用的服务端验证 CA 证书 |
| `m` / `parent-ws-method` / `parent-tcps-method` | 13 种流加密算法名 | 覆盖该上级的 WS/WSS 或 TCPS 加密算法（`m` 优先于长键名） |
| `k` / `parent-ws-password` / `parent-tcps-password` | 字符串 | 覆盖该上级的 WS/WSS 或 TCPS 加密口令（`k` 优先于长键名） |
| `weight` / `w`（或 `#<整数>` 片段） | 正整数 | 指定该上级在 `--lb-method weight` 或策略多上级加权随机中的权重（`weight` 优先于 `w`，两者均优先于 `#weight`） |
| `luminati` | `true` / `1` | **明确不支持**，启动或拨号时直接返回 unsupported 错误（详见 [UNSUPPORTED.md](../UNSUPPORTED.md)） |

> **WebSocket 路径与透传 Query**：对于 `ws`/`wss` 上级，上述被本地消费的 Query 键会被自动剥离，其余自定义路径与 Query 参数（如 `httpwss://host:443/tunnel?token=abc&m=aes-128-cfb` 中的 `/tunnel?token=abc`）会保持原有顺序与转义原样发送给服务端。

#### 多上级权重与策略分号列表

- 命令行重复指定 `-P` 可构建负载均衡池，权重既可写为 `-P http://a:8080#3 -P http://b:8080#1`，也可写为 `-P "http://a:8080?weight=3"` 或 `?w=3`。
- 在 `auth-file`、`ip.limit` 或 `--auth-url` 响应头 `upstream` 中返回动态上级时，支持用分号 `;` 分隔多个端点（如 `http://a:8080#3;http://b:8080#1`）：若所有端点都带正权重则按权重随机选取，否则均匀随机选取。

---

### 3.2 负载均衡与主动健康检查（`lb/lb.go`）

适用子命令：`http`、`socks`、`sps`、`tcp`、`rhttp`（`udp` 仅使用健康检查与故障切换）。

| `--lb-method` 值 | 算法语义 | 关键细节 |
| --- | --- | --- |
| `roundrobin`（默认） | 轮询 | 跳过不健康节点；无健康节点时首个未探测节点优先，之后随机选取 |
| `leastconn` | 最少活跃连接 | 依据 `Upstream.Track` 实时统计的并发连接数选最小值 |
| `leasttime` | 最低 RTT | 依据健康探测与真实连接观测到的最近 RTT（纳秒精度）选最小值 |
| `hash` | 一致性/取模哈希 | 默认按客户端 IP（去端口），传 `--lb-hashtarget` 时按目标地址；计算 MD5 各字节之和对节点总数取模，若命中节点下线则顺序向后寻找下一个健康节点 |
| `weight` | 加权最少连接 | 选取 `conns / weight` 最小的节点；**仅当池中所有节点均配置正权重时生效**，只要任一节点未设权重则全部退化为权重 `1` |
| `batch` | 并发竞速探活 | 对当前健康候选节点并发执行探活，优先选择**最快响应**的上级并立即取消其余探活 |

#### 健康检查参数与状态机

- **启用条件**：仅当上级数 ≥ 2 且未禁用健康检查时启动后台探活协程。
- **配置参数**：
  - `--lb-retrytime`（默认 `5s`，裸数字毫秒）：探活轮询间隔。
  - `--lb-timeout`（默认沿用 `--timeout`，裸数字毫秒）：单次探活超时。
  - `-I` / `--check-parent-interval`（`http`、`tcp`、`udp`，默认 `5s`，裸数字秒）：设为 `0` 直接禁用后台主动健康检查并将全部上级标记为健康；设为正数且未显式传 `--lb-retrytime` 时覆盖探活间隔。
  - `--lb-onlyha`（默认 `false`）：高可用主备粘滞模式。只要当前主节点可建立传输层连接（即使目标站返回 HTTP/SOCKS 拒绝）就持续复用；连接上级本身失败时切往下一个健康节点（若备用节点尚未完成探测确认，则按配置顺序切往下一节点）。
- **升降级防抖阈值**：连续 **2 次**探活成功标记为健康；连续 **3 次**探活失败标记为下线；单次反向抖动不会清零进行中的状态计数。
- **探活方式**：QUIC 上级执行真实 QUIC 握手（`ProbeQUIC`）；其余类型执行 TCP 连通性探活（`http` 普通心跳使用系统 DNS，`socks` 与 `sps` 普通心跳使用 `--dns-address`）。

---

### 3.3 全部 10 种传输协议与安全/加密配置

核对 `transport/*.go` 与 `ss/ss.go`，本项目完整支持以下 **10 种**传输层协议：

| 传输类型 | 底层协议 | 监听 (`-t`) | 拨号 (`-T`) | 支持 `--jumper` | 支持的子命令 | 核心安全与封装特性 |
| --- | --- | --- | --- | --- | --- | --- |
| `tcp` | TCP | 是 | 是 | 是 | `http`/`socks`/`sps`/`tcp`/`udp`(仅`-T`)/`bridge`/`server`/`client`/`tbridge`/`tserver`/`tclient`/`dns`(仅`-T`) | 明文 TCP；可外加 `-z`/`-Z` 加密与 `-m`/`-M` 压缩 |
| `tcps` | TCP | 是 | 是 | **否** | `http`/`socks`/`sps`/`tcp`/`bridge`/`server`/`client` | v15.2 旧式流密码加密（13 种算法，默认 `aes-192-cfb`） |
| `tls` | TCP + TLS 1.2+ | 是 | 是 | 是 | 同 `tcp`（全部 12 个 TLS 子命令） | 默认双向 mTLS / 指纹 Pinning；支持 `--ca` 与单向 TLS |
| `kcp` | UDP + KCP + smux | 是 | 是 | **否** | 同 `tcp`（全部 12 个子命令 + `p2p`） | 13 种块加密 + FEC 前向纠错 + smux 多路复用会话池 |
| `ws` | TCP + HTTP Upgrade | 是 | 是 | 是 | `http`/`socks`/`sps`/`tcp`/`bridge`/`server`/`client` | HTTP Upgrade 后切换原始流密码（13 种算法）+ `Origin` 同源校验 |
| `wss` | TLS + HTTP Upgrade | 是 | 是 | 是 | 同 `ws` | TLS 1.2+ 承载 `ws`；服务端默认要求客户端证书（可用 `--local-tls-single` 关闭） |
| `quic` | UDP + QUIC (TLS 1.3) | 是 | 是 | **否** | `http`/`sps` | 每连接单双向流，ALPN `goproxy-quic-v2`/`goproxy-quic`，支持 `--ca` 与单向 TLS |
| `h2` | TLS + HTTP/2 | 是 | 是 | 是（`http` 需注意限制） | `http`/`sps` | ALPN `h2`，标准 HTTP/2 CONNECT 或流载体；`MaxConcurrentStreams=256` |
| `h2c` | TCP + 明文 HTTP/2 | 是 | 是 | 是（`http` 需注意限制） | `http`/`sps` | 兼容 Prior-Knowledge 与 HTTP/1.1 `Upgrade: h2c` |
| `ssh` | TCP + SSHv2 | **否** | 是 | **否** | `http`/`socks`/`sps` | RFC 4254 `direct-tcpip`（仅 TCP）；严格主机密钥校验 |

#### (1) TLS / mTLS / 单向 TLS 与 `--ca` 安全校验模型（`transport/tls.go`）

所有 TLS 传输（`tls`、`wss`、`quic`、`h2`）强制 `MinVersion = TLS 1.2`，其验证行为由 `--ca`、`--local-tls-single` 与 `--parent-tls-single` 精确控制：

| 场景 | `--ca` | single 标志 | 实际校验行为 |
| --- | --- | --- | --- |
| **监听端默认** | 未设 | `false` | 双向认证（`RequireAnyClientCert` + `VerifyConnection`）：要求客户端出示由本端 `-C` 证书签发（或与 `-C` 相同自签）的证书并具备 `ClientAuth` EKU |
| **监听端自定义 CA** | 已设 | `false` | 标准 mTLS（`RequireAndVerifyClientCert`）：使用 `--ca` 验证客户端证书链 |
| **监听端单向 TLS** | 忽略 | `--local-tls-single` | 仅服务端出示证书，不要求客户端证书（**与 v15.2 原版 `http -T wss` 互通时需在监听端开启此项**） |
| **拨号端默认** | 未设 | `false` | 双向认证 + 证书指纹锁定（Pinning）：出示 `-C`/`-K`，并以 SHA-256 精确匹配对端叶证书是否等于本地 `-C` 证书同时校验有效期（无需 DNS SAN） |
| **拨号端自定义 CA** | 已设 | `false` | 双向认证：出示 `-C`/`-K`，并使用 `--ca` 验证对端服务端证书链与 SNI |
| **拨号端单向 TLS** | 已设 | `--parent-tls-single` | 单向认证：不出示客户端证书，仅使用 `--ca` 验证对端服务端证书链与 SNI |
| **拨号端单向 TLS** | 未设 | `--parent-tls-single` | 单向认证：不出示客户端证书，使用操作系统根证书库验证服务端证书链与 SNI |

#### (2) TCPS 与 WS/WSS 流加密（`transport/encrypt.go`）

- **全部 13 种受支持算法**（`ValidStreamCipherMethod`）：
  `aes-128-cfb`、`aes-192-cfb`（默认）、`aes-256-cfb`、`aes-128-ctr`、`aes-192-ctr`、`aes-256-ctr`、`des-cfb`、`bf-cfb`、`cast5-cfb`、`rc4-md5`、`rc4-md5-6`、`chacha20`、`chacha20-ietf`
- **默认口令警告**：普通服务默认口令为公开常量 `snail007/goproxy`，隧道子命令 TCPS 默认口令为 `snail007's_goproxy`。生产部署务必显式设置高强度随机口令，或直接选用基于证书校验的 `tls`/`wss`/`quic`/`h2`。
- **`tcp` 子命令动态短参数说明**：在 `proxy tcp` 中，`-z`/`-Z`/`-m`/`-M` 根据对应端是否为 `tcps` 动态切换含义（长参数始终含义固定）：

| 短参数 | 对应端为 `tcp`/`tls`/`kcp`/`ws`/`wss` | 对应端为 `tcps` |
| --- | --- | --- |
| `-z` / `-Z` | 附加流加密密钥（等价 `--local-encrypt` / `--parent-encrypt`） | TCPS 加密口令（等价 `--local-tcps-password` / `--parent-tcps-password`） |
| `-m` / `-M` | 开启 Snappy 压缩（布尔开关，等价 `--local-compress` / `--parent-compress`） | TCPS 加密算法（需跟算法名，等价 `--local-tcps-method` / `--parent-tcps-method`） |

#### (3) KCP 13 种加密方式、5 种模式预设与全部调优参数（`transport/kcp.go`）

- **全部 13 种 `--kcp-method` 加密算法**（PBKDF2-HMAC-SHA1 4096 轮，以 `--kcp-key` 同时作为口令与盐，默认口令 `secrect`）：
  1. `aes`（默认，AES-256，32B）
  2. `aes-128`（AES-128，16B）
  3. `aes-192`（AES-192，24B）
  4. `salsa20`（32B）
  5. `blowfish`（32B）
  6. `twofish`（32B）
  7. `cast5`（16B）
  8. `3des`（别名 `tripledes`，24B）
  9. `tea`（16B）
  10. `xtea`（16B）
  11. `xor`（别名 `simplexor`，32B）
  12. `sm4`（国密 SM4，16B）
  13. `none`（别名 `noop`，不加密）

- **全部 5 种 `--kcp-mode` 预设展开表**：

| `--kcp-mode` | `nodelay` | `interval` (ms) | `resend` | `nc` (关闭拥塞控制) | 说明 |
| --- | --- | --- | --- | --- | --- |
| `fast3` | `1` | `10` | `2` | `1` | 最激进低延迟 |
| `fast2` | `1` | `20` | `2` | `1` | 高速低延迟 |
| `fast`（默认） | `0` | `30` | `2` | `1` | 默认均衡快速模式 |
| `normal` | `0` | `40` | `2` | `1` | 标准模式 |
| `manual` | 取 `--kcp-nodelay` | 取 `--kcp-interval` | 取 `--kcp-resend` | 取 `--kcp-nc` | 完全按手工参数生效（传入未知模式会回退为 `fast`） |

- **KCP 参数校验边界**：`--kcp-mtu` 范围 `50..1500`（启用 FEC 即 `ds>0 && ps>0` 时下限为 `53..1500`）；`--kcp-sndwnd`/`--kcp-rcvwnd` 范围 `1..1048576`；`--kcp-ds`/`--kcp-ps` 非负且 `ds + ps <= 255`；`--kcp-dscp` 范围 `0..63`；`--kcp-sockbuf` 范围 `0..1073741824`；`--kcp-nocomp` 仅作命令行兼容保留为空操作（`kcp-go v5` 无包压缩层）。

#### (4) SSH 传输与主机密钥校验（`transport/ssh.go`）

- 仅用于 `-T ssh`（支持 `http`、`socks`、`sps`）；默认端口 `22`；遵循 RFC 4254 `direct-tcpip`（`socks -T ssh` 仅支持 TCP，不转发 UDP）。
- 客户端身份认证：配置 `-S`/`--ssh-key` 时使用私钥认证（加密私钥配合 `-s`/`--ssh-keysalt`），否则使用密码认证（`http` 为 `-A`/`--ssh-pass`/`--ssh-password`，`socks` 为 `-D`/`--ssh-pass`/`--ssh-password`）。
- **主机密钥强制校验优先级（绝不跳过校验）**：
  1. `--ssh-host-key-sha256`：固定 OpenSSH SHA-256 指纹（有无 `SHA256:` 前缀均可，常量时间比对）。
  2. `--ssh-known-hosts`：指定 `known_hosts` 文件路径（上限 4 MiB）。
  3. 均未指定时默认读取 `~/.ssh/known_hosts`。

#### (5) 附加流加密（conncrypt）、Snappy 压缩与 Shadowsocks 算法全集

- **附加流加密**（`-z`/`--local-key`/`--local-encrypt`、`-Z`/`--parent-key`/`--parent-encrypt`、`--encrypt-key`）：在传输层之上叠加 GoProxy v15.2 兼容的 `aes-256-cfb` 加密流（PBKDF2-SHA256 2048 轮 + 固定 wire salt）。
- **Snappy 流压缩**（`-m`/`--local-compress`、`-M`/`--parent-compress`、`-c`/`--compress`）：每块最大 64 KiB 立即 flush；`server`/`client` 的 `-c`/`--c` 同时覆盖 TCP、桥接 UDP 与 P2P UDP 数据流；在 `h2`/`h2c` 启用加密或压缩时，自动附加 `Goproxy-Transport: stream` 头切换为内部流载体模式。
- **Shadowsocks 算法全集（19 种，适用于 `sps` 与 `ss://` 跳板/上级）**：
  - **AEAD（推荐，4 种）**：`aes-128-gcm`、`aes-192-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305`
  - **传统流密码（15 种）**：`aes-128-cfb`、`aes-192-cfb`、`aes-256-cfb`（`sps` 默认）、`aes-128-ctr`、`aes-192-ctr`、`aes-256-ctr`、`bf-cfb`、`cast5-cfb`、`des-cfb`、`rc4-md5`、`rc4-md5-6`、`chacha20`、`chacha20-ietf`、`salsa20`、`xchacha20`

---

### 3.4 多级跳板（`--jumper` 与 `--auth-proxy`）

核对 `utils/jumper.go` 与 `utils/httpclient.go`，`--jumper`（前置代理跳板）与 `--auth-proxy`（回调请求代理）共用同一 URL 解析器 `ParseJumperURL`：

| Scheme | 默认端口 | 凭据格式 | 安全校验与说明 |
| --- | --- | --- | --- |
| `http://` | `80` | `http://[user:pass@]host[:port]` | 发送 HTTP `CONNECT` 隧道请求（响应头上限 64 KiB，凭据总长 ≤ 8 KiB） |
| `https://` | `443` | `https://[user:pass@]host[:port]` | TLS 1.2+ 连接跳板，**严格使用系统根证书与 SNI 校验跳板证书，不跳过验证** |
| `socks5://` | `1080` | `socks5://[user:pass@]host[:port]` | SOCKS5 CONNECT（支持无认证 `0x00` 与用户名密码 `0x02`） |
| `socks5h://` | `1080` | `socks5h://[user:pass@]host[:port]` | 同 `socks5://`（域名直接交由跳板解析） |
| `socks5s://` | `1080` | `socks5s://[user:pass@]host[:port]` | TLS 1.2+ 封装 SOCKS5，**严格使用系统根证书与 SNI 校验跳板证书** |
| `ss://` | `1080` | `ss://method:password@host[:port]` | Shadowsocks 跳板；`method` 须为上述 19 种之一且 `password` 不可为空 |

#### `--jumper` 使用约束

1. **URL 严格格式**：不允许携带路径（空或 `/` 除外）、不允许 Query、不允许 Fragment；端口必须在 `1..65535`。
2. **允许的上级传输层**：通用支持 `tcp`、`tls`、`ws`、`wss`、`h2`、`h2c`；不支持 `kcp`、`quic`、`ssh`、`tcps`（启动前逐个检查 `-P` 实际解析后的传输类型，若某上级通过 scheme 选择了 `tcps` 且未用 `?parent-type=tcp` 覆盖则直接拒绝启动）。
3. **`http` 子命令额外限制**：`proxy http --jumper` 仅允许 `-T` 为 `tcp`、`tls`、`ws`、`wss`（即使单独传 `--jumper` 也需指定 `-T`）。
4. **UDP 经跳板转发**：`socks`/`sps` 的 UDP 流量经 `--jumper` 仅支持具备 UDP 中继能力的 `socks5://`、`socks5h://`、`socks5s://` 或 `ss://`。
5. **`agent --jumper`**：在 `proxy agent` 中短参数为 `-u`，且使用 `--jumper` 时强制要求显式指定 `--id`。

---

## 4. 全部 19 个子命令参数完整参考

为避免大量跨命令公共参数重复罗列导致检索困难，本章先定义 **7 组公共参数组（组 A ~ 组 G）**，再逐一给出全部 **19 个子命令**的参数参考表，并在每个子命令处明确标注所引用的公共组以及**每一项短参数或默认值差异**。

### 4.1 公共参数组定义（组 A ~ 组 G）

#### 组 A：通用运行、守护与日志参数

| 长标志 | 短标志 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `--daemon` | `-D` | `bool` | `false` | 后台守护进程模式（带启动监听就绪握手；**注：`socks` 无 `-D`**） |
| `--forever` | `-f` | `bool` | `false` | 异常退出后间隔 5 秒自动拉起（**注：`dns` 无 `-f`**） |
| `--log-file` | `-L` | `string` | `""` | 日志文件路径（`0600` 追加写入；同时输出至 stderr 与文件） |
| `--log` | 无 | `string` | `""` | `--log-file` 别名（两者同传时优先 `--log`） |
| `--debug` | 无 | `bool` | `false` | 开启 DEBUG 日志（输出带毫秒时间戳与 `文件:行号`） |
| `--warn` | 无 | `bool` | `false` | 仅输出 WARN 与 FATAL 日志 |
| `--nolog` | 无 | `bool` | `false` | 彻底静默全部日志输出 |

> 注：所有子命令均自动继承根命令持久化标志 `--trace`、`--pprof`、`--debugger`、`--debug-dir`（见 [1.2 节](#12-全局持久化标志参数位置与---version-行为)）。

#### 组 B：TLS 证书与校验参数

| 长标志 | 短标志 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `--cert` | `-C` | `string` | `proxy.crt` | TLS 证书文件路径（支持 `base64://`，`rhttp` 默认为空） |
| `--key` | `-K` | `string` | `proxy.key` | TLS 私钥文件路径（支持 `base64://`，`rhttp` 默认为空） |
| `--ca` | 无 | `string` | `""` | 自定义 TLS CA 证书路径（支持 `base64://`，`rhttp` 不含此项） |
| `--local-tls-single` | 无 | `bool` | `false` | TLS 监听端仅做服务端单向认证（不校验客户端证书） |
| `--parent-tls-single` | 无 | `bool` | `false` | TLS 拨号端使用单向认证（`http`/`socks`/`sps`/`tcp` 支持） |

#### 组 C：KCP 加密与全部调优参数

| 长标志 | 短标志 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `--kcp-key` | 无 | `string` | `"secrect"` | KCP 加密口令 |
| `--kcp-method` | 无 | `string` | `"aes"` | 13 种加密算法：`aes`/`aes-128`/`aes-192`/`salsa20`/`blowfish`/`twofish`/`cast5`/`3des`/`tea`/`xtea`/`xor`/`sm4`/`none` |
| `--kcp-mode` | 无 | `string` | `"fast"` | 预设模式：`fast3`/`fast2`/`fast`/`normal`/`manual` |
| `--kcp-mtu` | 无 | `int` | `1350` | 最大传输单元（`50..1500`，启用 FEC 时 `>=53`） |
| `--kcp-sndwnd` | 无 | `int` | `1024` | 发送窗口大小（`1..1048576`） |
| `--kcp-rcvwnd` | 无 | `int` | `1024` | 接收窗口大小（`1..1048576`） |
| `--kcp-ds` | 无 | `int` | `10` | Reed-Solomon FEC 数据分片数（`ds+ps <= 255`） |
| `--kcp-ps` | 无 | `int` | `3` | Reed-Solomon FEC 校验分片数（设 0 关闭 FEC） |
| `--kcp-dscp` | 无 | `int` | `0` | IPv4/IPv6 DSCP 标记值（`0..63`） |
| `--kcp-nocomp` | 无 | `bool` | `false` | 兼容保留标志（空操作，`kcp-go v5` 无包压缩层） |
| `--kcp-acknodelay` | 无 | `bool` | `false` | 立即刷新 ACK |
| `--kcp-nodelay` | 无 | `int` | `0` | KCP nodelay（别名 `--nodelay`；`manual` 模式生效） |
| `--kcp-interval` | 无 | `int` | `50` | KCP 内部刷新间隔 ms（别名 `--interval`，**`http`/`socks` 除外**） |
| `--kcp-resend` | 无 | `int` | `0` | 快速重传触发次数（别名 `--resend`） |
| `--kcp-nc` | 无 | `int` | `0` | 关闭拥塞控制（别名 `--nc`） |
| `--kcp-sockbuf` | 无 | `int` | `4194304` | UDP 套接字收发缓冲区字节数（`0..1073741824`） |
| `--kcp-keepalive` | 无 | `int` | `10` | 兼容保活参数（秒） |

#### 组 D：WS / TCPS 加密与附加流加密/压缩参数（`http` / `socks` / `sps`）

| 长标志 | 短标志 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `--local-ws-method` | 无 | `string` | `"aes-192-cfb"` | 本地 WS/WSS 加密算法（13 种） |
| `--local-ws-password` | 无 | `string` | `"snail007/goproxy"` | 本地 WS/WSS 加密口令 |
| `--parent-ws-method` | 无 | `string` | `"aes-192-cfb"` | 上级 WS/WSS 加密算法 |
| `--parent-ws-password` | 无 | `string` | `"snail007/goproxy"` | 上级 WS/WSS 加密口令 |
| `--local-tcps-method` | 无 | `string` | `"aes-192-cfb"` | 本地 TCPS 加密算法 |
| `--local-tcps-password` | `-w` | `string` | `"snail007/goproxy"` | 本地 TCPS 加密口令 |
| `--parent-tcps-method` | 无 | `string` | `"aes-192-cfb"` | 上级 TCPS 加密算法 |
| `--parent-tcps-password` | `-W` | `string` | `"snail007/goproxy"` | 上级 TCPS 加密口令 |
| `--encrypt-key` | 无 | `string` | `""` | 本地端兜底 AES-256-CFB 附加加密密钥 |
| `--local-key` / `--local-encrypt` | `-z` | `string` | `""` | 本地端附加加密密钥 |
| `--parent-key` / `--parent-encrypt` | `-Z` | `string` | `""` | 上级端附加加密密钥 |
| `--compress` | `-c` | `bool` | `false` | 本地端 Snappy 压缩（`-m` 别名） |
| `--local-compress` | `-m` | `bool` | `false` | 本地端 Snappy 压缩 |
| `--parent-compress` | `-M` | `bool` | `false` | 上级端 Snappy 压缩 |

#### 组 E：认证、并发限速与访问控制参数（`http` / `socks` / `sps`）

| 长标志 | 短标志 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `--auth` | `-a` | `stringArray` | `nil` | 静态认证条目 `user:pass[:conns[:rate[:upstream]]]`（可重复，与 `-F` 合并） |
| `--auth-file` | `-F` | `string` | `""` | 认证文件路径（10 秒热重载，同名用户优先于 `-a`） |
| `--auth-url` | 无 | `string` | `""` | 外部 HTTP GET 认证回调 URL（仅 `204` 放行） |
| `--auth-proxy` | 无 | `string` | `""` | 认证、控制、流量回调使用的代理（同 `--jumper` 语法） |
| `--auth-nouser` | 无 | `bool` | `false` | 允许匿名请求继续调用认证回调（`sps` 的 SS/`--redir` 启认证时必须开启） |
| `--auth-cache` | 无 | `duration(秒)` | `0s` | 认证成功结果缓存时长（裸数字为秒） |
| `--auth-fail-cache` | 无 | `duration(秒)` | `0s` | 认证失败结果缓存时长（裸数字为秒） |
| `--max-conns` | 无 | `int64` | `0` | 全局并发连接上限（对无独立用户/IP 额度的连接生效，`0`=不限） |
| `--max-conns-rate` | 无 | `int64` | `20` | 每秒最大新接入连接数（`0`=不限；压测需显式设 `0`） |
| `--rate-limit` / `--limit` | `-r` / `-l` | `string` | `"0"` | 单连接单向字节速率上限（支持 `K`/`M`/`G` 后缀，`0`=不限） |
| `--ip-allow` | 无 | `string` | `""` | 客户端 IP 白名单（支持 `file://`/`base64://`/`str://`） |
| `--ip-deny` | 无 | `string` | `""` | 客户端 IP 黑名单 |
| `--ip-limit` | 无 | `string` | `""` | 来源 IP/CIDR 策略文件（10 秒热重载） |
| `--stop` | 无 | `string` | `""` | 目标域名黑名单（裸域名精确匹配） |
| `--only` | 无 | `string` | `""` | 目标域名白名单（优先于 `--stop`） |
| `--stop-port` | 无 | `string` | `""` | 目标端口黑名单文件 |

#### 组 F：负载均衡、流量上报与控制回调参数

| 长标志 | 短标志 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `--lb-method` | 无 | `string` | `"roundrobin"` | 算法：`roundrobin`/`leastconn`/`leasttime`/`hash`/`weight`/`batch` |
| `--lb-retrytime` | 无 | `string` | `"5s"` | 健康检查间隔（裸数字毫秒） |
| `--lb-timeout` | 无 | `string` | `""` | 健康检查超时（裸数字毫秒；为空沿用 `--timeout`） |
| `--lb-hashtarget` | 无 | `bool` | `false` | `hash` 算法按目标地址而非客户端 IP 哈希（`tcp` 不含此项） |
| `--lb-onlyha` | 无 | `bool` | `false` | 仅主备高可用切换模式 |
| `--traffic-url` | 无 | `string` | `""` | 流量统计上报回调 URL（仅 `204` 确认） |
| `--traffic-mode` | 无 | `string` | `"normal"` | 上报模式：`normal`（关闭时单次）/`fast`（定时增量） |
| `--traffic-interval` | 无 | `duration(秒)` | `5s` | `fast` 模式定时上报间隔（裸数字秒） |
| `--fast-global` | 无 | `bool` | `false` | `fast` 模式启用全局 JSON POST 批量聚合上报 |
| `--control-url` | 无 | `string` | `""` | 活跃连接动态控制/踢人回调 URL（`http`/`socks`/`sps`） |
| `--control-sleep` | 无 | `duration(秒)` | `30s` | 控制回调轮询周期（裸数字秒） |
| `--control-gzip` | 无 | `bool` | `false` | 对控制回调 POST 请求体启用 gzip 压缩 |

#### 组 G：出站 DNS、静态 Hosts、Geo 分流与出口绑定参数（`http` / `socks` / `sps`）

| 长标志 | 短标志 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `--dns-address` | `-q` | `stringSlice` | `nil` | 出站直连使用的自定义 DNS 服务器（支持 `IP`、`IP:port`、`IP#port`） |
| `--dns-ttl` | `-e` | `duration(秒)` | `5m` | 自定义 DNS 缓存 TTL（裸数字秒，缓存上限 4096 条） |
| `--dns-interface` | 无 | `string` | `""` | 发出自定义 DNS 查询绑定的网卡名（需同时指定 `-q`；Linux 生效） |
| `--hosts` | 无 | `string` | `""` | 静态域名映射（`ip@domain,...`/文件/`file://`/`base64://`/`str://`） |
| `--geoip` | 无 | `string` | `""` | MaxMind MMDB 文件路径 |
| `--geosite` | 无 | `string` | `""` | GeoSite 规则文件路径 |
| `--geo-country` | 无 | `string` | `""` | 命中即走上级的 ISO 两位国家代码 |
| `--bind-listen` | 无 | `bool` | `false` | 将出站源 IP 绑定为接受连接的监听 IP（含内网/回环超集行为） |
| `--bind-ip` | 无 | `stringArray` | `nil` | 出口绑定规则 `selector:listen_port` 或 `selector:*`（可重复；selector 支持 IP、网卡名、通配符或逗号列表） |
| `--bind-refresh` | 无 | `duration(秒)` | `5s` | 本机网卡地址快照刷新周期（裸数字秒） |

---

### 4.2 `http` — HTTP/HTTPS 正向代理

提供 HTTP/1.1 正向代理、HTTPS `CONNECT` 隧道、HTTP/2（`h2`/`h2c`）代理、智能路由分流与全套认证/限速/回调能力。

- **复用公共组**：组 A、组 B、组 C（注意 `--interval` 为直连探测间隔，非 KCP 别名）、组 D、组 E、组 F、组 G。
- **核心与特有参数**：

| 长标志 | 短标志 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `--local` | `-p` | `stringSlice` | `[":33080"]` | 本地监听地址（支持逗号与端口范围展开） |
| `--local-type` | `-t` | `string` | `"tcp"` | 本地传输：`tcp`/`tcps`/`tls`/`kcp`/`ws`/`wss`/`h2`/`h2c`/`quic` |
| `--parent` | `-P` | `stringArray` | `nil` | 上级代理地址或 URL（可重复） |
| `--parent-type` | `-T` | `string` | `""` | 上级传输：`tcp`/`tcps`/`tls`/`kcp`/`ssh`/`ws`/`wss`/`h2`/`h2c`/`quic`（全带 scheme 可省略） |
| `--parent-auth` | 无 | `string` | `""` | 上级代理凭据 `user:pass`（**注：`http` 无 `-A` 作为 parent-auth**） |
| `--always` | 无 | `bool` | `false` | 始终走上级代理（跳过分流列表与 Geo 规则） |
| `--intelligent` | 无 | `string` | `"parent"` | 未列明目标路由策略：`intelligent`（直连探测）/`direct`/`parent` |
| `--blocked` | `-b` | `string` | `"blocked.txt"` | 走上级域名列表（未显式指定时依次探测 `blocked.txt` 与 `blocked`） |
| `--direct` | `-d` | `string` | `"direct.txt"` | 直连域名列表（未显式指定时依次探测 `direct.txt` 与 `direct`） |
| `--gateway` | `-g` | `string` | `""` | 公网网关地址（绕过上级直连并防止非监听端口外的 NAT 回环） |
| `--local-bind-ips` | 无 | `stringArray` | `nil` | 附加本机/公网 NAT 回环检测 IP（可重复） |
| `--timeout` | 无 | `duration(ms)` | `5s` | 拨号超时（裸数字毫秒） |
| `--http-header-buffer` | 无 | `int` | `4096` | HTTP 请求头读取缓冲字节数（<64 回退 4096） |
| `--http-header-timeout` | 无 | `duration(ms)` | `0s` | HTTP 请求头读取超时（`0` 继承 `--timeout`） |
| `--disable-proxy-host` | 无 | `bool` | `false` | 转发至 HTTP 上级时不附带 `Proxy-Host` 头 |
| `--http-timeout` | 无 | `duration(ms)` | `3s` | 智能路由直连可达性探测超时 |
| `--interval` | 无 | `duration(秒)` | `10s` | 智能路由可达性探测缓存/重试间隔 |
| `--check-parent-interval` | `-I` | `duration(秒)` | `5s` | 主动探活间隔（秒；`0` 禁用主动健康检查） |
| `--jumper` | `-J` | `string` | `""` | 跳板代理 URL（仅允许 `-T` 为 `tcp`/`tls`/`ws`/`wss`） |
| `--ssh-user` | `-u` | `string` | `""` | SSH 用户名（`-T ssh`） |
| `--ssh-pass` / `--ssh-password` | `-A` | `string` | `""` | SSH 密码 |
| `--ssh-key` | `-S` | `string` | `""` | SSH 私钥文件路径 |
| `--ssh-keysalt` | `-s` | `string` | `""` | SSH 私钥口令 |
| `--ssh-known-hosts` | 无 | `string` | `""` | SSH `known_hosts` 文件路径 |
| `--ssh-host-key-sha256` | 无 | `string` | `""` | 锁定的 OpenSSH SHA-256 主机密钥指纹 |

---

### 4.3 `socks` — SOCKS5 代理（TCP & UDP）

提供标准 RFC 1928/1929 SOCKS5 代理，支持 `CONNECT` 与 `UDP ASSOCIATE`、共享 UDP 中继端口、级联 UDP 关联缓存、智能分流与 SSH TCP 转发。

- **复用公共组**：组 A（**注意：`--daemon` 无 `-D` 短参数**，`-D` 被 `--ssh-pass` 占用）、组 B、组 C（注意 `--interval` 为智能探测间隔）、组 D、组 E、组 F、组 G。
- **核心与特有参数**：

| 长标志 | 短标志 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `--local` | `-p` | `stringSlice` | `[":33080"]` | 本地监听地址 |
| `--local-type` | `-t` | `string` | `"tcp"` | 本地传输：`tcp`/`tcps`/`tls`/`kcp`/`ws`/`wss` |
| `--parent` | `-P` | `stringArray` | `nil` | 上级 SOCKS5 地址或 URL（可重复） |
| `--parent-type` | `-T` | `string` | `"tcp"` | 上级传输：`tcp`/`tcps`/`tls`/`kcp`/`ssh`/`ws`/`wss` |
| `--parent-auth` | `-A` | `string` | `""` | 上级 SOCKS5 凭据 `user:pass` |
| `--local-bind-ips` | `-g` | `stringArray` | `nil` | 附加本机/公网 NAT 回环检测 IP（可重复） |
| `--always` | 无 | `bool` | `false` | 始终走上级代理 |
| `--intelligent` | 无 | `string` | `"parent"` | 未列明目标路由策略：`intelligent`/`direct`/`parent` |
| `--blocked` | `-b` | `string` | `""` | 走上级域名列表（仅显式传入时加载） |
| `--direct` | `-d` | `string` | `""` | 直连域名列表（仅显式传入时加载） |
| `--timeout` | 无 | `duration(ms)` | `5s` | 拨号与握手超时 |
| `--interval` | 无 | `duration(秒)` | `10s` | 智能路由探测间隔 |
| `--udp` | 无 | `bool` | `false` | 启用 SOCKS5 `UDP ASSOCIATE`（设置 `--udp-port` 时自动开启） |
| `--udp-port` | 无 | `string` | `""` | 共享 UDP 中继端口：空=逐会话分配，`0`=启动时随机分配单一共享端口，`1..65535`=固定共享端口（支持 IPv6） |
| `--udp-compat` | 无 | `bool` | `false` | 兼容非严格 RFC 1928 的 SOCKS5 UDP 客户端 |
| `--udp-gc` | 无 | `duration(秒)` | `2m` | UDP 关联空闲回收超时（裸数字秒） |
| `--udp-port-cache` | 无 | `bool` | `false` | 开启上游 SOCKS5 UDP 关联复用池 |
| `--udp-key-rule` | 无 | `string` | `"src"` | UDP 缓存键客户端流粒度：`src` 或 `src-local` |
| `--jumper` | 无 | `string` | `""` | 跳板代理 URL（UDP 经跳板需 `socks5`/`socks5s`/`ss`） |
| `--ssh-user` | `-u` | `string` | `""` | SSH 用户名 |
| `--ssh-pass` / `--ssh-password` | `-D` | `string` | `""` | SSH 密码（注意占用 `-D`） |
| `--ssh-key` | `-S` | `string` | `""` | SSH 私钥文件 |
| `--ssh-keysalt` | `-s` | `string` | `""` | SSH 私钥口令 |
| `--ssh-known-hosts` | 无 | `string` | `""` | SSH `known_hosts` 路径 |
| `--ssh-host-key-sha256` | 无 | `string` | `""` | 锁定 SSH 主机密钥 SHA-256 指纹 |

---

### 4.4 `sps` — 多协议统一入口与协议互转代理

单监听端口自动探测并同时受理 HTTP/HTTPS、SOCKS5（TCP+UDP）、Shadowsocks（TCP+UDP）及 Linux 透明重定向（`--redir`），并转发到任意受支持的上级协议（HTTP/SOCKS5/SS/VMess/Trojan/H2/H2C/SSH）。

- **复用公共组**：组 A、组 B、组 C（全部 19 项，含 `--interval` 为 KCP 别名）、组 D、组 E、组 F、组 G。
- **核心与特有参数**：

| 长标志 | 短标志 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `--help` | 无 | `bool` | `false` | 显示帮助（**注：`-h` 被 `--ss-method` 占用，无 `-h` 帮助短参**） |
| `--local` | `-p` | `stringSlice` | `[":33080"]` | 本地监听地址 |
| `--local-bind-ips` | `-g` | `stringArray` | `nil` | 附加本机回环检测 IP（可重复） |
| `--local-type` | `-t` | `string` | `"tcp"` | 本地传输：`tcp`/`tcps`/`tls`/`kcp`/`ws`/`wss`/`h2`/`h2c`/`quic` |
| `--parent` | `-P` | `stringArray` | `nil` | 上级地址或 URL（支持全部 18 种 scheme，可重复） |
| `--parent-type` | `-T` | `string` | `"tcp"` | 上级传输：`tcp`/`tcps`/`tls`/`kcp`/`ssh`/`ws`/`wss`/`h2`/`h2c`/`quic` |
| `--parent-service-type` / `--parent-proto` | `-S` | `string` | `"http"` | 裸上级默认协议：`http`/`socks`/`ss` |
| `--parent-auth` | `-A` | `string` | `""` | 上级凭据 `user:pass` |
| `--ss-method` | `-h` | `string` | `"aes-256-cfb"` | 本地 Shadowsocks 加密算法（19 种） |
| `--ss-key` | `-j` | `string` | `"sspassword"` | 本地 Shadowsocks 密码（出厂默认值公开，生产务必修改） |
| `--parent-ss-method` | `-H` | `string` | `"aes-256-cfb"` | 裸 `-S ss` 上级加密算法 |
| `--parent-ss-key` | `-J` | `string` | `"sspassword"` | 裸 `-S ss` 上级密码 |
| `--timeout` | `-i` | `duration(ms)` | `5s` | 拨号与握手超时（裸数字毫秒） |
| `--http-header-buffer` | 无 | `int` | `4096` | HTTP 请求头读取缓冲字节数 |
| `--http-header-timeout` | 无 | `duration(ms)` | `0s` | HTTP 请求头读取超时（`0` 继承 `--timeout`） |
| `--disable-proxy-host` | 无 | `bool` | `false` | 转发至 HTTP 上级时不附加 `Proxy-Host` 头 |
| `--rewrite` / `--rewriter-rules` | 无 | `string` | `""` | 目标改写规则文件（支持 `file://`/`base64://`/`str://`） |
| `--ssudp` | 无 | `bool` | `false` | 启用 Shadowsocks UDP 中继（默认复用 TCP 监听端口） |
| `--ssudp-addr` | 无 | `string` | `""` | 自定义 Shadowsocks UDP 监听地址（支持逗号与端口范围展开） |
| `--udp` | 无 | `bool` | `false` | 启用 SOCKS5 `UDP ASSOCIATE` |
| `--udp-port` | 无 | `string` | `""` | 共享 SOCKS5 UDP 中继端口（空 / `0` / `1..65535`） |
| `--udp-compat` | 无 | `bool` | `false` | 非严格 RFC 1928 SOCKS5 UDP 兼容模式 |
| `--udp-gc` | 无 | `duration(秒)` | `2m` | UDP 关联空闲回收超时 |
| `--udp-port-cache` | 无 | `bool` | `false` | 开启上游 SOCKS5 UDP 关联复用池 |
| `--udp-key-rule` | 无 | `string` | `"src"` | UDP 缓存键客户端流粒度：`src`/`src-local` |
| `--redir` | 无 | `bool` | `false` | Linux 透明代理模式（IPv4 `SO_ORIGINAL_DST` / IPv6 `IP6T_SO_ORIGINAL_DST`；非 Linux 拒绝启动） |
| `--sniff-domain` | 无 | `bool` | `false` | 嗅探 HTTP Host / TLS SNI 写入流量上报 `sniff_domain` 字段 |
| `--luminati` | 无 | `bool` | `false` | **不支持的商业供应商模式**，启用即返回错误（见 [UNSUPPORTED.md](../UNSUPPORTED.md)） |
| `--disable-http` | 无 | `bool` | `false` | 禁用 HTTP 入口协议 |
| `--disable-socks` | 无 | `bool` | `false` | 禁用 SOCKS5 入口协议 |
| `--disable-ss` | 无 | `bool` | `false` | 禁用 Shadowsocks 入口协议（含 SS UDP） |
| `--jumper` | 无 | `string` | `""` | 跳板代理 URL |
| `--ssh-known-hosts` | 无 | `string` | `""` | SSH `known_hosts` 路径 |
| `--ssh-host-key-sha256` | 无 | `string` | `""` | 锁定 SSH 主机密钥 SHA-256 指纹 |

---

### 4.5 `tcp` — TCP 端口转发

高性能四层 TCP 转发器，支持多端口镜像映射、按 IP/按端口总限速、WS/TCPS/TLS/KCP 加密隧道封装、TCP→UDP 封装转发与跳板穿透。

- **复用公共组**：组 A、组 B、组 C（全部 19 项）、组 F（不含 `--lb-hashtarget` 及 `--control-*`）。
- **核心与特有参数**（**注意 `-z`/`-Z`/`-m`/`-M` 的动态载体解析，见 [3.3 节](#2-tcps-与-wswss-流加密transportencryptgo)**）：

| 长标志 | 短标志 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `--local` | `-p` | `stringSlice` | `[":33080"]` | 本地监听地址（多端口时默认按端口镜像转发至上级同端口） |
| `--local-type` | `-t` | `string` | `"tcp"` | 本地传输：`tcp`/`tcps`/`tls`/`kcp`/`ws`/`wss` |
| `--parent` | `-P` | `stringArray` | `nil` | 目标/上级地址（可重复） |
| `--parent-type` | `-T` | `string` | `"tcp"` | 上级传输：`tcp`/`tcps`/`tls`/`udp`/`kcp`/`ws`/`wss`（`-T udp` 不可叠加 `--parent-encrypt`/`--parent-compress`） |
| `--timeout` | 无 | `duration(ms)` | `10s` | 拨号超时（裸数字毫秒） |
| `--check-parent-interval` | `-I` | `duration(秒)` | `5s` | 主动探活间隔（秒；`0` 禁用主动健康检查） |
| `--max-conns` | 无 | `int64` | `0` | 最大并发连接数（`0`=不限） |
| `--max-conns-rate` | 无 | `int64` | `20` | 每秒最大新连接数（`0`=不限） |
| `--rate-limit` / `--limit` | `-r` / `-l` | `string` | `"0"` | 单连接单向限速 |
| `--ip-rate` | 无 | `string` | `"0"` | 单客户端 IP 总字节速率上限（支持 `K`/`M`/`G`） |
| `--port-rate` | 无 | `string` | `"0"` | 单监听端口总字节速率上限（支持 `K`/`M`/`G`） |
| `--encrypt-key` | `-e` | `string` | `""` | 本地端兜底 AES 加密密钥（保留 `-e` 向后兼容） |
| `--compress` / `--c` | `-c` | `bool` | `false` | 本地端 Snappy 压缩 |
| `--local-encrypt` | 非 TCPS 时 `-z` | `string` | `""` | 本地端附加加密密钥 |
| `--parent-encrypt` | 非 TCPS 时 `-Z` | `string` | `""` | 上级端附加加密密钥 |
| `--local-compress` | 非 TCPS 时 `-m` | `bool` | `false` | 本地端 Snappy 压缩 |
| `--parent-compress` / `--C` | 非 TCPS 时 `-M` | `bool` | `false` | 上级端 Snappy 压缩 |
| `--local-ws-method` | `-a` | `string` | `"aes-192-cfb"` | 本地 WS/WSS 加密算法 |
| `--local-ws-password` | `-d` | `string` | `"snail007/goproxy"` | 本地 WS/WSS 加密口令 |
| `--parent-ws-method` | `-A` | `string` | `"aes-192-cfb"` | 上级 WS/WSS 加密算法 |
| `--parent-ws-password` | 无 | `string` | `"snail007/goproxy"` | 上级 WS/WSS 加密口令（`-D` 保留给 `--daemon`） |
| `--local-tcps-method` | TCPS 时 `-m` | `string` | `"aes-192-cfb"` | 本地 TCPS 算法 |
| `--parent-tcps-method` | TCPS 时 `-M` | `string` | `"aes-192-cfb"` | 上级 TCPS 算法 |
| `--local-tcps-password` | TCPS 时 `-z` | `string` | `"snail007/goproxy"` | 本地 TCPS 口令 |
| `--parent-tcps-password` | TCPS 时 `-Z` | `string` | `"snail007/goproxy"` | 上级 TCPS 口令 |
| `--ip-allow` / `--ip-deny` | 无 | `string` | `""` | 客户端 IP 白/黑名单 |
| `--lock-port` | 无 | `bool` | `false` | 多端口监听时强制使用 `-P` 指定端口而不做本地端口镜像 |
| `--bind-listen` | 无 | `bool` | `false` | 绑定监听 IP 作为出站源 IP |
| `--bind-ip` | 无 | `stringArray` | `nil` | 出口绑定规则 `selector:port` 或 `selector:*` |
| `--bind-refresh` | 无 | `duration(秒)` | `5s` | 网卡地址刷新周期 |
| `--jumper` | `-J` | `string` | `""` | 跳板代理 URL |

---

### 4.6 `udp` — UDP 端口转发

提供四层 UDP 数据报转发，并支持经由 `tcp`/`tls`/`kcp` 隧道将 UDP 帧封装送往远端 `tcp -T udp` 节点。

- **复用公共组**：组 A、组 B（不含 `--local-tls-single`/`--parent-tls-single`）、组 C（全部 19 项）。
- **核心与特有参数**：

| 长标志 | 短标志 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `--local` | `-p` | `stringSlice` | `[":33080"]` | 本地 UDP 监听地址（支持多地址与端口范围） |
| `--parent` | `-P` | `stringArray` | `nil` | 上级目标地址（可重复） |
| `--parent-type` | `-T` | `string` | `"udp"` | 上级传输：`udp`/`tcp`/`tls`/`kcp` |
| `--timeout` | `-t` | `duration(ms)` | `10s` | 拨号超时（裸数字毫秒） |
| `--gc-interval` | `-i` | `duration(秒)` | `60s` | UDP 会话流空闲回收间隔（裸数字秒） |
| `--check-parent-interval` | `-I` | `duration(秒)` | `5s` | 上级主动探活间隔（秒；`0` 禁用） |
| `--rate-limit` / `--limit` | `-r` / `-l` | `string` | `"0"` | 单客户端流限速 |
| `--ip-rate` | 无 | `string` | `"0"` | 单客户端 IP 总速率上限 |
| `--port-rate` | 无 | `string` | `"0"` | 单监听端口总速率上限 |
| `--traffic-url` | 无 | `string` | `""` | 流量上报回调 URL |
| `--traffic-mode` | 无 | `string` | `"normal"` | 上报模式：`normal`/`fast` |
| `--traffic-interval` | 无 | `duration(秒)` | `5s` | `fast` 模式上报间隔 |
| `--fast-global` | 无 | `bool` | `false` | `fast` 模式全局 JSON 批量上报 |
| `--encrypt-key` | `-e` | `string` | `""` | AES 加密密钥（配合隧道传输） |
| `--compress` | `-c` | `bool` | `false` | Snappy 压缩 |
| `--ip-allow` / `--ip-deny` | 无 | `string` | `""` | 客户端 IP 白/黑名单 |
| `--lock-port` | 无 | `bool` | `false` | 多端口监听时固定使用上级端口而非端口镜像 |
| `--bind-listen` | `-B` | `bool` | `false` | 绑定监听 IP 作为出站 UDP 源地址 |
| `--bind-ip` | 无 | `stringArray` | `nil` | 出口绑定规则 |
| `--bind-refresh` | 无 | `duration(秒)` | `5s` | 网卡地址刷新周期 |

---

### 4.7 `bridge` — 多路复用内网穿透桥接端

部署于公网节点，通过 `smux` 多路复用撮合 `server` 与 `client` 之间的注册会话，并在启用 `--p2p` 时提供 UDP 公网地址发现（`hello` 探测应答）。

- **复用公共组**：组 A、组 B（不含 `--parent-tls-single`）、组 C（全部 19 项）。
- **核心与特有参数**：

| 长标志 | 短标志 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `--local` | `-p` | `string` | `":33080"` | 桥接监听地址 |
| `--local-type` | `-t` | `string` | `"tls"` | 本地传输：`tcp`/`tcps`/`tls`/`kcp`/`ws`/`wss` |
| `--timeout` | `-i` | `duration(ms)` | `10s` | 连接与握手超时（裸数字毫秒） |
| `--encrypt-key` | `-e` | `string` | `""` | 附加 AES 加密密钥 |
| `--compress` / `--c` | `-c` | `bool` | `false` | Snappy 压缩 |
| `--local-ws-method` / `--ws-method` | 无 | `string` | `"aes-192-cfb"` | WS/WSS 加密算法（`--ws-method` 优先覆盖） |
| `--local-ws-password` / `--ws-password` | 无 | `string` | `"snail007/goproxy"` | WS/WSS 加密口令（`--ws-password` 优先覆盖） |
| `--tcps-method` | 无 | `string` | `"aes-192-cfb"` | TCPS 加密算法 |
| `--tcps-password` | 无 | `string` | `"snail007's_goproxy"` | TCPS 加密口令（注意隧道默认口令与普通服务不同） |
| `--ip-allow` / `--ip-deny` | 无 | `string` | `""` | 允许/拒绝接入的客户端与服务端 IP 列表 |
| `--client-keys` | 无 | `stringArray` | `nil` | 允许注册的隧道 key 来源（可重复；支持 `file://`/`str://`/`base64://`） |
| `--p2p` | 无 | `bool` | `false` | 开启 P2P UDP 地址发现服务 |
| `--p2p-port` | 无 | `string` | `""` | 独立 P2P UDP 发现端口（如 `33081` 或 `:33081`；为空则复用桥接端口） |

---

### 4.8 `server` — 多路复用内网穿透服务端

面向外网用户监听入口端口，将连接经 `bridge` 或 P2P 直连路由至内网 `client` 背后的目标服务。

- **复用公共组**：组 A、组 B（不含 `--local-tls-single`/`--parent-tls-single`）、组 C（全部 19 项）。
- **核心与特有参数**：

| 长标志 | 短标志 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `--bridge` / `--parent` | `-P` | `string` | `""` | 必填：桥接端 `host:port`（`:port` 展开为 `127.0.0.1:port`） |
| `--parent-type` | `-T` | `string` | `"tls"` | 连接桥接传输：`tcp`/`tcps`/`tls`/`kcp`/`ws`/`wss` |
| `--session-count` | `-n` | `int` | `10` | 与桥接端维持的多路复用连接数 |
| `--route` | `-r` | `stringArray` | `nil` | 必填（可重复）：转发路由 `[proto://]listenAddr@[key]targetAddr`（见下方路由语法） |
| `--http-host` | 无 | `stringArray` | `nil` | 覆盖 HTTP/1 请求 `Host` 头：`host[:port]@listen_port`（可重复） |
| `--server-id` | 无 | `string` | `""` | 固定 ProxyAdmin 映射 ID（用于 Free v5.3 逐映射计费；为空时自动随机生成） |
| `--key-name` / `--k` | `-k` | `string` | `"default"` | 默认匹配的 `client` 标识 key |
| `--udp` | `-u` | `bool` | `false` | 未带协议前缀的 `-r` 路由默认按 UDP 处理 |
| `--p2p` | 无 | `bool` | `false` | 优先 P2P 直连，失败自动回退桥接中转 |
| `--p2p-port` | 无 | `string` | `""` | 桥接端 UDP 发现端口（默认与桥接端口相同） |
| `--p2p-retry` | 无 | `int` | `0` | 回退桥接前额外的 P2P 直连重试次数 |
| `--p2p-key-file` | 无 | `string` | `""` | 精确 16 字节原始 AES-128 直连密钥文件（为空则由 `--kcp-key` PBKDF2 派生） |
| `--timeout` | `-i` | `duration(ms)` | `10s` | 超时（裸数字毫秒） |
| `--encrypt-key` | `-e` | `string` | `""` | 附加 AES 加密密钥 |
| `--compress` / `--c` | `-c` | `bool` | `false` | Snappy 压缩（同时覆盖 TCP、桥接 UDP 与 P2P UDP） |
| `--parent-ws-method` / `--ws-method` | 无 | `string` | `"aes-192-cfb"` | WS/WSS 加密算法 |
| `--parent-ws-password` / `--ws-password` | 无 | `string` | `"snail007/goproxy"` | WS/WSS 加密口令 |
| `--tcps-method` | 无 | `string` | `"aes-192-cfb"` | TCPS 加密算法 |
| `--tcps-password` | 无 | `string` | `"snail007's_goproxy"` | TCPS 加密口令 |
| `--jumper` | `-J` | `string` | `""` | 连接桥接端使用的跳板 URL |
| `--ip-allow` / `--ip-deny` | 无 | `string` | `""` | 允许/拒绝访问入口监听端口的客户端 IP |

#### 隧道路由规则 `-r` 语法（`utils/tunnelroute.go`，同时适用于 `server` 与 `tserver`）

```text
[tcp:// | udp:// | ptcp:// | pudp://]<listenAddr>@[clientKey]<targetAddr>
```

- **协议前缀**：`tcp://`（默认 TCP 中转）、`udp://`（UDP 中转；开启 `-u` 时无前缀默认此项）、`ptcp://`（优先 P2P TCP 直连）、`pudp://`（优先 P2P UDP 直连）。
- **地址简写**：`listenAddr` 仅写端口（如 `8080`）或 `:8080` 时默认绑定 `0.0.0.0:8080`；`targetAddr` 仅写端口（如 `80`）或 `:80` 时默认指向内网 `127.0.0.1:80`。
- **多客户端路由键**：目标前加 `[mykey]` 可指定该条路由发往特定 `client -k mykey`（IPv6 目标地址如 `[::1]:80` 会自动识别为 IPv6 而非 key，若需同时指定 key 与 IPv6 目标则写 `[mykey][::1]:80`）。

---

### 4.9 `client` — 多路复用内网穿透客户端

部署于内网，主动向公网 `bridge` 注册连接，并代 `server` 拨号内网真实目标地址（支持 P2P 直连）。

- **复用公共组**：组 A、组 B（不含 `--local-tls-single`/`--parent-tls-single`）、组 C（全部 19 项）。
- **核心与特有参数**：

| 长标志 | 短标志 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `--bridge` / `--parent` | `-P` | `string` | `""` | 必填：桥接端 `host:port` |
| `--parent-type` | `-T` | `string` | `"tls"` | 连接桥接传输：`tcp`/`tcps`/`tls`/`kcp`/`ws`/`wss` |
| `--session-count` | `-n` | `int` | `10` | 向桥接端注册的多路复用通道数 |
| `--key-name` / `--k` | `-k` | `string` | `"default"` | 与 `server` 匹配的客户端标识 key |
| `--p2p` | 无 | `bool` | `false` | 开启 P2P 直连能力 |
| `--p2p-port` | 无 | `string` | `""` | 桥接端 UDP 发现端口（默认同桥接端口） |
| `--p2p-key-file` | 无 | `string` | `""` | 精确 16 字节原始 AES-128 直连密钥文件 |
| `--timeout` | `-i` | `duration(ms)` | `10s` | 超时（裸数字毫秒） |
| `--encrypt-key` | `-e` | `string` | `""` | 附加 AES 加密密钥 |
| `--compress` / `--c` | `-c` | `bool` | `false` | Snappy 压缩（含 TCP、桥接 UDP 与 P2P UDP） |
| `--parent-ws-method` / `--ws-method` | 无 | `string` | `"aes-192-cfb"` | WS/WSS 加密算法 |
| `--parent-ws-password` / `--ws-password` | 无 | `string` | `"snail007/goproxy"` | WS/WSS 加密口令 |
| `--tcps-method` | 无 | `string` | `"aes-192-cfb"` | TCPS 加密算法 |
| `--tcps-password` | 无 | `string` | `"snail007's_goproxy"` | TCPS 加密口令 |
| `--jumper` | `-J` | `string` | `""` | 连接桥接端使用的跳板 URL |

---

### 4.10 `tbridge` — 多连接内网穿透桥接端

非多路复用（每条业务连接对应独立数据通道）的内网穿透桥接端，适合避免单 TCP 连接队头阻塞的场景。三端均使用本项目属于支持范围（见 [UNSUPPORTED.md](../UNSUPPORTED.md)）。

- **复用公共组**：组 A、组 B（不含 `--parent-tls-single`）、组 C（全部 19 项）。
- **核心与特有参数**：

| 长标志 | 短标志 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `--local` | `-p` | `string` | `":33080"` | 监听地址 |
| `--local-type` | `-t` | `string` | `"tls"` | 本地传输：`tcp`/`tls`/`kcp`（**注：`-t` 保持为 `--local-type`**） |
| `--timeout` | 无 | `duration(ms)` | `10s` | 超时（裸数字毫秒；**`tbridge` 无 `-t` 超时短参**） |
| `--encrypt-key` | `-e` | `string` | `""` | 附加 AES 加密密钥 |
| `--compress` / `--c` | `-c` | `bool` | `false` | 传输层 Snappy 压缩 |
| `--ip-allow` / `--ip-deny` | 无 | `string` | `""` | 客户端/服务端接入 IP 白/黑名单 |
| `--client-keys` | 无 | `stringArray` | `nil` | 允许注册的隧道 key 列表（可重复） |
| `--p2p` | 无 | `bool` | `false` | 开启 P2P 模式 |

---

### 4.11 `tserver` — 多连接内网穿透服务端

- **复用公共组**：组 A、组 B（不含 `--local-tls-single`/`--parent-tls-single`）、组 C（全部 19 项）。
- **核心与特有参数**：

| 长标志 | 短标志 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `--parent` / `--bridge` | `-P` | `string` | `""` | 必填：`tbridge` 地址 `host:port` |
| `--parent-type` | `-T` | `string` | `"tls"` | 连接传输：`tcp`/`tls`/`kcp` |
| `--route` | `-r` | `stringArray` | `nil` | 必填（可重复）：路由规则（同 `server -r` 语法） |
| `--http-host` | 无 | `stringArray` | `nil` | 覆盖 HTTP Host 头：`host[:port]@listen_port`（可重复） |
| `--server-id` | 无 | `string` | `""` | 固定映射 ID（为空时随机生成） |
| `--key-name` / `--k` | `-k` | `string` | `"default"` | 匹配的 `tclient` key |
| `--udp` | `-u` | `bool` | `false` | UDP 模式 |
| `--p2p` | 无 | `bool` | `false` | 优先 P2P 直连并支持回退中转 |
| `--timeout` | `-t` | `duration(ms)` | `10s` | 超时（裸数字毫秒） |
| `--encrypt-key` | `-e` | `string` | `""` | 附加 AES 加密密钥 |
| `--compress` / `--c` | `-c` | `bool` | `false` | 传输层 Snappy 压缩 |
| `--jumper` | `-J` | `string` | `""` | 跳板代理 URL |
| `--ip-allow` / `--ip-deny` | 无 | `string` | `""` | 入口客户端 IP 白/黑名单 |

---

### 4.12 `tclient` — 多连接内网穿透客户端

- **复用公共组**：组 A、组 B（不含 `--local-tls-single`/`--parent-tls-single`）、组 C（全部 19 项）。
- **核心与特有参数**：

| 长标志 | 短标志 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `--parent` / `--bridge` | `-P` | `string` | `""` | 必填：`tbridge` 地址 `host:port` |
| `--parent-type` | `-T` | `string` | `"tls"` | 连接传输：`tcp`/`tls`/`kcp` |
| `--key-name` / `--k` | `-k` | `string` | `"default"` | 与 `tserver` 匹配的 key |
| `--udp` | `-u` | `bool` | `false` | UDP 模式 |
| `--p2p` | 无 | `bool` | `false` | 启用 P2P 模式 |
| `--timeout` | `-t` | `duration(ms)` | `10s` | 超时（裸数字毫秒） |
| `--encrypt-key` | `-e` | `string` | `""` | 附加 AES 加密密钥 |
| `--compress` / `--c` | `-c` | `bool` | `false` | 传输层 Snappy 压缩 |
| `--jumper` | `-J` | `string` | `""` | 跳板代理 URL |

---

### 4.13 `p2p` — 独立 STUN UDP 打洞与 P2P 转发

不依赖公网 `bridge`，通过 STUN 探测双方公网映射地址并建立基于 KCP + `smux` 的直连加密双向 TCP 转发通道。

- **复用公共组**：组 A、组 C（全部 19 项）。
- **核心与特有参数**：

| 长标志 | 短标志 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `--stun` | 无 | `string` | `""` | STUN 服务器地址（为空时默认 `stun.l.google.com:19302`） |
| `--port` | `-p` | `int` | `0` | 本地打洞 UDP 端口（`0`=随机端口） |
| `--peer` | 无 | `string` | `""` | 对端通过 `--discover` 获得的公网反射地址 `host:port`（非发现模式必填） |
| `--timeout` | 无 | `duration` | `15s` | STUN 与打洞超时（标准 Go 时长格式） |
| `--local` | `-l` | `stringSlice` | `[":12345"]` | 本地监听的 TCP 转发入口地址（支持多地址与端口范围） |
| `--target` | `-T` | `string` | `""` | 本端允许对端流转发的目标地址 `host:port`（为空则拒绝来自对端的入站流） |
| `--discover` | `-d` | `bool` | `false` | 仅探测并打印本端公网反射地址后立即退出 |

---

### 4.14 `dns` — 安全 DNS 代理与缓存服务

在同一地址和端口同时监听 UDP 与 TCP DNS 查询，支持通过上游 HTTP/SOCKS5 代理或直连 TCP/UDP DNS 解析、持久化 LRU 缓存、通配符 hosts 与多规则转发。

- **复用公共组**：组 A（**注意：`--forever` 无 `-f` 短参数**，`-f` 被 `--cache-file` 占用）、组 B（不含 `--local-tls-single`/`--parent-tls-single`）、组 C（全部 19 项）。
- **核心与特有参数**：

| 长标志 | 短标志 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `--local` | `-p` | `stringSlice` | `[":53"]` | 本地同时监听 TCP 与 UDP 的 DNS 地址（支持 `:0` 共享随机端口） |
| `--parent` | `-P` | `stringArray` | `nil` | 上级代理地址（`--default proxy` 时必填）或原始 TCP DNS 上游 |
| `--parent-service-type` / `--parent-proto` | `-S` | `string` | `"http"` | 上级协议：`http`/`socks`/`dns`（兼容别名 `https`/`socks5`/`tcp`） |
| `--parent-auth` | `-A` | `string` | `""` | 上级 HTTP/SOCKS5 凭据 `user:pass`（`-S dns` 不可设置） |
| `--parent-type` | `-T` | `string` | `"tcp"` | 连接上级传输：`tcp`/`tls`/`kcp` |
| `--dns-address` / `--query` | `-q` | `stringSlice` | `["1.1.1.1:53","8.8.8.8:53","9.9.9.9:53"]` | 上游 DNS 服务器列表（最快有效应答胜出；支持 `IP`、`IP:port`、`IP#port`） |
| `--dns-ttl` | `-e` | `duration(秒)` | `5m` | 正答缓存空闲续期寿命（裸数字秒；`0` 使用首条记录 TTL，TTL 为 0 时回落 300s；DNSSEC/AD 使用固定到期） |
| `--cache-file` | `-f` | `string` | `<程序目录>/cache.dat` | 持久化缓存文件路径（每分钟及退出时保存；设为空字符串 `""` 禁用持久化） |
| `--hosts` | 无 | `string` | `""` | hosts 覆盖文件（支持通配符与 `file://`/`base64://`/`str://`，磁盘文件每 30s 热重载） |
| `--forward` / `--resolve-rules` | 无 | `string` | `""` | 域名转发规则文件（`resolve.rules` 格式，支持 `file://`/`base64://`/`str://`） |
| `--default` | 无 | `string` | `"proxy"` | 未命中转发规则时的默认模式：`proxy`/`direct`/`system` |
| `--dns-interface` | 无 | `string` | `""` | 直连 DNS 查询绑定的出口网卡 |
| `--ip-allow` / `--ip-deny` | 无 | `string` | `""` | 客户端 IP 白/黑名单（同时覆盖 TCP 与 UDP） |
| `--timeout` | `-i` | `duration(ms)` | `15s` | 单次查询与连接超时（裸数字毫秒） |
| `--encrypt-key` | 无 | `string` | `""` | 上级端兜底 AES 加密密钥 |
| `--parent-key` / `--parent-encrypt` | `-Z` | `string` | `""` | 上级端附加加密密钥 |
| `--parent-compress` / `--compress` | `-M` / `-c` | `bool` | `false` | 上级端 Snappy 压缩 |

---

### 4.15 `rhttp` — 反向 HTTP/HTTPS 代理

支持通过 TOML 配置文件（`rhttp.toml`）定义多虚拟主机、别名、路径白名单与 403 正则拦截，也支持通过命令行 `-b` 快速启动反向代理与多后端负载均衡。

- **复用公共组**：组 A、组 F（不含 `--traffic-*`、`--fast-global`、`--control-*`）。
- **核心与特有参数**：

| 长标志 | 短标志 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `--config` / `--conf` | `-c` | `string` | `""` | TOML 配置文件路径（见 [2.1 节 (12)](#12-rhttptoml--反向-httphttps-代理配置文件)） |
| `--local` | `-p` | `stringSlice` | `[":8080"]` | 本地监听地址（与 `-c` 同用且显式传入时覆盖 TOML 监听端口） |
| `--cert` | `-C` | `string` | `""` | TLS 证书路径或 `base64://`（命令行模式设置即启用 HTTPS） |
| `--key` | `-K` | `string` | `""` | TLS 私钥路径或 `base64://` |
| `--backend` | `-b` | `stringArray` | `nil` | 命令行模式后端 URL（`http://` 或 `https://`，可重复；与 `-c` 二选一） |
| `--timeout` | 无 | `duration(ms)` | `30s` | 后端拨号、TLS 握手、请求头与响应头超时（裸数字毫秒） |
| `--rewrite` | 无 | `stringArray` | `nil` | URL 路径前缀改写：`srcPrefix=dstPrefix`（可重复，首条命中生效，保留百分号编码） |
| `--ip-allow` / `--ip-deny` | 无 | `string` | `""` | 客户端来源 IP 白/黑名单 |

---

### 4.16 `tun` — TUN 虚拟网卡透明代理

基于 `sing-tun` 创建虚拟网卡，将主机 TCP 与 UDP 流量透明转发至上游 SOCKS5（支持认证与 UDP ASSOCIATE）或直接出口转发。需要 `root` 或 Linux `CAP_NET_ADMIN` 权限。

- **复用公共组**：组 A。
- **核心与特有参数**：

| 长标志 | 短标志 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `--name` | `-n` | `string` | `""` | TUN 网卡名（如 `tun0`；为空自动分配） |
| `--inet4` | `-4` | `string` | `"198.18.0.1/30"` | IPv4 地址/前缀（与 `--inet6` 至少设置一项） |
| `--inet6` | `-6` | `string` | `""` | 可选 IPv6 地址/前缀（启用时要求 `--mtu >= 1280`） |
| `--mtu` | 无 | `uint32` | `9000` | TUN MTU（范围 `68..65535`，启用 IPv6 时 `1280..65535`） |
| `--auto-route` | `-A` | `bool` | `false` | 自动安装系统策略路由与严格路由防环路（需特权） |
| `--stack` | 无 | `string` | `""` | TCP/IP 协议栈：`gvisor`/`mixed`/`system`（为空自动选择；发布构建带 `-tags=with_gvisor`） |
| `--socks5` | `-P` | `string` | `""` | 上游 SOCKS5 地址 `[socks5://][user:pass@]host:port`（兼容 `socks://`；为空则直连出口；TCP 与 UDP 均携认证） |
| `--udp-timeout` | 无 | `duration` | `60s` | UDP 会话空闲超时（标准 Go 时长） |

---

### 4.17 `agent` — 远端托管代理

连接自建 HTTP(S) JSON 控制端或集群控制器地址，周期同步并托管本机子代理进程的启停、热更新与失败自动回滚。协议契约详见 [5.4 节](#54-远端托管代理proxy-agent--c契约)。

- **复用公共组**：组 A。
- **核心与特有参数**：

| 长标志 | 短标志 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `--key` | `-k` | `string` | `""` | 必填：共享密钥（HTTP(S) 模式发送 `X-Proxy-Agent-Key`，集群模式用于 `chacha20` 流封装） |
| `--cluster` | `-c` | `string` | `""` | 必填：显式 HTTP(S) 控制端 URL（如 `https://ctrl.example.com`）或集群控制器 `host:port` |
| `--id` | `-i` | `string` | `""` | Agent 唯一标识（用于 `{AGENT_ID}` 占位符替换；配合 `--jumper` 时**必填**） |
| `--jumper` | `-u` | `string` | `""` | 控制面跳板代理（支持 `http://`/`https://`/`socks5://`/`socks5s://`/`ss://`；经认证跳板访问 `localhost` 解析为 `127.0.0.1`，IPv6 用 `[::1]`） |
| `--interval` | 无 | `duration` | `0s` | 覆盖默认轮询/同步/心跳周期（标准 Go 时长；HTTP(S) 模式默认 `5s`，集群模式默认同步 `30~60s`、心跳 `15~25s`） |

---

### 4.18 `keygen` — TLS 证书与 CA 签发工具

使用 ECDSA P-256 生成自签名 CA 证书对，或使用已有 CA 签发服务器/客户端子证书（具备 `ServerAuth` + `ClientAuth` 扩展用途）。通过原子硬链接写入（私钥 `0600`、证书 `0644`），目标文件已存在时拒绝覆盖以防误毁密钥。

- **日志参数**：仅包含 `--log`、`--debug`、`--warn`、`--nolog`（无 `--daemon`/`--forever`/`-L`）。
- **核心与特有参数**：

| 长标志 | 短标志 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `--cert` | `-C` | `string` | `"proxy"` | 输出文件前缀（生成 `<prefix>.crt` 与 `<prefix>.key`）；在 `-s -C ca -c child` 兼容写法中作为 CA 前缀 |
| `--sign` | `-s` | `bool` | `false` | 签发子证书模式（支持 `-s -C ca -c child` 或 `--sign --ca ca -C child`） |
| `--ca` | 无 | `string` | `"proxy"` | 签名 CA 前缀（仅允许与 `--sign` 同用） |
| `--child` | `-c` | `string` | `""` | 子证书文件前缀（仅允许与 `--sign` 同用；不可与 CA 同路径） |
| `--common-name` / `--cn` | `-n` | `string` | `""` | 证书 CN 及对应 SAN（IP 写入 IP SAN，域名写入 DNS SAN；为空自动生成随机 `proxy-<24hex>.invalid`） |
| `--days` | `-d` | `int` | `36500` | 证书有效期天数（必须 > 0；子证书有效期自动截断不超过 CA 有效期） |

---

### 4.19 `tools` — 网络诊断工具箱

同时支持传统 `-a <action>` 写法与现代二级子命令写法（`proxy tools port`、`proxy tools ip`、`proxy tools nattype` [别名 `nat`]、`proxy tools s5udp`）。

- **日志参数**：主命令 `tools` 与二级子命令 `s5udp` 支持 `--log`、`--debug`、`--warn`、`--nolog`。
- **完整参数表**：

| 归属命令 | 长标志 | 短标志 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- | --- | --- |
| `tools` | `--action` | `-a` | `string` | `""` | 传统动作选择：`port`（别名 `check-port`）/`ip`（别名 `outip`/`out-ip`）/`nattype`（别名 `nat`/`nat-type`）/`s5udp`（别名 `s5-udp`） |
| `tools` / `tools port` | `--host` | `-H` | `string` | `""` | 待检测 TCP 目标主机（必填） |
| `tools` / `tools port` | `--port` | `-p` | `int` | `80` | 待检测 TCP 端口（`1..65535`）；输出 `OPEN` 或 `CLOSED` |
| `tools` / `tools nattype` | `--server` | `-s` | `string` | `"stun.voipgate.com:3478"` | RFC 5780 STUN 服务器地址；检测并输出 `MAPPING`、`FILTERING` 与 `EXTERNAL` |
| `tools` / `tools s5udp` | `--s5addr` | 无 | `string` | `""` | 待测 SOCKS5 地址 `[socks5://][user:pass@]host:port`（兼容 `socks://`，必填） |
| `tools` / `tools s5udp` | `--s5dns` | 无 | `string` | `"8.8.8.8:53"` | 经 SOCKS5 UDP 发送查询的目标 DNS 服务器（省略端口自动补 `:53`） |
| `tools` / `tools s5udp` | `--s5domain` | 无 | `string` | `"www.baidu.com"` | 待查询 A 记录的测试域名 |
| `tools` 及 `port`/`nattype`/`s5udp` | `--timeout` | `-t` | `duration` | `3s` | 单次探测超时（标准 Go 时长） |
| `tools ip` | （无额外参数） | — | — | — | 通过向 `8.8.8.8:80` 建立本地 UDP 路由探测并打印默认出口本地 IP |

---

### 4.20 `update` — 安全原地版本更新

从构建时编译进二进制的公开 GitHub 仓库（`cmd.updateRepository`）或显式 `--url` 下载平台压缩包或二进制，校验 SHA-256 与目标平台可执行文件头（ELF/Mach-O/PE 架构与入口段合法性）后原子替换当前可执行文件（Windows 保留 `.proxy-backup-*` 回滚备份）。

- **日志参数**：`--log`、`--debug`、`--warn`、`--nolog`（无 `--daemon`/`--forever`）。
- **核心与特有参数**：

| 长标志 | 短标志 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `--url` | 无 | `string` | `""` | 直接下载地址（覆盖自动仓库检测；非 HTTPS 仅允许本机回环 HTTP 或配合 `--sha256`） |
| `--version` | 无 | `string` | `"latest"` | 目标 Release 标签（如 `v15.2.1`；注意此处为 `update` 自有参数，不触发版本打印） |
| `--sha256` | 无 | `string` | `""` | 预期下载文件的 64 位十六进制 SHA-256 摘要（若同时使用发布仓库则须与 Release 资产摘要一致） |
| `--force` | `-f` | `bool` | `false` | 即使当前版本与目标版本一致也强制重新下载安装 |

- **环境变量 `UPDATE_MIRROR`**：对上游 `snail007/goproxy` 默认启用 `https://mirrors.goproxyauth.com/` 镜像，其他发布仓库默认直连 GitHub；设置 `UPDATE_MIRROR=false` 强制直连 GitHub，`UPDATE_MIRROR=true` 强制启用镜像。
- **大小与安全限制**：归档上限 256 MiB，解压后二进制上限 128 MiB，拒绝 HTTPS→HTTP 降级重定向，验证 gzip 尾部 CRC，且拒绝包含多个同名 `proxy` 二进制的歧义压缩包。

---

## 5. 外部 HTTP / JSON 回调与远端托管契约

### 5.1 外部认证回调（`--auth-url`）

适用子命令：`http`、`socks`、`sps`（核对 `auth/auth.go`）。

#### 请求契约

- **HTTP 方法**：`GET`（使用 `--auth-proxy` 代理配置，单次超时固定 **3 秒**，**不跟随任何 HTTP 重定向**，防止重定向劫持认证决策）。
- **基础认证**：若 `--auth-url` 本身带有 `https://apiuser:apipass@auth.example.com/check`，凭据会自动提取为 `Authorization: Basic ...` 请求头，不暴露在 URL 中。
- **Query 参数（共 8 个，自动覆盖 URL 中同名参数）**：

| 参数名 | 类型/示例 | 说明 |
| --- | --- | --- |
| `user` | `string` | 客户端提交的用户名（匿名时为空字符串） |
| `pass` | `string` | 客户端提交的密码（匿名时为空字符串） |
| `ip` | `string` | 客户端源 IP（不含端口） |
| `client_addr` | `string` | 客户端完整远端地址 `ip:port` |
| `local_addr` | `string` | 受理连接的代理本地监听地址 `ip:port` |
| `target` | `string` | 目标地址（HTTP 普通请求为完整 URL，HTTP CONNECT/透明代理为 `host:port`，SOCKS5/SS 为空字符串） |
| `service` | `http` / `socks` | 入口服务协议类型（`sps` 下的 SS TCP/UDP 传 `socks`，HTTP/`--redir` 传 `http`） |
| `sps` | `0` / `1` | 是否来自 `sps` 子命令（`sps` 为 `1`，独立 `http`/`socks` 为 `0`） |

#### 响应状态码与动态策略响应头（共 12 个）

- **放行判定**：**仅 HTTP `204 No Content`** 表示认证通过；任何其他状态码（包括 `200`、`401`、`403`、`302`、`500`）一律判定认证失败。
- **可选策略响应头**：放行响应可在 HTTP Header 中返回如下运行时策略（每个键名同时兼容 `<name>` 与 `X-Proxy-<name>`，不区分大小写；正整数有效，非法或负值忽略为 0）：

| 响应头名 | 类型 | 作用说明 |
| --- | --- | --- |
| `userconns` | 整数 | 该用户允许的最大并发连接数 |
| `ipconns` | 整数 | 该来源 IP 允许的最大并发连接数 |
| `userrate` | 整数（B/s） | 该用户单连接单向字节速率上限 |
| `iprate` | 整数（B/s） | 该来源 IP 单连接单向字节速率上限 |
| `userTotalRate` | 整数（B/s） | 该用户所有连接共享的总速率上限 |
| `ipTotalRate` | 整数（B/s） | 该来源 IP 所有连接共享的总速率上限 |
| `portTotalRate` | 整数（B/s） | 该监听端口所有连接共享的总速率上限 |
| `userqps` | 整数 | 该用户每秒最大连接尝试数（见 [6.1 节](#61-并发连接速率与带宽限速) 序号计数规则） |
| `ipqps` | 整数 | 该来源 IP 每秒最大连接尝试数 |
| `upstream` | 字符串 | 动态指定上级代理（完整 URL，支持 `;` 分隔多上级加权列表） |
| `outgoing` | 字符串 | 无 `upstream` 时动态指定直连出口源 IP（支持单 IP、CIDR 如 `198.51.100.0/24`、范围 `a-b` 及逗号/分号/空白分隔随机池） |
| `RotationTime` | 整数（秒） | `outgoing` 随机选定出口 IP 的缓存轮换周期（缓存上限 4096 项，到期重新采样） |

#### 缓存键、过期与失效机制

- **缓存开关**：`--auth-cache` 控制成功（`204`）结果 TTL，`--auth-fail-cache` 控制拒绝或请求错误结果 TTL；两者均为 `0` 时关闭缓存。SOCKS5 `UDP ASSOCIATE` 阶段的二次认证**强制跳过缓存**以获取最新策略。
- **缓存键计算**：对 `(user, pass, srcIP, clientIP[去端口], localAddr, target, service, sps)` 逐字段长度前缀编码后取 SHA-256（支持任意二进制非 UTF-8 SOCKS 凭据，且同 IP 换临时端口可命中缓存）。
- **容量与驱逐**：最大 **65,536** 条缓存项，满载时先清理过期项再驱逐条目。
- **即时失效**：与 `--control-url` 联动时，收到断开用户/IP/连接指令会调用 `InvalidateCache(user, ip)` 立即清除对应缓存并递增 `cacheGeneration`，防止在途旧认证回包重新污染缓存。
- **多源认证组合优先级（`CompositeAuth`）**：同时配置本地认证（`-F`/`-a`）、`--ip-limit` 与 `--auth-url` 时，API 必须放行；策略字段按 **`auth-file`/`-a` → `ip.limit` → API 响应头** 依次补全（先出现的正数限额优先；匹配 `ip.limit` 的并发/限速优先于 API 下发的同项用户限额）。

---

### 5.2 流量统计回调（`--traffic-url`）与 ProxyAdmin Free v5.3 计费契约

适用子命令：`http`、`socks`、`sps`、`tcp`、`udp`（核对 `utils/traffic.go`）。

#### 上报模式对比

| 组合配置 | HTTP 方法 | 触发时机 | Payload 格式 |
| --- | --- | --- | --- |
| `--traffic-mode normal`（默认） | `GET` | 单条连接/流关闭时上报一次总字节数 | URL Query 参数 |
| `--traffic-mode fast`（无 `--fast-global`） | `GET` | 按 `--traffic-interval`（默认 `5s`）每连接独立上报增量，关闭时冲刷尾数 | URL Query 参数 |
| `--traffic-mode fast --fast-global` | `POST` | 全局批处理器按 `--traffic-interval` 聚合上报；进程退出时调用 `FlushGlobalTraffic` 冲刷剩余记录 | `Content-Type: application/json`，Body 为 JSON 对象数组 |

#### 字段全集（`GET` Query 与 `POST` JSON 对象键名一致）

| 字段名 | GET / JSON 类型 | 说明 |
| --- | --- | --- |
| `id` | `string` | 产生流量的子命令名：`http`、`socks`、`sps`、`tcp`、`udp` |
| `username` | `string` | 认证用户名（匿名或四层转发为空字符串） |
| `client_addr` | `string` | 客户端远端地址 `ip:port` |
| `server_addr` | `string` | 受理流量的代理本地监听地址（共享 UDP 端口时为收到包的 UDP 地址） |
| `target_addr` | `string` | 客户端请求的目标地址 |
| `out_local_addr` | `string` | 代理侧出站连接本地地址 |
| `out_remote_addr` | `string` | 代理侧出站连接远端地址（直连为目标地址，级联为上级地址） |
| `upstream` | `string` | 使用的上级代理地址（直连为空字符串） |
| `bytes` | `string` (GET) / `int64` (JSON) | 本次上报的双向累计或增量字节数（非负整数） |
| `sniff_domain` | `string`（条件字段） | **仅在 `sps --sniff-domain` 开启或嗅探结果非空时出现** |

#### 确认、重试与可靠性语义

- **确认码**：**仅 HTTP `204 No Content`** 视为接收成功；其他状态码记录 WARN 日志。单次请求超时 5 秒，遵循 `--auth-proxy` 与同源重定向限制。
- **`fast-global` 批处理保障**：每批最多 **4096** 条（队列积满 4096 条会立即触发冲刷）；总队列上限 **8192** 条；单批失败后将该批记录重试计数 +1（最多 **3 次**，超限或队列满时丢弃并记录 WARN），且将后续新记录排在失败重试之前避免坏批饿死正常上报；失败触发指数退避（最大 `1m`）。
- **Best-Effort 与幂等**：回调不可用时永不阻塞代理数据转发；若服务端已落库但 204 响应丢失，`fast-global` 重试可能导致重复上报，接收端应按业务规则做幂等去重。

#### ProxyAdmin Free v5.3 外部 `server` 计费契约

独立运行 `proxy server` 对接官方 ProxyAdmin Free v5.3 时，无需 `--traffic-url`，而是将面板中创建的 TCP/UDP 映射 ID 通过 `--server-id <映射ID>` 传入。`server` 在与桥接端握手注册（`role=4`）时携带 `serverID`，由面板侧完成逐映射双向字节计费（已在官方 Free v5.3 上完成真实 TCP 与 UDP 映射计费验收，详见 [README.md](../README.md#proxyadmin-流量统计)）。**注意**：此能力不等同于官方 ProxyAdmin Cluster v2.3 集群管理协议，后者明确不在支持范围内（见 [UNSUPPORTED.md](../UNSUPPORTED.md)）。

---

### 5.3 动态连接控制回调（`--control-url`）

适用子命令：`http`、`socks`、`sps`（核对 `utils/control.go`）。

#### 请求契约

- **触发条件**：按 `--control-sleep`（默认 `30s`）周期执行；若当前无任何活跃连接，则跳过本次请求。请求超时 **10 秒**，遵循 `--auth-proxy`。
- **HTTP 方法与头**：`POST`，`Content-Type: application/x-www-form-urlencoded`；开启 `--control-gzip` 时对表单主体做 gzip 压缩并添加 `Content-Encoding: gzip`。
- **表单字段**：
  - `user`：当前所有活跃连接的去重非空用户名，逗号 `,` 分隔
  - `ip`：当前所有活跃连接的去重客户端 IP，逗号 `,` 分隔
  - `conns`：JSON 数组字符串，每条活跃连接格式如下：

```json
[
  {
    "id": "a1b2c3d4e5f60708",
    "client": "192.0.2.10:54321",
    "server": "127.0.0.1:33080",
    "user": "alice"
  }
]
```

#### 响应契约与断开语义

- **合法响应**：任意 HTTP `2xx` 且响应体 ≤ **1 MiB** 的 JSON 对象：

```json
{
  "user": "alice,bob",
  "ip": "192.0.2.10",
  "conns": ["a1b2c3d4e5f60708"]
}
```

- **执行优先级**：
  1. 若 `conns` 数组非空：按连接 ID 精确匹配本轮上报的连接，**先失效对应用户（或匿名时的 IP）的认证缓存**，再取消其上下文并关闭连接（忽略 `user`/`ip` 字段）。
  2. 若 `conns` 为空：按 `user` 与 `ip` 逗号列表匹配所有当前活跃连接，先失效对应用户与 IP 的认证缓存，再取消上下文并断开所有匹配连接。

---

### 5.4 远端托管代理（`proxy agent -c`）契约

核对 `agent/agent.go`、`agent/cluster.go` 与 `cmd/agent.go`，`proxy agent` 根据 `-c`/`--cluster` 是否包含 `://` 自动选择两种运行模式。

#### 模式一：自建 HTTP(S) JSON 控制端（`-c https://ctrl.example.com[/prefix]`）

- **安全前提**：连接非回环远端地址或经过 `--jumper` 时**强制要求 `https://`**；明文 `http://` 仅允许直连本机回环。禁止 URL 含 userinfo 或 fragment。
- **通用请求头**：每次请求附带 `Content-Type: application/json`、`X-Proxy-Agent-Key: <key>`，以及配置了 `--id` 时的 `X-Proxy-Agent-ID: <id>`。单次超时 30 秒，响应上限 4 MiB，仅 `2xx` 视为成功。
- **状态快照结构（`status`，其中 `go_version` 动态上报当前二进制的 `runtime.Version()`，以下为 Go 1.26.2 构建示例）**：

```json
{
  "id": "edge-01",
  "hostname": "node-01",
  "os": "linux",
  "arch": "amd64",
  "go_version": "go1.26.2",
  "procs": {
    "http-main": "running"
  }
}
```

- **3 个 HTTP 端点契约**：
  1. **启动注册**：`POST <base>/agent/register`，Body 为 `status` JSON；注册失败则 `agent` 退出报错。
  2. **周期轮询**：按 `--interval`（默认 `5s`）执行 `POST <base>/agent/poll`，Body 为 `status` JSON，期望返回待执行动作 JSON 数组：
     ```json
     [
       {
         "id": "act-1001",
         "type": "start",
         "name": "http-main",
         "args": ["http", "-p", ":8080", "--log", "/tmp/{AGENT_ID}.log"]
       }
     ]
     ```
     - `type` 支持：`start`、`stop`、`restart`、`status`（或空字符串）。
     - `args[0]` 仅允许以下 **15 个代理服务子命令**：`http`、`socks`、`sps`、`tcp`、`udp`、`dns`、`rhttp`、`bridge`、`server`、`client`、`tbridge`、`tserver`、`tclient`、`p2p`、`tun`（显式禁止执行 `update`/`tools`/`keygen`/`agent` 等非服务命令）。
     - 参数中的 `{AGENT_ID}` 会全部替换为 `--id` 的值；即使保存的参数含 `--daemon` 或 `--forever`，子进程也会通过环境变量 `_PROXY_CHILD=1`、`_PROXY_DAEMON=1` 固定运行于前台受控状态，并通过 `_PROXY_AGENT_READY=1` 管道单字节握手确认启动就绪（超时 30 秒）。
  3. **结果回执**：每个动作执行完毕后发送 `POST <base>/agent/report`，Body 为 `{ "id": "act-1001", "ok": true, "error": "", "status": { ... } }`。

#### 模式二：集群控制器 `host:port` 接口（`-c host:port`）

> **边界提示**：本模式为开源受控控制器协议实现，**不承诺与闭源官方 ProxyAdmin Cluster v2.3 互通**，详见 [UNSUPPORTED.md](../UNSUPPORTED.md)。

- **传输安全**：内层使用 `chacha20`（口令为 `-k`）流封装；当目标不是本机回环路径时，**外层强制建立 TLS 1.2+ 认证连接**（系统根证书 + SNI 校验）；经加密认证跳板（`https://`/`socks5s://`/AEAD `ss://`）连接 `localhost` 时固定拨号跳板侧 `127.0.0.1`（IPv6 显式使用 `[::1]`）。使用 `--jumper` 时强制要求 `--id` 非空。
- **3 个端点契约**（自动附加 `?id=<agent_id>`，仅 `200 OK` 视为成功，禁止重定向，关闭 Keep-Alive，超时 1 分钟）：
  1. **注册探活**：`GET /ping?id=<id>`，返回 `{"status":"ok"}` 后标记入网成功并启动心跳协程。
  2. **全量服务对账**：`GET /service/list?id=<id>`（默认每 `30~60s` 随机抖动一次，或按 `--interval` 固定周期），返回：
     ```json
     {
       "services": [
         {
           "service_id": "svc-1",
           "args": "proxy http -p :8080",
           "update_time": "2026-12-25T10:00:00Z"
         }
       ]
     }
     ```
     - 自动剥离 `args` 开头可选的 `proxy`/`proxy.exe`/`proxy-noconsole.exe`，使用 `ParseConfigArgs` 解析并校验服务白名单。
     - 列表中消失的 `service_id` 会被停止；`update_time` 变化或进程意外退出时会先停旧启新，**若新配置启动失败且旧进程原本运行中，自动回滚拉起旧参数**并记录失败原因。
  3. **健康心跳**：`POST /node/status?id=<id>`（默认每 `15~25s` 随机抖动一次，或按 `--interval`），Body 为仅包含故障项的 JSON 映射（全部正常时发送空对象 `{}`；异常时发送 `{"svc-1": "error detail"}`），期望返回 `{"status":"ok"}`。

---

## 6. 关键性能、安全与诊断参数速查

### 6.1 并发、连接速率与带宽限速

| 参数 / 机制 | 默认值 | 生效范围 | 行为与调优要点 |
| --- | --- | --- | --- |
| `--max-conns-rate` | **`20`** | `http`/`socks`/`sps`/`tcp` | 全服务每秒接受的新连接上限（1 秒固定窗口）；**高并发与压测场景务必显式传 `--max-conns-rate 0`**（见 [postponed-tasks.md](../postponed-tasks.md)） |
| `--max-conns` | `0`（不限） | `http`/`socks`/`sps`/`tcp` | 服务级并发上限。在 `http`/`socks`/`sps` 中仅约束无独立用户/IP 额度的连接，但持有独立额度的连接仍计入总并发数；SOCKS5 `UDP ASSOCIATE` 控制连接按 1 条并发计 |
| `-r`/`--rate-limit`（别名 `-l`/`--limit`） | `"0"` | `http`/`socks`/`sps`/`tcp`/`udp` | 单连接单向字节/秒限速（客户端→目标与目标→客户端各自独立限速） |
| `--ip-rate` / `--port-rate` | `"0"` | `tcp`/`udp` | 分别按客户端 IP 与按监听端口汇总限速 |
| API `userTotalRate`/`ipTotalRate`/`portTotalRate` | `0` | `http`/`socks`/`sps` | 经 `--auth-url` 响应头下发的多连接共享总限速（优先级：用户 > IP > 端口） |
| API `userqps` / `ipqps` | `0` | `http`/`socks`/`sps` | 按秒计数的连接尝试限额；**只要限额 > 0，包含被拒请求在内的每次尝试均占用当秒序号**；匿名 TCP 连接仅检查 `ipqps` |

### 6.2 UDP 端口缓存与 Shadowsocks UDP 参数

| 参数 | 默认值 | 适用命令 | 行为与调优要点 |
| --- | --- | --- | --- |
| `--udp` | `false` | `socks`/`sps` | 开启 SOCKS5 `UDP ASSOCIATE` |
| `--udp-port` | `""` | `socks`/`sps` | 空=每会话独立 UDP 端口；`0`=单共享随机端口；`1..65535`=单共享固定端口（支持 IPv6 字面量）；共享端口通过入口 IP + 客户端地址匹配会话，歧义包安全丢弃 |
| `--udp-gc` | `2m` | `socks`/`sps` | UDP 关联空闲回收时长（同时作为 `--udp-port-cache` 空闲池 TTL） |
| `--udp-port-cache` | `false` | `socks`/`sps` | 开启级联上游 SOCKS5 UDP 关联复用池（单键上限 4、全池上限 512），显著降低高频 UDP 建连开销 |
| `--udp-key-rule` | `"src"` | `socks`/`sps` | 缓存键流粒度：`src`（按客户端地址）或 `src-local`（按客户端地址 + 代理监听地址）；SHA-256 键完整绑定上游协议、传输、TLS 证书、凭据与出口源 IP，绝不跨身份复用 |
| `--ssudp` / `--ssudp-addr` | `false` / `""` | `sps` | 开启 Shadowsocks UDP 中继；`--ssudp-addr` 可指定独立于 TCP 端口的 UDP 监听地址（支持多地址与端口范围） |

### 6.3 HTTP Header 调优与 `Proxy-Host` 行为

| 参数 | 默认值 | 适用命令 | 行为与调优要点 |
| --- | --- | --- | --- |
| `--http-header-buffer` | `4096` | `http`/`sps` | HTTP 请求头初始读缓冲大小（字节）；小于 `64` 自动回退 `4096`；完整请求头硬上限 `ProxyHeaderLimit = 1 MiB` |
| `--http-header-timeout` | `0` | `http`/`sps` | HTTP 请求头读取超时（裸数字毫秒）；`0` 时继承 `--timeout`；读完首请求头后自动解除以免影响长连接传输 |
| `--disable-proxy-host` | `false` | `http`/`sps` | 转发明文 HTTP 请求给上级 HTTP 代理时，默认自动附加 `Proxy-Host` 头，指定此标志禁用；`removeHopHeaders` 始终剥离 `Proxy-Host`，确保绝不向最终源站泄漏 |

### 6.4 `--daemon` 启动就绪握手与 `-f`/`--forever` 守护机制

- **`--daemon` 启动预校验（`utils/daemon.go`）**：
  1. 父进程派生带环境变量 `_PROXY_DAEMON=1` 与 `_PROXY_DAEMON_READY=1` 的子进程（Unix 下 `Setsid=true` 脱离控制终端），并建立 stdout 单字节就绪管道与最大 64 KiB 的 stderr 缓冲。
  2. 子进程完成全部配置校验与监听绑定后调用 `notifyDaemonReady()`，向 stdout 写入单字节 `0x01` 并分离 stderr（若配置了 `--log` 则日志继续写入文件，否则静默）。
  3. 父进程收到 `0x01` 后打印 `daemon started, pid: <pid>` 并以退出码 **`0`** 退出。
  4. 若监听冲突、参数非法或超过 **15 秒**仍未就绪，父进程终止子进程、完整回显捕获的 stderr 错误信息，并以非零退出码返回。
  5. 同时启用 `--daemon` 与 `-f`/`--forever` 时，监控进程会先等待首个业务子进程确认就绪后再向原父进程回报成功。
- **`-f`/`--forever` 自动拉起**：监控进程监听 `SIGINT`、`SIGTERM`、`SIGHUP`、`SIGQUIT` 并优雅转发关闭子进程；子进程异常退出时等待 **5 秒**后重新拉起。

### 6.5 在线诊断与性能剖析安全默认值（`utils/pprof.go`）

| 标志 | 默认值 | 安全与行为细节 |
| --- | --- | --- |
| `--debugger` | `""` | 启动独立 HTTP pprof 服务（`ReadHeaderTimeout = 10s`），同时挂载 `/proxy/.pprof/`（v15.2 兼容路径）与标准 `/debug/pprof/`，涵盖 `cmdline`、`profile`、`symbol`、`trace`、`goroutine`、`heap`、`threadcreate`、`block`、`allocs`、`mutex`。<br>**安全默认**：传纯数字端口（如 `--debugger 6060`）自动规范化为 `127.0.0.1:6060` 仅限本机回环；若显式绑定非回环地址会输出无鉴权告警日志。 |
| `--pprof` + `--debug-dir` | `false` / `""`（`.`） | 启动 CPU 采样并设置 `runtime.SetBlockProfileRate(1)`；进程优雅退出时触发一次 `runtime.GC()` 并写出 **5 份**剖析文件：`cpu.prof`、`memory.prof`、`block.prof`、`goroutine.prof`、`threadcreate.prof`。<br>**安全默认**：自动创建目录权限 `0700`；文件权限强制 `0600`；打开前执行 `Lstat` 拒绝非普通文件（防御符号链接覆盖）。 |
| `--trace` | `false` | 根持久化标志，开启 TRACE 级详细日志并自动开启 `--debug`（含毫秒时间戳与源码文件名/行号）。 |

### 6.6 核心安全边界速查表

| 安全领域 | 默认行为与防护机制 |
| --- | --- |
| TLS 传输校验 | 最低 `TLS 1.2`；默认双向验证或证书 SHA-256 Pinning；全部 12 个 TLS 子命令支持 `--ca` 自定义信任链 |
| SSH 上级校验 | 强制通过 `--ssh-host-key-sha256`、`--ssh-known-hosts` 或 `~/.ssh/known_hosts` 验证主机密钥，绝不忽略 |
| HTTPS/SOCKS5S 跳板 | 强制使用操作系统根证书与 SNI 校验跳板证书，绝不 `InsecureSkipVerify` |
| 代理防环路（`ProxyLoopGuard`） | 自动比对监听端口与本机网卡地址，并可通过 `-g`/`--local-bind-ips` 追加公网 NAT 映射地址；在直连拨号前后双重拦截回环 |
| 访问控制 Fail-Closed | `--ip-allow`/`--ip-deny`/`--only`/`--stop`/`--stop-port` 读取失败或存在非法条目时拒绝全部请求 |
| 回调请求防泄漏 | `--auth-url` 禁止重定向；`--traffic-url`/`--control-url` 仅允许同源同方法重定向（≤10 次）；日志脱敏隐藏回调 URL 中的查询凭据 |
| 商业/专有能力边界 | `--luminati`/`luminati=true` 明确返回不支持错误；不实现商业授权、Cluster v2.3 闭源管理协议及 `tou` 传输（详见 [UNSUPPORTED.md](../UNSUPPORTED.md)） |
