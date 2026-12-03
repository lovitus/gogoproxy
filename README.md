# GoProxy v15.2 兼容实现

本项目以 GoProxy v15.2 免费版和中文手册为兼容目标。命令、配置示例和参数说明见[原项目中文手册](readme-original-project-cn.md)。`--luminati` 已延期。

## SOCKS5 UDP

从发行包运行下面的命令，可以让多个 SOCKS5 会话共享一个由系统分配的 UDP 中继端口。客户端通过 `UDP ASSOCIATE` 取得中继的 IP 和端口。

```sh
./proxy socks -p 127.0.0.1:38080 --udp --udp-port 0 --bind-listen
```

省略 `--udp-port` 时，每次握手单独分配 UDP 套接字。`sps` 的 SOCKS5 入口也支持这两种方式。`--bind-listen` 使用控制连接的入口 IP 作为出口，`--bind-ip` 可以按入口端口另设出口。

共享端口能取得数据报目的地址时，中继用握手公布的入口 IP 和客户端地址共同匹配会话。同一客户端端口可以同时访问两个不同入口。若同一入口上的一个数据报可能属于多个会话，中继会丢弃该包。流量上报的 `server_addr` 记录收到该包的 UDP 地址。

## Linux TUN

`proxy tun --auto-route --stack system --socks5 127.0.0.1:1080` 将 TUN 流量转给指定的 SOCKS5 服务。省略 `--socks5` 时直接连接目标。TCP 应用可以在发送请求后用 `shutdown(SHUT_WR)` 结束上传，再继续读取目标的完整响应。

## 自定义 DNS

`proxy dns -f cache.dat` 指定持久化缓存。Linux 实测中，两个候选进程写入的 A 和 HTTPS 记录都能由 v15.2 原版读回；原版补写的记录也能在候选进程重启后命中。对非标准端口的解析器，原版在 `--forward` 中使用明确的 `IP:端口` 时可以完成这项互通测试。相同环境下只用 `-q IP#端口` 时，原版能读缓存，但未缓存的查询没有到达指定解析器。

`proxy dns --default system -p 127.0.0.1:5353` 在同一地址和端口接受 UDP 和 TCP 查询。使用 `-p 127.0.0.1:0` 时，两种传输共享系统分配的端口。TCP 客户端可以复用连接。两种入口使用相同的 `--ip-allow`、`--ip-deny`、hosts、转发规则和缓存。启动时需要两个协议的端口都可用。

HTTP、SOCKS5 和 SPS 直连 TCP 目标时，向 `--dns-address` 并行查询 A 和 AAAA。一族查询超时，只要另一族已返回与出口匹配的地址，代理就用这个地址拨号。若查询失败、应答只有 CNAME，或返回的地址都与指定出口的地址族不符，代理会把原域名和端口交给系统拨号。因此系统 DNS 也可能收到该域名。使用指定解析器返回的 IP 拨号失败时，连接错误直接返回。`--dns-ttl` 控制指定解析器的缓存。

独立的 `http` 服务收到 HTTP/1 CONNECT 时，如果首次查询只有 CNAME，系统也查不到原域名，会在同一请求内再查一次。第二次查到地址并连上目标后才返回 200。两次结果都相同时，客户端收到 EOF。相同的持续失败在 v15.2 免费版的 SOCKS5 和 SPS HTTP 入口表现不同：原版先返回连接成功，随后复位连接。本项目在这两个入口分别返回 SOCKS5 错误码 4 和 HTTP 502。

同一域名的缓存过期后，多个连接可能同时刷新。一个刷新收到空答，另一个刷新取得有效地址时，本项目保留有效地址供当前和后续连接使用。

`--dns-interface` 需要同时指定 `--dns-address`。Linux 会尝试把查询套接字绑定到指定网卡。绑定失败时，仍按系统路由访问配置的解析器。macOS 使用系统路由。HTTP 和 SOCKS5 的智能路由会在首次登记目标时保存探测地址，后续 TCP 探测直接连接这个地址。

配置多个上级时，`http` 的普通 TCP 心跳通过系统 DNS 解析上级地址。`socks` 和 `sps` 的普通心跳使用 `--dns-address` 指定的解析器，查询失败或没有可用地址会使该轮探测失败。这些心跳直接连接上级。业务请求仍使用配置的跳板、出口和解析器。显式使用 QUIC 的上级通过 QUIC 探测。

`http`、`socks` 和 `sps` 启动时会校验 `--geosite` 文件中的全部规则。遇到非法正则表达式会停止启动，并报告文件名和行号。

## 认证 API 的每秒连接数

`userqps` 和 `ipqps` 分别按用户名和来源 IP 计数。请求进入对应的限额检查时，只要该限额大于零，就会占用当秒的一个序号，包括因这项限额而被拒的请求。假设同一 IP 在一秒内发起三条新连接，API 依次返回 `ipqps=1`、`1`、`2`，则只有第一条通过。第三条的序号已经是 3。下一秒重新计数。匿名 TCP 连接只检查 `ipqps`。

## 并发连接数

中文手册同时描述免费版和商业版。v15.2 免费版的 `http` 命令没有注册 `--auth-file`、`--ip-limit`、`--auth-url` 和 `--max-conns`。本项目按手册提供这四个选项。

`http`、`socks` 和 `sps` 先认证，再依次查找用户文件、IP 文件、API `userconns`、API `ipconns` 中适用于这条连接的正数额度。都没有时才使用 `--max-conns`。例如全局上限为 2、用户文件给某用户 3 个名额时，该用户可保持 3 条连接。这些连接仍计入服务总数。其他没有独立额度的用户，要等服务中的连接数降到 2 以下才能建立新连接。`--max-conns-rate` 单独控制每秒接受的新连接数。

`socks` 和 `sps` 将已建立的 SOCKS5 `UDP ASSOCIATE` 按一条 TCP 控制连接计数。即使建立时 API 没有给出身份额度，之后为同一用户或 IP 下发 `userconns` 或 `ipconns` 时，也会计入仍然存活的关联。控制连接结束即释放名额。手册未规定这项追溯行为，本实现沿用 TCP 隧道的规则。

## 上级和跳板

`proxy http` 使用 `-P` 设置上级时需要显式指定 `-T`。例如 `./proxy http -p 127.0.0.1:38080 -T tcp -P 127.0.0.1:38081`。HTTP 的 `--jumper` 接受 `-T tcp`、`tls`、`ws` 和 `wss`，单独配置跳板时也需要指定类型。

`sps` 配置 `--jumper` 时，会在监听前逐个检查 `-P` 的实际传输类型。以 HTTP 上级为例，`httptcps://127.0.0.1:38081` 选择 TCPS，启动时会拒绝这个跳板组合。URL 加上 `?parent-type=tcp` 就会改用普通 TCP，可以连接接受普通 TCP 的上级。只写地址和端口时沿用 `-T`。

`--lb-onlyha` 会继续使用能建立连接的上级。目标经上级返回拒绝时，后续请求仍使用该上级。连接上级本身失败后，下一次请求优先选健康节点。如果所有备用节点都还没有通过探活，则按配置顺序尝试下一个上级。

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

## P2P 混用

Linux 单目标 TCP 实测中，保持 bridge 在线，本项目的 server 配原版 client、原版 server 配本项目的 client 都能通过中转收到回包。暂停 bridge 做直连验证时，这两种组合都在 UDP 打洞后卡在第一条加密数据流。给混用的两端传相同的 `--kcp-key` 也未能建立直连。三端都用原版或都用本项目时，默认配置下的直连均通过。

本项目的 server 连接 v15.2 原版 client 时，复用的数据流按领取顺序分配。假设目标 A 已收到请求但仍未回包，此时 server 无法从原版协议确认 A 是否已领取这条流。如果目标 B 也有请求，使用自动 `server-id` 的多路由配置可能会为 B 另做一次发现。

在 Linux 回环互通测试中，server 和 client 都用本项目时，bridge 用本项目或 v15.2 原版均可。预热后封住发现端口，两个静默 TCP 目标各自收到了正确回包，关闭其中一条流后另一条仍可用，UDP 也收到了回包。两种组合封口后的新发现请求数均为零。全原版及另外三种被测组合在预热时超时，它们在封口后的行为仍待验证。

`tserver` 与 `tclient` 的点对点 TCP 转发使用独立的 KCP 连接。目标写完响应并正常关闭时，发送端会在配置的超时内等待最后一批数据得到 KCP 确认，以便丢包后重传。

## ProxyAdmin 流量统计

独立运行 `proxy server` 对接 ProxyAdmin 时，把面板中对应映射的 ID 传给 `--server-id`。在 ProxyAdmin Free v5.3 的 Linux 安装包测试中，两条预置的 TCP 映射轮流传输数据。使用原版 server 和本项目 server 测得的两个映射增量分别为 82,886 和 146,478 字节，传输期间另一条映射的计数保持不变。

## 程序更新

托管构建把发布仓库写入程序。`proxy update` 在已安装最新版时跳过下载，`proxy update -f` 强制重装。更新使用发布记录中的平台文件名和 SHA-256。对于上游 v15.2 免费版的 Linux ARM64，缺少通用包名时使用 `proxy-linux-arm64-v8.tar.gz`。其他发布仓库使用自己的平台包。`UPDATE_MIRROR=false` 可指定直接从 GitHub 下载。
