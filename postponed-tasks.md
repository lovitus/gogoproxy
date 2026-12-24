# 延期任务清单（Postponed Tasks）

本文档记录本项目对照 GoProxy v15.2 参考实现与中文手册审计后，明确**不实现/延期**的商业及专有特性，以及**暂缓处理**的低优先级非商业增强与边角差异。关于明确排除的支持边界与安全策略，请同时阅读 [不支持范围与验收边界](UNSUPPORTED.md)。

---

## A. 未实现/延期的商业及专有特性

以下项目涉及闭源商业产品协议、授权体系或供应商专有封装，均不在当前支持承诺内（详见 [UNSUPPORTED.md](UNSUPPORTED.md)）：

| 项目 | 现状与原因 | 当前边界 / 替代方案 |
| --- | --- | --- |
| `goproxy` 商业版许可证激活、机器绑定、授权续期与授权失败处理 | 不实现闭源商业二进制的授权服务协议、机器指纹与授权端点交互。 | 本项目为开源可自建实现，核心通用代理功能不依赖商业授权。 |
| 商业安装包、商业发布资产与商业更新通道 | `proxy update` 仅支持公开配置的发布仓库、平台资产与 SHA-256 校验，不处理商业发布通道。 | 使用公开 GitHub Release 或自定义 `--url` + `--sha256` 更新源。 |
| `proxyadmin` 商业版 / VIP 版 / 集群版（Cluster）专有管理与计费协议 | 官方商业/VIP/Cluster 面板的私有 API、会话协议、加密封装、节点注册、心跳编排、授权与计费协议没有公开可验证契约。 | `proxy agent` 仅支持自建 HTTP(S) JSON 控制器；ProxyAdmin Free v5.3 已验证的外部 `server --server-id` 计费范围见 [README.md](README.md#proxyadmin-流量统计)。 |
| Luminati / Bright Data 专有供应商上级模式（`--luminati` / `luminati=true`） | 明确延期。`sps` 对 `--luminati` 与上级 URL 中的 `luminati=true`、`http` 与 `socks` 对上级 URL 中的 `luminati=true` 均明确返回 unsupported 错误（`http`/`socks` 不注册 `--luminati` 参数），不静默降级为普通 HTTP CONNECT。 | 普通 HTTP CONNECT、SOCKS5 或 Shadowsocks 上级按各自标准协议配置使用。 |
| 原版专有 `tou`（TCP-over-UDP）传输协议 | `bridge`/`server`/`client` 的 `tou` 传输及 `--tou-method`/`--tou-password` 属于供应商专有封装，暂不复刻。 | 使用标准 `kcp` 传输，或使用 `tls`/`tcp`/`ws`/`wss`/`tcps`。 |
| 原版混用 P2P 专有加密流、无确认匿名流单次发现及 `tserver`/`tbridge`/`tclient` 专有多连接隧道互通 | 涉及原版未公开内部协议与时序依赖，继续保留在 `scope=vendor` 诊断范围中，不作为支持门禁。 | P2P 与多连接隧道两端/三端均使用本项目；需与原版混用时仅依赖已验证的中转或 `supported` 矩阵覆盖的组合。 |

---

## B. 非商业增强项完成状态与保留的向后兼容契约

此前对照 v15.2 CLI 与行为审计列出的 **10 组非商业增强项已全部实现并纳入单元/E2E 验收**：

1. **根命令持久化调试参数与全局参数行为**：已在根命令 `PersistentFlags` 注册 `--trace`、`--pprof`、`--debugger`（同时暴露 `/proxy/.pprof/` 与 `/debug/pprof/`）与 `--debug-dir`（退出时写出 `cpu.prof`、`memory.prof`、`block.prof`、`goroutine.prof`、`threadcreate.prof`）；支持在子命令前传入全局长参数（如 `proxy --nolog http ...`）及在子命令后传入 `--version`（如 `proxy http --version`）；`tools`/`keygen`/`update` 已补齐日志参数。
2. **细粒度调优与历史兼容参数**：已实现 `http`/`sps` 的 `--http-header-buffer`、`--http-header-timeout`、`--disable-proxy-host`（默认向上级 HTTP 代理发送 `Proxy-Host`，禁用后不发送且不泄漏至源站）；`socks`/`sps` 的 `--udp-port-cache`、`--udp-key-rule`（`src`/`src-local`）及 `sps --ssudp-addr`；`http`/`tcp`/`udp` 的 `-I`/`--check-parent-interval`（`0` 禁用主动健康检查）；全系 LB 命令（含 `rhttp`）的 `--lb-method=batch`；`tools -a s5udp` / `tools s5udp`（`--s5addr`、`--s5dns`、`--s5domain`）。
3. **无冲突短参数补齐**：已为 `bridge`/`server`/`client` 的 `--timeout` 补齐 `-i`，为 `udp`/`tserver`/`tclient` 的 `--timeout` 补齐 `-t`，为 `tcp` 的 WebSocket 加密参数补齐 `-a`/`-d`/`-A`。
4. **隧道 UDP `--c` 压缩**：已为 `tunnel`（`server`/`client`）的桥接 UDP 与 P2P UDP 数据流启用 Snappy `--c` 压缩（`tunnel2` 仍保持传输层 `--c` 语义）。
5. **`tun` 认证上级与多子命令 `--forever`**：`tun --socks5` 已支持 `user:pass@host:port` 与 `socks5://user:pass@host:port` 认证上级（TCP 与 UDP 均已支持）；`tun`、`agent`、`p2p` 已补齐 `-f`/`--forever`。
6. **SSH 主机密钥命令行配置**：`http`/`socks`/`sps` 已暴露 `--ssh-known-hosts` 与 `--ssh-host-key-sha256`，同时保持默认严格校验主机密钥不跳过验证。
7. **`socks`/`sps` IPv6 固定 `--udp-port` 监听绑定**：固定 `--udp-port` 模式已正确支持纯 IPv6 字面量监听地址（如 `[::1]`）及双栈回退。
8. **带协议 scheme 的 `-P` 自动推断传输层**：`http -P` 在全部上级均带显式 scheme（如 `http://`、`https://`、`httpws://`）时可省略 `-T` 默认回落为 `tcp`，无 scheme 的裸 `host:port` 仍按既有契约要求显式指定 `-T`。
9. **`--daemon` 启动预校验**：后台化父进程等待子进程完成配置校验并成功监听就绪后再打印 `daemon started, pid: <pid>` 并以退出码 `0` 退出；若监听或配置失败则回显错误并以非零退出码返回。
10. **数据面零拷贝与缓冲池优化**：为 `ReaderConn`、`upstreamConn`、`countedConn` 补齐 `ReadFrom`/`WriteTo`（保留 Linux `splice(2)` 零拷贝能力），并对 TCP 复制与 UDP 收发路径引入 `sync.Pool` 复用缓冲，配套新增 `acceptance/perf_cli_e2e.py` 与 v15.2 原版进行 9 场景端到端性能对照验收。

### 刻意保留的向后兼容与安全契约

以下 5 项差异为项目刻意固定的向后兼容或标准安全边界，不视为待办缺陷：

| 契约项 | 当前行为 | 保留原因 |
| --- | --- | --- |
| `tcp` 的 `-D` / `-e` 短参数 | `-D` 保持为 `--daemon`，`-e` 保持为 `--encrypt-key`；上级 WS 密码使用 `--parent-ws-password`，超时使用 `--timeout`（`-a`/`-d`/`-A` 已与 v15.2 对齐）。 | 由 `cmd/tcp_shorthand_e2e_test.go` 固定，避免破坏既有 `tcp -D` 与 `tcp -e` 调用习惯。 |
| `tbridge` 的 `-t` 短参数 | `-t` 保持为 `--local-type`，超时使用 `--timeout`（`tserver`/`tclient`/`udp` 已支持 `-t` 作为 `--timeout`）。 | 由 `cmd/proxy_alias_e2e_test.go` 固定，避免破坏 `tbridge -t tcp` 等明文/多传输调用。 |
| `--max-conns-rate=20` 默认值 | `http`/`socks`/`sps`/`tcp` 默认 `--max-conns-rate=20`（v15.2 为 `0`）。 | 由 `cmd/compat_test.go` 固定作为默认防突发保护；高吞吐或压测场景显式传 `--max-conns-rate 0`。 |
| `--bind-listen` 内网/回环 IP 超集行为 | 入口为内网或回环 IP 时继续沿用入口 IP 绑定出口，而非强制跳过内网地址。 | 保持容器、NAT 内网与 Linux 命名空间出口绑定验收的向后兼容。 |
| `socks -T ssh` 仅支持 TCP | `-T ssh` 上级仅转发 TCP `CONNECT`，不转发 SOCKS5 UDP。 | 标准 SSH 协议（RFC 4254 `direct-tcpip`）仅定义 TCP 通道，不包含原生 UDP 隧道规范。 |
