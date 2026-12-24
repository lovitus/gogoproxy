# GoProxy 开源版全维性能基准与对照报告（Benchmarks）

本报告记录本开源 GoProxy v15.2 兼容实现（候选版 `L`，`v15.2.1-rc12`）与官方 `snail007/goproxy` `v15.2` 免费版（基线 `U`）在 GitHub Actions 离线隔离容器、Linux 私有网络命名空间与本地 OpenSSH 回环环境下的 **24 维全量端到端性能与稳定性实测数据**。

> **相关文档导航**
> - 项目总览、兼容性记录与发布核对：[README.md](../README.md)
> - 全部 19 子命令与 10 种传输协议完整参数手册：[CONFIGURATION.md](./CONFIGURATION.md)
> - 15 章生产场景实战指南：[SCENARIOS.md](./SCENARIOS.md)
> - 不支持范围与验收边界：[UNSUPPORTED.md](../UNSUPPORTED.md)
> - 延期任务清单与向后兼容契约：[postponed-tasks.md](../postponed-tasks.md)

> **数据权威性声明**：本报告中的**所有吞吐（MB/s）、速率（RPS / PPS / QPS）、p95/中位/平均延迟（ms）、L/U 倍率、文件描述符增量（FD Delta）与 SHA-256 摘要均 100% 原样取自下方溯源表中的 GitHub Actions CI 实测产物**，不做任何估算、外推或人工修约。所有 4 项基准运行（`perf`、`redir`、`tun`、`ssh`）均验证**完全相同的 `v15.2.1-rc12` 候选二进制文件**。

---

## 目录

1. [测试环境与二进制溯源（Provenance）](#1-测试环境与二进制溯源provenance)
2. [测试方法学、完整性校验与质量门禁](#2-测试方法学完整性校验与质量门禁)
3. [24 维功能与传输基准全景总表](#3-24-维功能与传输基准全景总表)
4. [分组实测详情（A–F 全部子项）](#4-分组实测详情af-全部子项)
   - [A. 核心代理与端口转发（维度 1–6、10）](#a-核心代理与端口转发维度-1610)
   - [B. 10 种传输协议与流压缩/加密（维度 11–13、22）](#b-10-种传输协议与流压缩加密维度-111322)
   - [C. 内网穿透与 P2P 断桥真直连（维度 7–8、14–16）](#c-内网穿透与-p2p-断桥真直连维度-781416)
   - [D. Linux 透明代理：`tun` 与 `redir`（维度 23–24）](#d-linux-透明代理tun-与-redir维度-2324)
   - [E. DNS、反向代理、负载均衡、跳板与安全治理（维度 9、17–20）](#e-dns反向代理负载均衡跳板与安全治理维度-91720)
   - [F. CLI 诊断与证书签发工具延迟（维度 21）](#f-cli-诊断与证书签发工具延迟维度-21)
5. [关键性能与稳定性优化剖析](#5-关键性能与稳定性优化剖析)
6. [CI 与本地隔离容器复现方式](#6-ci-与本地隔离容器复现方式)

---

## 1. 测试环境与二进制溯源（Provenance）

### 1.1 运行环境与隔离边界

| 测试套件 | GitHub Actions Runner | 隔离与执行环境 | 被测工作流 / 脚本 |
| --- | --- | --- | --- |
| **`perf`（21 场景核心矩阵）** | `ubuntu-24.04`（Linux `amd64`） | 离线隔离回环容器：`docker run --pull=never --platform linux/amd64 --init --network none --cap-drop ALL --security-opt no-new-privileges --user 65534:65534 --read-only --tmpfs /tmp:rw,nosuid,nodev,size=256m,mode=1777 --pids-limit 256`，仅加载 Python 3.12 标准库镜像（无外部网络、无特权能力） | `Proxy CLI interop v15.2`（`family=perf`）<br>`acceptance/perf_cli_e2e.py` |
| **`redir`（iptables `REDIRECT`）** | `ubuntu-24.04`（Linux `amd64`） | 同上非特权离线容器（`tmpfs=128m`）；宿主机通过 `nsenter --net` 仅向该一次性容器命名空间写入回环 `iptables -t nat -A OUTPUT -o lo -s 127.0.0.2/32 -d 127.0.0.3/32 -p tcp --dport 18152 -j REDIRECT --to-ports 28152`，代理与测试进程仍以 `65534:65534` 无特权运行 | `Proxy CLI interop v15.2`（`family=redir`）<br>`acceptance/tunnel_cli_e2e.py` |
| **`tun`（Linux TUN 虚拟网卡）** | `ubuntu-24.04`（Linux `amd64`） | Linux 私有命名空间：`unshare --net --mount --pid --fork --kill-child --mount-proc`，构建隔离 `veth` 对端命名空间与 TUN 设备（`gp-test`），验证 `system` / `mixed` / `gvisor` 路由接管、吞吐与退出回滚 | `Proxy CLI interop v15.2`（`family=tun`）<br>`acceptance/tun_cli_e2e.py` |
| **`ssh`（OpenSSH `-T ssh`）** | `ubuntu-latest`（Linux `amd64`，`build linux-amd64` 作业） | 宿主机本地回环 `127.0.0.1` 启动独立 `sshd` 实例（Ed25519 主机密钥 + 口令加密客户端私钥，启用 `StrictModes` 与严格 `known_hosts` 主机指纹校验） | `build.yml`（`build linux-amd64`）<br>`acceptance/ssh_cli_e2e.py` |
| **全量功能互操作参考（611/611）** | `ubuntu-24.04`（Linux `amd64`）+ `ubuntu-24.04-arm` + `macos-15` + `windows-2025` | `family=all` 覆盖 15 个功能/互通家族（`transport`/`jumper`/`forward`/`dns`/`rhttp`/`sps`/`lifecycle`/`callbacks`/`cluster`/`panel`/`redir`/`tun`/`p2p`/`mux`/`multi`/`update`）与跨平台原生验收 | `Proxy CLI interop v15.2`（`family=all`, `scope=supported`） |

### 1.2 固定容器运行时与二进制 SHA-256 溯源

全部 4 项基准运行（`51752325659`、`51754191889`、`51752959170`、`51752967058`）均使用**同一份构建产物 `v15.2.1-rc12`** 与**同一份官方 `v15.2` 免费版二进制**进行对照：

| 资产角色 | 标识 / 版本 | SHA-256 校验和 |
| --- | --- | --- |
| **官方基线 `U` 归档** | `snail007/goproxy` `v15.2` Free `proxy-linux-amd64.tar.gz` | `212dbae3b69fd0153d072e34e9a936384f8c25ccafecd8331e58cb3ea6235555` |
| **官方基线 `U` 二进制** | `proxy`（Linux `amd64`） | `56fbaeb7b87c5c1edfd34def168a58c0235e7fb84aba00feee6120b6ec67707e` |
| **候选版本 `L` 二进制** | `lovitus/gogoproxy` `v15.2.1-rc12`（`build_run_id=51752325659`） | `a9ab232a4b89e1a56c3086cd9e2d482a458fe2e5fe9563e8ce44b2e736449c02` |
| **候选版本 `L` 发行归档** | `proxy-linux-amd64.tar.gz`（`candidate_commit=9b0d048ca3d51bf74a6f8d4a0c5ef3c0691a6e15`） | `468c5c7a95cc324d6a4dc9a1ed92c7262711760f38996d6d744e595b8e3247b9` |
| **候选版本 `L` CI Artifact ZIP** | `artifact_id=17835812267` | `1c1a944605b6f618678453fb7d13c97fb432c0f429f596ab43fdb9d2970538f2` |
| **离线容器基础镜像** | Python 3.12 slim bookworm（Linux `amd64`） | `docker.io/library/python@sha256:1475c4f5b6bcb7d35e57661d6f5d7429ec4041275633c15f2b49350ac898276d` |

### 1.3 CI 运行记录与压测脚本摘要清单

| 运行用途 | Workflow & Run ID | 结果摘要 | 验收代码提交 (`commit`) | 候选构建提交 (`candidate_commit`) | 关键压测 / 验收脚本 SHA-256 |
| --- | --- | --- | --- | --- | --- |
| **核心 21 场景性能矩阵 (`perf`)** | `Proxy CLI interop v15.2`<br>Run [`51754191889`](https://github.com/lovitus/gogoproxy/actions/runs/51754191889) (`attempt=1`) | **21/21 PASS**<br>总耗时 `83.5s` | `759d037287dcfc308f4ec72a14afd133cb091ba1` | `9b0d048ca3d51bf74a6f8d4a0c5ef3c0691a6e15` (`v15.2.1-rc12`) | `perf_cli_e2e.py`: `792db09d5c56f7d71c4629159bb90001062ca919919aeded38640cd0114bba0a`<br>`tunnel_cli_e2e.py`: `b7806bc6ac070aa2d1504aa7d944cdec794488995b7431342c520dc8d8115b3a` |
| **Linux 透明代理 (`redir`)** | `Proxy CLI interop v15.2`<br>Run [`51752959170`](https://github.com/lovitus/gogoproxy/actions/runs/51752959170) (`attempt=1`) | **PASS**<br>`supported-matrix` | `9b0d048ca3d51bf74a6f8d4a0c5ef3c0691a6e15` | `9b0d048ca3d51bf74a6f8d4a0c5ef3c0691a6e15` (`v15.2.1-rc12`) | `tunnel_cli_e2e.py`: `b7806bc6ac070aa2d1504aa7d944cdec794488995b7431342c520dc8d8115b3a`<br>`package_cli_e2e.py`: `b954c064e4940a4f9ff7d19170c77f4e890cedca7b66d5138b9fca59abec93c4` |
| **Linux 虚拟网卡 (`tun`)** | `Proxy CLI interop v15.2`<br>Run [`51752967058`](https://github.com/lovitus/gogoproxy/actions/runs/51752967058) (`attempt=1`) | **PASS**<br>`selected-matrix` | `9b0d048ca3d51bf74a6f8d4a0c5ef3c0691a6e15` | `9b0d048ca3d51bf74a6f8d4a0c5ef3c0691a6e15` (`v15.2.1-rc12`) | `tun_cli_e2e.py`: `6c1692974f86c15ad164f77db84794b82d5dc97928c908b10a89a125eba14b6d`<br>`update_cli_e2e.py`: `c09b347f002345e5d3aaab428513253e1c31b99cd706d46c443e22c5b657c6b4` |
| **构建打包与 OpenSSH 基准 (`ssh`)** | `build.yml`<br>Run [`51752325659`](https://github.com/lovitus/gogoproxy/actions/runs/51752325659) | **7/7 Jobs PASS**<br>`ssh.http` & `ssh.socks` PASS | `9b0d048ca3d51bf74a6f8d4a0c5ef3c0691a6e15` | `9b0d048ca3d51bf74a6f8d4a0c5ef3c0691a6e15` (`v15.2.1-rc12`) | Go `1.26.2` (`-tags=with_gvisor -trimpath -ldflags="-s -w"`)；`ssh_cli_e2e.py` 与 `package_cli_e2e.py` 随构建实测 |
| **611/611 全量功能互操作参考** | `Proxy CLI interop v15.2`<br>Run [`51722544894`](https://github.com/lovitus/gogoproxy/actions/runs/51722544894) (`attempt=1`, `family=all`) | **611 PASS / 0 FAIL**<br>`scope=supported` | `a6b03be77a7675e5cc9e02d6c6363bf4af644b94` | `a6b03be77a7675e5cc9e02d6c6363bf4af644b94` (`v15.2.1-rc11`, `build_run=51721978665`) | 候选二进制 `73f58d5ba16743b63170b993abf2e4133eff178bdc795db2662069547cb885a7`<br>候选归档 `b6782b798f33515aaa86b3adf51b8d102e054ee852c10f217b25f4194e8f72b2`<br>`tunnel_cli_e2e.py`: `493d36c646ab2af8c10842711f0d077a2a0ce2f95a42d6d8d58f62a2058a5b49`<br>ProxyAdmin Free `v5.3` 二进制 `5b14afe201c0d21f47eac0f9786f6a84c42066a2d6889fe3f43edd128a53eee7` |

---

## 2. 测试方法学、完整性校验与质量门禁

1. **交错双轮采样（有限抑制慢离群值）**
   - `acceptance/perf_cli_e2e.py` 对全部 `U` vs `L` 对照场景采用**预热（Warmup）+ 2 轮 `U`/`L` 交替采样，取 2 轮较高值（`best-of-2`）**，作为一种轻量的慢离群值过滤启发式（用于降低共享虚拟机偶发抢占拖慢单次采样的影响；它并非完全消除共享 Runner 方差，仍可能受单次有利调度窗口偏置影响，后续如需更高统计置信度可增加重复采样并取中位数）。
   - CLI 一次性工具延迟测试（`keygen`、`tools -a s5udp`、`tools -a port`）执行 **3 轮交替调用**，同时记录中位数（`med`）与平均值（`avg`）。
   - 由于本项目出于防突发保护将 `http`/`socks`/`sps`/`tcp` 的 `--max-conns-rate` 默认设为 `20`（v15.2 原版为 `0`），高吞吐/高并发场景对两端统一传入 `--max-conns-rate 0` 确保公平对照。
2. **100% 端到端数据完整性校验（拒绝“空跑/伪吞吐”）**
   - **TCP 流场景**：客户端发送预生成的 1 MiB 不可压缩加密随机块（`secrets.token_bytes(1024*1024)`）拼接流，源站逐字节计算 **SHA-256** 并回传 32 字节摘要，客户端严格比对摘要一致后才计入吞吐。
   - **UDP 场景**：每个报文包含 4 字节递增序号 + 随机负载，校验回包序号、完整字节负载以及来源/目标地址。
   - **DNS 场景**：校验每个 DNS 应答的事务 ID（Transaction ID）与预期 A 记录 IP 一致。
   - **HTTP / RHTTP / LB / Auth 场景**：每个请求携带独立随机 `X-Bench-Nonce` 请求头并要求源站原样回显，杜绝代理/服务端错误缓存或串包；`--auth-url --auth-cache 60` 额外先以 1 次串行请求预热缓存，随后在预热 + 2 轮 200 并发请求下强制校验回调命中次数处于上界 **`1 <= authcalls <= 4`**（本次 Run `51754191889` 实测仅命中 **`1` 次，`authcalls=1`**）。
   - **OpenSSH 场景**：除 8 MiB 随机流 SHA-256 校验与 `--traffic-url` 精确字节/出站端口计费外，另设篡改 `known_hosts` 负向用例验证严格主机密钥校验（`changed-host-key-rejected`），确保 0 字节到达源站。
3. **P2P 断桥真直连证明标准（`SIGSTOP` + `WSTOPPED`）**
   - 仅收到回包无法排除悄悄回退桥接中转。`perf.p2p-direct-throughput`（`ptcp://`）与 `perf.p2p-direct-udp-rps`（`pudp://`）均在握手预热后向 Bridge 进程发送 **`SIGSTOP`**，并通过 `os.waitid(P_PID, bridge.pid, WSTOPPED | WEXITED | WNOWAIT)` 确认 Bridge 已进入内核级冻结态（`CLD_STOPPED`），在 Bridge 完全无法收发任何字节的情况下完成全部 16 MiB TCP 流或 200 个 UDP 报文往返及校验。
4. **性能比较、资源稳定性与限速精度门禁**
   - **比较门禁**：所有 `U` 基线正常的对照场景强制要求 **`L/U >= 0.75x`**（本次实测范围 `0.88x` ~ `8.58x`，100% 通过）；`L` 独有或 `U` 基线失败场景按场景类型施加绝对下限（明文 TCP `10.00 MB/s`、加密/P2P `5.00 MB/s`、KCP `2.00 MB/s`、RPS/PPS `50.0`）。
   - **驻留进程 FD 增量门禁**：每项场景负载结束后排空 `0.35s`，采集被测驻留进程的 `/proc/<pid>/fd` 增量（相对预热前基线），默认上限 `<= 48`（含常驻 UDP 关联/流空闲缓存的 `socks5-udp-cached-rps` 与 `multi-tunnel.udp` 上限 `<= 80`）。该门禁直接捕获了**原版 `U` 在 `sps` Shadowsocks UDP 场景的严重文件描述符泄漏（`+419` FD）**，而候选 `L` 稳定保持 **`+0` FD**。
   - **令牌桶限速稳态精度校验**：`socks -l 4M` 先经代理发送 `4 MiB` primer 数据排空 1 秒令牌桶初始突发容量，经源站 nonce 屏障同步后再计时发送 `8 MiB` 随机流并校验 SHA-256，实测稳态速率精确达到 **`4.00 MB/s`（耗时 `2.00s`）**，完美命中目标值 `4.00 MB/s`（门禁 `[2.0, 5.5] MB/s`）。
5. **透明归因原则（严格区分三类基线状态）**
   - **原版运行失败（`BASELINE_FAIL`，运行时故障）**：原版 `U` 接受命令行参数并成功启动，但在实际数据面压测中失败——具体为 `perf.mux-tls-throughput`（`trial-connectionreseterror`）与 `perf.multi-tunnel.tls-tcp`（`truncated-stream`）。候选 `L` 均完整传输且高吞吐通过。
   - **原版免费版 `v15.2` 未开放的商业参数（`BASELINE_FAIL: *-exited-before-ready`）**：`http --lb-method`（`roundrobin`/`leastconn`/`leasttime`/`hash`/`weight`）、`socks --jumper`、`http -a` / `--only` / `--ip-allow` 在原版免费版中属于商业锁参数，启动即退出；在本开源项目中**全部免费内置**并完成高并发实测。
   - **本开源项目独有/现代扩展能力（仅测 `L`）**：`quic`、`h2`、`h2c`、`http --lb-method batch`、`mux-udp --c` 压缩、`multi-tunnel` 明文 `-t tcp` 与 UDP、`p2p` 真直连（`ptcp://`、`pudp://`）、`--auth-url --auth-cache 60`、`socks -l 4M`、`tools -a port`、`ssh`（严格主机密钥校验）、Linux `tun`（`mixed`/`gvisor`）与 Linux `redir`。

---

## 3. 24 维功能与传输基准全景总表

下表汇总全部 **24 个基准维度**（`perf_cli_e2e.py` 全部 21 项场景 + `ssh` + `tun` + `redir`）的代表性实测指标与来源 Run；每个场景的全部子项与精确 FD 增量详见[第 4 节](#4-分组实测详情af-全部子项)。

| # | 基准维度 | 来源 Run | 核心工作负载 | 官方 `v15.2` (`U`) | 本项目 (`L`) | `L / U` 倍率 / 说明 | 判定 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | **HTTP CONNECT 吞吐** | `51754191889` | 4×8 MiB = 32 MiB TCP | `754.81 MB/s` | `715.71 MB/s` | `0.95x`（FD `+0`） | PASS |
| 2 | **HTTP 正向代理 RPS** | `51754191889` | 300 GET / 12 并发 | `4828.6 RPS` (p95 `2.98ms`) | `4716.5 RPS` (p95 `2.92ms`) | `0.98x`（p95 更低） | PASS |
| 3 | **SOCKS5 TCP 吞吐** | `51754191889` | 4×8 MiB = 32 MiB TCP | `697.94 MB/s` | `718.38 MB/s` | **`1.03x`**（FD `+0`） | PASS |
| 4 | **SOCKS5 UDP 缓存加速** | `51754191889` | 300 UDP 报文（2 跳级联） | `19174.2 PPS` (p95 `0.27ms`) | `16908.7 PPS` (p95 `0.34ms`) | `0.88x`；相对非缓存 **`2.78x`** | PASS |
| 5 | **SPS Shadowsocks GCM** | `51754191889` | 16 MiB TCP / 200 UDP | `602.49 MB/s` / `8653.5 PPS` | `702.79 MB/s` / `11021.0 PPS` | **`1.17x`** / **`1.27x`**；UDP FD `L +0` vs `U +419` | PASS |
| 6 | **TCP / UDP 端口转发** | `51754191889` | 32 MiB TCP / 300 UDP | `720.97 MB/s` / `28618.1 PPS` | `695.96 MB/s` / `29672.2 PPS` | `0.97x` / **`1.04x`** | PASS |
| 7 | **多路复用 TLS 隧道** | `51754191889` | `bridge/server/client` 16 MiB | `BASELINE_FAIL` (连接重置) | **`546.29 MB/s`** | 原版并发流重置失败，候选稳定通过 | PASS |
| 8 | **P2P TCP 断桥直连** | `51754191889` | `ptcp://` 16 MiB (`SIGSTOP`) | —（仅测 LLL） | **`86.17 MB/s`** | Bridge 冻结下真直连（下限 `5.00 MB/s`） | PASS |
| 9 | **反向 HTTP 代理 (`rhttp`)** | `51754191889` | 300 请求 / 12 并发 | `4486.1 RPS` (p95 `3.05ms`) | `4562.7 RPS` (p95 `3.20ms`) | **`1.02x`**（FD `+0`） | PASS |
| 10 | **SPS 协议互转** | `51754191889` | HTTP↔SOCKS / SOCKS→SS (16 MiB) | `669.64` / `671.97` / `534.00 MB/s` | `654.14` / `650.54` / `678.22 MB/s` | `0.98x` / `0.97x` / **`1.27x`** | PASS |
| 11 | **流传输协议 (`tls`/`tcps`/`ws`/`wss`)** | `51754191889` | 2 跳 HTTP，各 16 MiB | `433.13` / `320.89` / `287.09` / `249.21 MB/s` | `589.42` / `539.48` / `535.36` / `362.50 MB/s` | **`1.36x` / `1.68x` / `1.86x` / `1.45x`** | PASS |
| 12 | **复用与 UDP 传输 (`kcp`/`quic`/`h2`/`h2c`)** | `51754191889` | 2 跳 HTTP，各 8 MiB | KCP `14.94 MB/s`（其余 L 独有） | KCP `128.09` / QUIC `330.52` / H2 `499.03` / H2C `596.24 MB/s` | KCP **`8.58x`**；现代协议全线零 FD 增量 | PASS |
| 13 | **流压缩与流加密 (`-m`/`-z`)** | `51754191889` | Snappy / AES / 组合，各 16 MiB | `352.42` / `259.40` / `255.85 MB/s` | `654.90` / `495.51` / `488.37 MB/s` | **`1.86x` / `1.91x` / `1.91x`** | PASS |
| 14 | **多路复用 UDP 隧道 (`plain` / `--c`)** | `51754191889` | `bridge/server/client` 200 UDP | Plain `389.5 PPS` (p95 `0.56ms`) | Plain `3141.2 PPS` / `--c` `3036.4 PPS` | Plain **`8.06x`**（p95 `0.31ms`） | PASS |
| 15 | **多连接隧道 (`tbridge`/`tserver`/`tclient`)** | `51754191889` | TLS TCP 16 MiB / 明文 TCP / UDP | TLS `BASELINE_FAIL` (截断流) | TLS `417.15` / 明文 `675.95 MB/s` / UDP `10991.7 PPS` | 原版 TLS 截断失败，候选全通过 | PASS |
| 16 | **P2P UDP 断桥直连** | `51754191889` | `pudp://` 200 UDP (`SIGSTOP`) | —（仅测 LLL） | **`14635.3 PPS`** (p95 `0.40ms`) | Bridge 冻结下真直连（下限 `50.0 PPS`） | PASS |
| 17 | **DNS 代理 (`udp` / `tcp` / `fwd+hosts`)** | `51754191889` | 300 缓存 / 200 TCP / 200 转发 | `31542.5` / `6035.1` / `19748.7 QPS` | `38558.1` / `6505.9` / `25476.6 QPS` | **`1.22x` / `1.08x` / `1.29x`**（p95 全面更低） | PASS |
| 18 | **负载均衡（6 种 HTTP LB + `rhttp batch`）** | `51754191889` | 双后端 200 请求 | HTTP LB 原版免费版未开放；`rhttp batch` `3240.0 RPS` | HTTP 6 算法 `3116.8–3758.8 RPS`；`rhttp batch` `3052.8 RPS` | `rhttp batch` `0.94x`；HTTP 6 算法免费全内置 | PASS |
| 19 | **多跳跳板链 (`--jumper`)** | `51754191889` | HTTP & SOCKS5 跳板，各 16 MiB | HTTP `457.19 MB/s`；SOCKS 免费版未开放 | HTTP `684.56 MB/s`；SOCKS `676.58 MB/s` | HTTP **`1.50x`**；SOCKS 免费内置 | PASS |
| 20 | **认证、ACL 与令牌桶限速** | `51754191889` | Basic+ACL / `--auth-url` / `-l 4M` | Basic+ACL 免费版未开放 | `4377.3 RPS` / `4220.2 RPS` (`1` 次回调) / **`4.00 MB/s`** (`2.00s`) | 缓存回调 `authcalls=1`；限速零误差 | PASS |
| 21 | **CLI 工具延迟 (`keygen`/`s5udp`/`port`)** | `51754191889` | 3 轮冷启动中位耗时 | `keygen` `189.8ms` / `s5udp` `75.3ms` | `keygen` **`4.6ms`** / `s5udp` **`4.4ms`** / `port` **`3.2ms`** | 启动与执行快 **17x–41x** | PASS |
| 22 | **OpenSSH 隧道 (`-T ssh`)** | `51752325659` | 8 MiB 随机流 + Ed25519 校验 | —（严格主机指纹校验） | `http` **`280.29 MB/s`** / `socks` **`299.76 MB/s`** | 各 `0.03s` + 变更主机密钥正确拒绝 | PASS |
| 23 | **Linux TUN 虚拟网卡 (`tun`)** | `51752967058` | `mixed` & `gvisor` 8 MiB TCP / 100 UDP | —（仅测 L） | `mixed` `642.25 MB/s` / `10459.0 PPS`；`gvisor` `738.28 MB/s` / `10469.2 PPS` | 两种协议栈 UDP p95 均为 **`0.12ms`** | PASS |
| 24 | **Linux iptables `REDIRECT` (`redir`)** | `51752959170` | `SO_ORIGINAL_DST` 8 MiB TCP | —（仅测 L） | `sps --redir` **`342.62 MB/s`** (`0.02s`)；`http` **`240.05 MB/s`** (`0.03s`) | 非特权隔离命名空间原始目标校验通过 | PASS |

---

## 4. 分组实测详情（A–F 全部子项）

### A. 核心代理与端口转发（维度 1–6、10）

覆盖日常最核心的正向代理（HTTP/SOCKS5）、全能协议转换（`sps`）、Shadowsocks AEAD（`aes-256-gcm` / `chacha20-ietf-poly1305`）与 L4 TCP/UDP 转发（来源：Run `51754191889`）。

| 场景阶段 (`stage`) | 工作负载与配置 | 官方 `U` 指标 | 本项目 `L` 指标 | `L / U` 倍率 | FD Delta (`U` / `L`) | 判定 |
| --- | --- | --- | --- | --- | --- | --- |
| `perf.http-connect-throughput` | HTTP CONNECT 隧道，4 并发 × 8 MiB = 32 MiB | `754.81 MB/s` | `715.71 MB/s` | `0.95x` | `+0` / `+0` | PASS |
| `perf.http-forward-rps` | HTTP 明文正向 GET，300 请求 / 12 并发 | `4828.6 RPS` (p95 `2.98 ms`) | `4716.5 RPS` (p95 `2.92 ms`) | `0.98x` | `+0` / `+0` | PASS |
| `perf.socks5-tcp-throughput` | SOCKS5 TCP CONNECT，4 并发 × 8 MiB = 32 MiB | `697.94 MB/s` | `718.38 MB/s` | **`1.03x`** | `+0` / `+0` | PASS |
| `perf.socks5-udp-cached-rps` | 2 跳级联 SOCKS5 UDP（`--udp-port-cache`），300 报文 | `19174.2 PPS` (p95 `0.27 ms`) | `16908.7 PPS` (p95 `0.34 ms`) | `0.88x` | `+72` / `+60` | PASS |
| `perf.socks5-udp-cached-rps.cache-gain` | `L` 开启 `--udp-port-cache` vs 关闭缓存对照 | 非缓存 `L`: `6091.5 PPS` (p95 `0.95 ms`) | 缓存 `L`: `16908.7 PPS` (p95 `0.34 ms`) | **`2.78x`**（缓存加速） | — | PASS |
| `perf.sps-ss-gcm.tcp` | 2 跳 SPS Shadowsocks `aes-256-gcm` TCP，16 MiB | `602.49 MB/s` | `702.79 MB/s` | **`1.17x`** | `+0` / `+0` | PASS |
| `perf.sps-ss-gcm.udp` | SPS Shadowsocks `aes-256-gcm` `--ssudp`，200 报文 | `8653.5 PPS` (p95 `0.63 ms`) | `11021.0 PPS` (p95 `0.50 ms`) | **`1.27x`** | **`+419`** / **`+0`** | PASS |
| `perf.tcp-udp-forward.tcp` | `proxy tcp` 端口转发，4 并发 × 8 MiB = 32 MiB | `720.97 MB/s` | `695.96 MB/s` | `0.97x` | `+0` / `+0` | PASS |
| `perf.tcp-udp-forward.udp` | `proxy udp` 端口转发，300 UDP 报文 | `28618.1 PPS` (p95 `0.17 ms`) | `29672.2 PPS` (p95 `0.16 ms`) | **`1.04x`** | `+12` / `+12` | PASS |
| `perf.sps-protocol-convert.http-to-socks` | `sps` HTTP 入口 → SOCKS5 上级，4×4 MiB = 16 MiB | `669.64 MB/s` | `654.14 MB/s` | `0.98x` | `+0` / `+0` | PASS |
| `perf.sps-protocol-convert.socks-to-http` | `sps` SOCKS5 入口 → HTTP 上级，4×4 MiB = 16 MiB | `671.97 MB/s` | `650.54 MB/s` | `0.97x` | `+0` / `+0` | PASS |
| `perf.sps-protocol-convert.socks-to-ss` | `sps` SOCKS5 入口 → SS (`chacha20-ietf-poly1305`)，16 MiB | `534.00 MB/s` | `678.22 MB/s` | **`1.27x`** | `+0` / `+0` | PASS |

> [!IMPORTANT]
> **Shadowsocks UDP 稳定性关键发现**：在 `perf.sps-ss-gcm.udp` 中，仅完成 200 个 UDP 报文加解密转发并等待 `0.35s` 排空后，原版 `U` 进程即残留 **`+419` 个未关闭文件描述符**；而候选 `L` 不仅吞吐高出 **`1.27x`**（`11021.0` vs `8653.5 PPS`）、p95 延迟更低（`0.50 ms` vs `0.63 ms`），且 FD 增量严格为 **`+0`**。

---

### B. 10 种传输协议与流压缩/加密（维度 11–13、22）

覆盖本项目全部 10 种传输协议中的加密/复用/隧道协议（`tls` mTLS、`tcps`、`ws`、`wss`、`kcp`、`quic`、`h2`、`h2c`、`ssh`，以及已包含于 A 组的 `tcp`）与流级压缩/加密开关（`-m`/`-M` Snappy、`-z`/`-Z` AES 及其组合）。来源：Run `51754191889`（维度 11–13）与 Run `51752325659`（维度 22 `ssh`）。

| 场景阶段 (`stage`) | 工作负载与配置 | 官方 `U` 指标 | 本项目 `L` 指标 | `L / U` 倍率 / 下限 | FD Delta (`U` / `L`) | 判定 |
| --- | --- | --- | --- | --- | --- | --- |
| `perf.transports-stream.tls` | 2 跳 HTTP `tls`（双向 mTLS），4×4 MiB = 16 MiB | `433.13 MB/s` | `589.42 MB/s` | **`1.36x`** | `+0` / `+0` | PASS |
| `perf.transports-stream.tcps` | 2 跳 HTTP `tcps`（`aes-192-cfb`），16 MiB | `320.89 MB/s` | `539.48 MB/s` | **`1.68x`** | `+0` / `+0` | PASS |
| `perf.transports-stream.ws` | 2 跳 HTTP `ws`，16 MiB | `287.09 MB/s` | `535.36 MB/s` | **`1.86x`** | `+0` / `+0` | PASS |
| `perf.transports-stream.wss` | 2 跳 HTTP `wss`（双向 mTLS），16 MiB | `249.21 MB/s` | `362.50 MB/s` | **`1.45x`** | `+0` / `+0` | PASS |
| `perf.transports-mux-udp.kcp` | 2 跳 HTTP `kcp`（UDP+KCP+smux），4×2 MiB = 8 MiB | `14.94 MB/s` | **`128.09 MB/s`** | **`8.58x`** | `+7` / `+1` | PASS |
| `perf.transports-mux-udp.quic` | 2 跳 HTTP `quic`（TLS 1.3，L 扩展），8 MiB | —（L 扩展） | **`330.52 MB/s`** | 下限 `5.00 MB/s` | — / `+0` | PASS |
| `perf.transports-mux-udp.h2` | 2 跳 HTTP `h2`（TLS+ALPN `h2`，L 扩展），8 MiB | —（L 扩展） | **`499.03 MB/s`** | 下限 `5.00 MB/s` | — / `+0` | PASS |
| `perf.transports-mux-udp.h2c` | 2 跳 HTTP `h2c`（明文 HTTP/2，L 扩展），8 MiB | —（L 扩展） | **`596.24 MB/s`** | 下限 `10.00 MB/s` | — / `+0` | PASS |
| `perf.stream-compress-encrypt.snappy` | 2 跳 HTTP TCP + Snappy 压缩（`-m`/`-M`），16 MiB | `352.42 MB/s` | `654.90 MB/s` | **`1.86x`** | `+0` / `+0` | PASS |
| `perf.stream-compress-encrypt.aes` | 2 跳 HTTP TCP + AES 流加密（`-z`/`-Z`），16 MiB | `259.40 MB/s` | `495.51 MB/s` | **`1.91x`** | `+0` / `+0` | PASS |
| `perf.stream-compress-encrypt.combined` | 2 跳 HTTP TCP + Snappy + AES 组合，16 MiB | `255.85 MB/s` | `488.37 MB/s` | **`1.91x`** | `+0` / `+0` | PASS |
| `ssh.http-throughput.L` | `proxy http -T ssh` 经本地 OpenSSH，8 MiB + 流量计费 | —（L 严格校验） | **`280.29 MB/s`** (`8 MiB`, `0.03s`) | `trusted-eof-and-accounting` | — | PASS |
| `ssh.socks-throughput.L` | `proxy socks -T ssh` 经本地 OpenSSH，8 MiB + 流量计费 | —（L 严格校验） | **`299.76 MB/s`** (`8 MiB`, `0.03s`) | `trusted-eof-and-accounting` | — | PASS |
| `ssh.http`（安全负向门禁） | 篡改 `known_hosts` 主机公钥 | — | 返回 `502`，源站接收 `0` 字节 | `changed-host-key-rejected` | — | PASS |

---

### C. 内网穿透与 P2P 断桥真直连（维度 7–8、14–16）

覆盖多路复用内网穿透（`bridge`/`server`/`client`）、多连接内网穿透（`tbridge`/`tserver`/`tclient`）以及在 Bridge 进程被 `SIGSTOP` 内核冻结后验证的真 P2P 直连（`ptcp://` 与 `pudp://`）。来源：Run `51754191889`。

| 场景阶段 (`stage`) | 工作负载与配置 | 官方 `U` 指标 | 本项目 `L` 指标 | `L / U` 倍率 / 说明 | FD Delta (`U` / `L`) | 判定 |
| --- | --- | --- | --- | --- | --- | --- |
| `perf.mux-tls-throughput` | `bridge`/`server`/`client` TLS，4×4 MiB = 16 MiB | `BASELINE_FAIL` (`trial-connectionreseterror`) | **`546.29 MB/s`** | 原版并发流发生连接重置；候选零错误通过 | `+8` / `+20` | PASS |
| `perf.mux-udp-rps.plain` | `bridge`/`server`/`client` 明文 TCP 承载 UDP，200 报文 | `389.5 PPS` (p95 `0.56 ms`) | **`3141.2 PPS`** (p95 `0.31 ms`) | **`8.06x`**（p95 延迟降低 44.6%） | `+28` / `+32` | PASS |
| `perf.mux-udp-rps.compressed` | `bridge`/`server`/`client` 启用 `--c` Snappy 压缩 UDP，200 报文 | —（L 扩展） | **`3036.4 PPS`** (`3036.39pps`, p95 `0.36 ms`) | 下限 `50.0 PPS`（开启压缩仍达明文 96.7%） | — / `+32` | PASS |
| `perf.multi-tunnel.tls-tcp` | `tbridge`/`tserver`/`tclient` 默认 TLS，16 MiB | `BASELINE_FAIL` (`truncated-stream`) | **`417.15 MB/s`** | 原版发生截断流；候选稳定通过且零 FD 残留 | `+8` / **`+0`** | PASS |
| `perf.multi-tunnel.plain-tcp` | `tbridge`/`tserver`/`tclient` `-t tcp`/`-T tcp`（L 扩展），16 MiB | —（L 扩展） | **`675.95 MB/s`** | 下限 `10.00 MB/s` | — / **`+0`** | PASS |
| `perf.multi-tunnel.udp` | `tbridge`/`tserver`/`tclient` UDP 穿透，200 报文 | —（仅测 LLL） | **`10991.7 PPS`** (`10991.72pps`, p95 `0.51 ms`) | 下限 `50.0 PPS` | — / `+60` | PASS |
| `perf.p2p-direct-throughput` | `ptcp://` P2P 直连（**`SIGSTOP` 冻结 Bridge**），4×4 MiB = 16 MiB | —（仅测 LLL） | **`86.17 MB/s`** | 真直连（下限 `5.00 MB/s`） | — / `+20` | PASS |
| `perf.p2p-direct-udp-rps` | `pudp://` P2P UDP 直连（**`SIGSTOP` 冻结 Bridge**），200 报文 | —（仅测 LLL） | **`14635.3 PPS`** (p95 `0.40 ms`) | 真直连（下限 `50.0 PPS`） | — / `+14` | PASS |

---

### D. Linux 透明代理：`tun` 与 `redir`（维度 23–24）

在 Linux 私有网络命名空间中实测三层 TUN 虚拟网卡透明代理（`proxy tun`）与四层内核 netfilter `REDIRECT`（`SO_ORIGINAL_DST`）。来源：Run `51752967058`（`tun`）与 Run `51752959170`（`redir`）。

| 场景阶段 (`stage`) | 来源 Run | 模式与工作负载 | 本项目 `L` 实测指标 | 附加功能校验项 | 判定 |
| --- | --- | --- | --- | --- | --- |
| `tun.mixed-tcp-throughput.L` | `51752967058` | `proxy tun --stack mixed` TCP，8 MiB 随机流 SHA-256 | **`642.25 MB/s`** (`8 MiB`, `0.01s`) | `tun.mixed.direct`、`tun.mixed.socks` 全通过 | PASS |
| `tun.mixed-udp-rps.L` | `51752967058` | `proxy tun --stack mixed` UDP，100 报文逐包校验 | **`10459.0 PPS`** (p95 **`0.12 ms`**, `100pkts`) | 退出后策略路由自动回滚 | PASS |
| `tun.gvisor-tcp-throughput.L` | `51752967058` | `proxy tun --stack gvisor` TCP，8 MiB 随机流 SHA-256 | **`738.28 MB/s`** (`8 MiB`, `0.01s`) | `tun.gvisor.direct`、`tun.gvisor.socks`、`tun.gvisor.socks-auth-url` 全通过 | PASS |
| `tun.gvisor-udp-rps.L` | `51752967058` | `proxy tun --stack gvisor` UDP，100 报文逐包校验 | **`10469.2 PPS`** (p95 **`0.12 ms`**, `100pkts`) | 同时通过 `tun.system.direct`、`tun.system.socks`、`tun.system.socks-auth` | PASS |
| `redir.sps-throughput.L` | `51752959170` | `proxy sps --redir`（`SO_ORIGINAL_DST`），8 MiB 随机流 | **`342.62 MB/s`** (`8 MiB`, `0.02s`) | `kernel-destination-and-origin-reply` | PASS |
| `redir.http-throughput.L` | `51752959170` | `proxy http` 承接 iptables `REDIRECT`，8 MiB 随机流 | **`240.05 MB/s`** (`8 MiB`, `0.03s`) | `kernel-destination-and-origin-reply` | PASS |

---

### E. DNS、反向代理、负载均衡、跳板与安全治理（维度 9、17–20）

覆盖同端口 TCP+UDP DNS 代理、`rhttp` 反向代理、6 种 HTTP 负载均衡算法与 `rhttp batch` 并发竞速、HTTP/SOCKS5 多跳跳板、Basic+ACL 组合规则、`--auth-url --auth-cache` 外部鉴权缓存与 `socks -l 4M` 精准限速。来源：Run `51754191889`。

| 场景阶段 (`stage`) | 工作负载与配置 | 官方 `U` 指标 | 本项目 `L` 指标 | `L / U` 倍率 / 归因 | FD Delta (`U` / `L`) | 判定 |
| --- | --- | --- | --- | --- | --- | --- |
| `perf.rhttp-rps` | `rhttp` TOML 反向代理，300 请求 / 12 并发 | `4486.1 RPS` (p95 `3.05 ms`) | `4562.7 RPS` (p95 `3.20 ms`) | **`1.02x`** | `+0` / `+0` | PASS |
| `perf.dns-qps.udp-cached` | `proxy dns` UDP 缓存命中，300 查询 | `31542.5 QPS` (p95 `0.46 ms`) | **`38558.1 QPS`** (p95 **`0.23 ms`**) | **`1.22x`**（p95 减半） | `+0` / `+0` | PASS |
| `perf.dns-qps.tcp` | `proxy dns` TCP 连接复用查询，200 查询 | `6035.1 QPS` (p95 `1.63 ms`) | **`6505.9 QPS`** (p95 **`1.33 ms`**) | **`1.08x`** | `+0` / `+0` | PASS |
| `perf.dns-qps.udp-forward-hosts` | `proxy dns` 转发规则 + `--hosts` 混合，200 查询 | `19748.7 QPS` (p95 `0.62 ms`) | **`25476.6 QPS`** (p95 **`0.45 ms`**) | **`1.29x`** | `+0` / `+0` | PASS |
| `perf.lb-methods-rps.http-roundrobin` | `http --lb-method roundrobin`（双上级） | `BASELINE_FAIL` (免费版未开放参数) | `3409.1 RPS` (`3409.06rps`, p95 `3.03 ms`) | 本项目免费内置 | — / `+0` | PASS |
| `perf.lb-methods-rps.http-leastconn` | `http --lb-method leastconn`（双上级） | `BASELINE_FAIL` (免费版未开放参数) | `3488.2 RPS` (`3488.19rps`, p95 `2.82 ms`) | 本项目免费内置 | — / `+0` | PASS |
| `perf.lb-methods-rps.http-leasttime` | `http --lb-method leasttime`（双上级） | `BASELINE_FAIL` (免费版未开放参数) | `3609.2 RPS` (`3609.17rps`, p95 `2.67 ms`) | 本项目免费内置 | — / `+0` | PASS |
| `perf.lb-methods-rps.http-hash` | `http --lb-method hash`（双上级） | `BASELINE_FAIL` (免费版未开放参数) | **`3758.8 RPS`** (`3758.76rps`, p95 `2.50 ms`) | 本项目免费内置 | — / `+0` | PASS |
| `perf.lb-methods-rps.http-weight` | `http --lb-method weight`（加权双上级） | `BASELINE_FAIL` (免费版未开放参数) | `3438.3 RPS` (`3438.32rps`, p95 `2.95 ms`) | 本项目免费内置 | — / `+0` | PASS |
| `perf.lb-methods-rps.http-batch` | `http --lb-method batch`（并发竞速探活，L 扩展） | —（L 扩展） | `3116.8 RPS` (`3116.78rps`, p95 `3.19 ms`) | 下限 `50.0 RPS` | — / `+0` | PASS |
| `perf.lb-methods-rps.rhttp-batch` | `rhttp --lb-method batch`（双后端并发竞速） | `3240.0 RPS` (p95 `2.90 ms`) | `3052.8 RPS` (p95 **`2.89 ms`**) | `0.94x`（p95 持平略优） | `+0` / `+0` | PASS |
| `perf.jumper-chain.http` | `http --jumper http://` 三跳级联，16 MiB | `457.19 MB/s` | **`684.56 MB/s`** | **`1.50x`** | `+0` / `+0` | PASS |
| `perf.jumper-chain.socks` | `socks --jumper socks5://` 三跳级联，16 MiB | `BASELINE_FAIL` (免费版未开放参数) | **`676.58 MB/s`** | 本项目免费内置 | — / `+0` | PASS |
| `perf.auth-acl-ratelimit.basic-acl` | `http -a` + `--only` + `--ip-allow`，200 请求 | `BASELINE_FAIL` (免费版未开放参数) | **`4377.3 RPS`** (`4377.25rps`, p95 `2.01 ms`) | 本项目免费内置 + 未认证 `407` 校验 | — / `+0` | PASS |
| `perf.auth-acl-ratelimit.auth-url-cached` | `http --auth-url` + `--auth-cache 60`，200 请求 | —（免费版无此参数） | **`4220.2 RPS`** (p95 `2.43 ms`, 实测 **`authcalls=1`**) | 下限 `50.0 RPS`；门禁允许 `1 <= authcalls <= 4`，本次实测仅触发 `1` 次真实回调 | — / `+0` | PASS |
| `perf.auth-acl-ratelimit.socks-ratelimit` | `socks -l 4M`（4 MiB 排空突发桶 + 8 MiB 稳态） | —（L 精度验证） | **`4.00 MB/s`**（`8 MiB` 耗时 **`2.00s`**） | 目标 `4.00 MB/s`，门禁 `[2.0, 5.5] MB/s` | — / `+0` | PASS |

---

### F. CLI 诊断与证书签发工具延迟（维度 21）

测试短生命周期运维子命令的冷启动 + 业务执行端到端延迟（3 轮交替运行，来源：Run `51754191889`）。

| 场景阶段 (`stage`) | 测试命令 | 官方 `U` 耗时（中位 / 平均） | 本项目 `L` 耗时（中位 / 平均） | 提速 / 稳定性 | 判定 |
| --- | --- | --- | --- | --- | --- |
| `perf.tools-keygen.keygen` | `proxy keygen -C <prefix>` | `189.8 ms` / `182.9 ms` | **`4.6 ms`** / **`4.5 ms`** | 快约 **`41.3x`** | PASS |
| `perf.tools-keygen.s5udp` | `proxy tools -a s5udp --s5addr ... --s5dns ... --s5domain ...` | `75.3 ms` / `75.3 ms` | **`4.4 ms`** / **`4.4 ms`** | 快约 **`17.1x`**（驻留 SOCKS5 FD `+0`） | PASS |
| `perf.tools-keygen.port` | `proxy tools -a port -H 127.0.0.1 -p <port> -t 2s` | —（L 扩展） | **`3.2 ms`** / **`3.5 ms`** | 毫秒级探测，输出 `OPEN` | PASS |

---

## 5. 关键性能与稳定性优化剖析

本开源实现并非简单拼装标准库，而是在数据面零拷贝、内存池复用、UDP 会话缓存、传输协议参数调优与文件描述符生命周期治理五个层面做了针对性工程设计：

1. **保留 Linux `splice(2)` 零拷贝通路与 32 KiB 复制缓冲池**
   - 在代理链路中，为了保留协议握手预读字节、附加源站/上级元数据或追踪负载均衡活跃连接数，连接常被封装为 `utils.ReaderConn`（`utils/readerconn.go`）、`utils.upstreamConn`（`utils/connmeta.go`）或 `lb.countedConn`（`lb/lb.go`）。
   - 如果封装类型不显式透传 `io.ReaderFrom` / `io.WriterTo`，Go 的 `io.Copy` 会退化为用户态读-写循环，丧失 Linux 内核 `splice(2)` 零拷贝。本项目为三者均补齐了 `ReadFrom`（`ReaderConn` 同时实现 `WriteTo` 排空握手预读缓冲后再交由底层 `ReadFrom` 接管），并统一实现 `CloseWrite` 保持 TCP 半关闭语义。
   - 对于加密/压缩等无法走 `splice(2)` 的链路，`utils.copyPooled`（`utils/misc.go`）通过 32 KiB `sync.Pool`（`copyBufPool`）复用传输缓冲，避免海量短连接下的堆分配与 GC 抖动。这也是明文转发与 2 跳加密/压缩链路（`tls` `1.36x`、`tcps` `1.68x`、`ws` `1.86x`、`snappy` `1.86x`、`aes` `1.91x`、`combined` `1.91x`）全面强劲的根因。

2. **64 KiB（`65535` B）UDP 缓冲池、关联缓存与字面量 IP 直连套接字复用**
   - `services/socks5/service.go` 与 `services/sps/service.go` 均引入 `udpDirectBufPool`（`sync.Pool` 复用 `65535` 字节最大 UDP 报文缓冲），消除每报文一次 64 KiB 堆分配。
   - 级联上级 SOCKS5 UDP 时，开启 `--udp-port-cache` 通过 `socksudp` 关联缓存复用已握手的 `UDP ASSOCIATE` 控制通道与中继映射；对无跳板且目标为字面量 IP 的直连 UDP 流量，`services/socks5` 的 `directUDPCache` 为每个关联缓存最多 8 个已连接目标套接字，跳过重复 `socket()`/`connect()`/`close()` 系统调用。实测将 2 跳 SOCKS5 UDP 吞吐从 `6091.5 PPS`（p95 `0.95 ms`）推升至 **`16908.7 PPS`（p95 `0.34 ms`，`2.78x` 加速）**。

3. **KCP（`8.58x`）与多路复用 UDP（`8.06x`）的高吞吐架构**
   - **KCP 传输（`transport/kcp.go`）**：启用流模式 `SetStreamMode(true)`、默认 `fast` 调优预设（`interval=30, resend=2, nc=1`）、`1024×1024` 收发窗口、`4 MiB` 套接字收发缓冲，并在传输层维护 `KCPSessionPool`（`smux` 多路复用会话池）避免每次请求重新冷启动 KCP 会话，使 2 跳 KCP 吞吐达到 **`128.09 MB/s`**（原版 `14.94 MB/s`，**`8.58x`**），FD 增量仅 `+1`（原版 `+7`）。
   - **多路复用 UDP 隧道（`services/tunnel/udp.go`）**：按客户端源地址（`flows[source]`）复用持久化多路复用数据流通道（空闲超时 2 分钟），避免每报文新建/销毁流头与对端 UDP 套接字，使明文 Mux-UDP 达到 **`3141.2 PPS`（原版 `389.5 PPS`，`8.06x`）**、p95 延迟从 `0.56 ms` 降至 `0.31 ms`；开启 `--c` Snappy 压缩后仍维持 **`3036.4 PPS`**（性能损耗仅 3.3%）。

4. **Shadowsocks UDP 零 FD 泄漏与并发槽位隔离**
   - `services/sps/service.go` 的 `serveSSUDP` 使用有界并发槽位 `ssUDPSlots`（默认 256 槽位）防止报文洪泛耗尽协程与文件描述符，并在 `exchangeUDPDirect` 中严格绑定 `defer out.Close()` 与 `context.AfterFunc` 超时取消回收。
   - 在 `perf.sps-ss-gcm.udp` 压测中彻底杜绝了原版 `U` 的 **`+419` FD 泄漏**，保持 **`+0` FD 增量**的同时实现 `1.27x` 吞吐领先。

5. **纯 Go 静态单二进制与 ECDSA P-256 带来毫秒级 CLI 工具延迟**
   - `cmd/keygen_crypto.go` 使用 Go 标准库 `crypto/ecdsa`（`elliptic.P256()`）生成自签名 CA 与子证书，既满足现代 TLS 安全性，又避开了 RSA 大素数搜索或外部 `openssl` 子进程调用开销，使 `proxy keygen` 冷启动+生成证书中位耗时仅 **`4.6 ms`**（原版 `189.8 ms`，快约 **`41.3x`**）。
   - 极简初始化路径同样让 `tools -a s5udp` 仅需 **`4.4 ms`**（原版 `75.3 ms`，快约 **`17.1x`**），`tools -a port` 仅需 **`3.2 ms`**，非常适合频繁探活的自动化运维脚本与容器健康检查探针。

6. **现代传输与透明代理用户态栈表现**
   - 基于 Go 1.26 标准库与 `with_gvisor` 构建，`quic`（`330.52 MB/s`）、`h2`（`499.03 MB/s`）、`h2c`（`596.24 MB/s`）均达到数百 MB/s 且零 FD 泄漏；Linux `tun` 的 `gvisor` 用户态协议栈在私有命名空间实现 **`738.28 MB/s`** TCP 吞吐与 **`10469.2 PPS`**（p95 `0.12 ms`）UDP 转发，`mixed` 协议栈达 **`642.25 MB/s`** TCP 与 **`10459.0 PPS`** UDP。

---

## 6. CI 与本地隔离容器复现方式

### 6.1 通过 GitHub Actions 一键复现

在仓库 Actions 页面选择 **`Proxy CLI interop v15.2`**（`.github/workflows/tunnel-v152-interop.yml`）点击 `Run workflow`：

| 复现目标 | `family` | `scope` | `candidate_source` | `build_run_id` / `release_tag` |
| --- | --- | --- | --- | --- |
| 复现 21 场景核心性能矩阵 | `perf` | `supported` | `build` / `release` / `source` | 使用 `build` 时填构建 Run ID 与 `candidate_version`（如 `51752325659` / `v15.2.1-rc12`） |
| 复现 Linux `REDIRECT` 透明代理基准 | `redir` | `supported` | 同上 | 同上 |
| 复现 Linux `TUN` 透明代理基准 | `tun` | `supported` | 同上 | 同上 |
| 复现全量互操作 + 基准（含 `perf`/`redir`/`tun`） | `all` | `supported` | 同上 | 同上 |
| 复现 `build.yml` 中的 OpenSSH 基准 (`ssh`) | 触发 `build` workflow | — | 自动运行 `build linux-amd64` 作业 | 自动执行 `acceptance/package_cli_e2e.py` 与 `acceptance/ssh_cli_e2e.py` |

### 6.2 在本地 Linux 环境复现（与 CI 相同隔离标准）

#### (1) 离线回环容器复现 21 场景核心性能矩阵（`perf`）

准备候选二进制 `candidate` 与已校验 SHA-256 的官方 `v15.2` 二进制 `upstream`（`56fbaeb7b87c5c1edfd34def168a58c0235e7fb84aba00feee6120b6ec67707e`），放入同一只读目录 `$WORK/bin`：

```bash
set -euo pipefail
WORK=$(mktemp -d)
mkdir -m 0755 "$WORK/bin"

# 1. 编译本地候选二进制（与 CI 构建参数一致）
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -tags=with_gvisor -trimpath -ldflags='-s -w' \
  -o "$WORK/bin/candidate" .

# 2. 下载并校验官方 v15.2 免费版二进制
curl -fsSL -o "$WORK/upstream.tgz" \
  https://github.com/snail007/goproxy/releases/download/v15.2/proxy-linux-amd64.tar.gz
printf '%s  %s\n' 212dbae3b69fd0153d072e34e9a936384f8c25ccafecd8331e58cb3ea6235555 "$WORK/upstream.tgz" | sha256sum -c
tar -xzOf "$WORK/upstream.tgz" -- proxy > "$WORK/bin/upstream"
printf '%s  %s\n' 56fbaeb7b87c5c1edfd34def168a58c0235e7fb84aba00feee6120b6ec67707e "$WORK/bin/upstream" | sha256sum -c
chmod 0555 "$WORK/bin/candidate" "$WORK/bin/upstream"
install -m 0444 acceptance/perf_cli_e2e.py "$WORK/bin/perf_cli_e2e.py"

# 3. 在无网络、无特权、只读根文件系统的回环容器中执行 21 场景压测
RUNTIME=docker.io/library/python@sha256:1475c4f5b6bcb7d35e57661d6f5d7429ec4041275633c15f2b49350ac898276d
docker pull --platform linux/amd64 "$RUNTIME"
docker run --rm --pull=never --platform linux/amd64 \
  --init --network none --cap-drop ALL --security-opt no-new-privileges \
  --user 65534:65534 --read-only --tmpfs '/tmp:rw,nosuid,nodev,size=256m,mode=1777' \
  --pids-limit 256 --mount "type=bind,src=$WORK/bin,dst=/suite,readonly" --workdir /tmp \
  "$RUNTIME" python3 -I -B /suite/perf_cli_e2e.py \
  --upstream /suite/upstream --candidate /suite/candidate
```

#### (2) 本地复现 `ssh` 与 `tun` 独立基准

```bash
# 复现 OpenSSH (-T ssh) 基准（需宿主机已安装 /usr/sbin/sshd 与 ssh-keygen）
python3 -I -B acceptance/ssh_cli_e2e.py "$WORK/bin/candidate"

# 复现 Linux 私有网络命名空间 TUN 基准（需 root / sudo unshare 与 iproute2）
PARENT_NS=$(readlink /proc/self/ns/net)
sudo env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin \
  unshare --net --mount --pid --fork --kill-child --mount-proc -- \
  /usr/bin/python3 -I -B "$(pwd)/acceptance/tun_cli_e2e.py" "$WORK/bin/candidate" "$PARENT_NS" tun
```

---

## 延伸阅读

- [项目总览、安全默认与兼容性验证边界](../README.md)
- [全部 19 子命令与 10 种传输协议完整参数手册](./CONFIGURATION.md)
- [15 章生产部署与网络实战指南](./SCENARIOS.md)
- [不支持范围与验收边界](../UNSUPPORTED.md)
- [延期任务清单与向后兼容契约](../postponed-tasks.md)
