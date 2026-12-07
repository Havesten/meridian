# Meridian 组件核心

Meridian 1.2 提供三个可独立下载、启动和停止的 Linux 核心组件。辅助组件依赖基础代理组。

| 组件 | 能力 | Linux arm64 文件大小 |
|---|---|---:|
| 基础代理组（base） | SS、VMess、VLESS、Trojan、AnyTLS，DNS、规则和 HTTP/SOCKS/REDIRECT 入口 | 25,165,950 字节 |
| QUIC 组（quic） | 独立 Hysteria2/TUIC 进程，通过本机鉴权 SOCKS 桥接供 base 调用 | 22,544,510 字节 |
| TUN 组（tun） | 独立 TUN 入口，支持 system、gVisor、mixed，并通过 SOCKS5 连接 base | 27,000,958 字节 |

QUIC 组的独立转发范围仅为 Hysteria2 和 TUIC。基础组仍保留 VLESS、XHTTP 和加密 DNS 使用的共享 TLS/QUIC 代码；本构建没有将 HTTP/3、DoQ、DoH3 全部移至 QUIC 进程。WireGuard、Tailscale、EasyTier、ZeroTier、SSR 和 Hysteria 1 不属于本次组件协议范围。

## 使用限制

- 基础组未安装时不能进入组件模式；辅助组未安装时不能启用或设置开机自启。
- QUIC 关闭时，base 保留订阅中的 HY2/TUIC 节点名称和策略关系，但连接返回“QUIC 组件未启用”，不会回退到 DIRECT。桥接仅监听 127.0.0.1，使用随机端口和 64 位十六进制密钥；同名节点按订阅名称隔离。
- TUN 需要 root、`/dev/net/tun`、可用的 `ip` 命令及相应内核支持，与 LAN 重定向接管互斥。基础组和 QUIC 出站使用路由标记绕过 TUN，防止回环。
- 安装目录必须可写、可执行并位于持久存储。下载同时校验字节数、SHA-256、ELF 架构及组件身份；安装目录内现有文件不会清空。
- TUN 正常退出会撤销内核规则。SIGKILL 后设备会关闭，但策略规则可能保留，管理程序必须清理自身保留的规则范围后恢复。
- 本机 HY2/TUIC 的 UDP 1/1200 字节负载已通过；HY2 4000 字节和 TUIC native 8192 字节探针在组件桥接和旧完整核心直连时均超时，未声称支持这些大包场景。TUN→base 直接转发的 8192 字节 UDP 已通过。

按需只运行基础组可以减少资源占用；同时启用辅助进程会增加独立运行时开销。同一 WSL amd64 空配置的一次空闲 RSS 快照为：完整核心 36,196 KiB（1 进程）、基础组 21,776 KiB（1 进程）、基础组＋QUIC 42,824 KiB（2 进程）。这是启动后 1 秒的本机观测，未测路由器吞吐或持续负载，共享页也可能重复计数。

## 构建与发布目录

组件构建固定 Mihomo revision `0455d0d28c4526937380505153e65a843d8612e8` 和 Go 1.26.11，版本标识为 `v1.19.34-meridian.4-*`。上游流量统计与管理扩展由相邻的 `tools/mihomo-traffic/` 提供。所有构建启用 `with_low_memory`、`no_tailscale`、`no_easytier`、`no_zerotier`、`no_fake_tcp`；TUN 额外启用 `with_gvisor`。TCP 缓冲为 16 KiB，UDP 缓冲保持 16 KiB，避免 SOCKS 封装截断 8 KiB 报文。

```powershell
python tools/mihomo-components/build.py
```

输出位于 `.local/releases/meridian-1.2-components/components/1.2/`，包含 amd64、arm64 六个可执行文件、`catalog.json` 和 `SHA256SUMS`。上传时必须保留 `components/1.2/` 层级，放至下载根目录：

```text
https://oss-v1-sq1.fuukir.cn/DL/Meridian/
  components/1.2/meridian-base-linux-arm64
  components/1.2/meridian-quic-linux-arm64
  components/1.2/meridian-tun-linux-arm64
  components/1.2/meridian-base-linux-amd64
  components/1.2/meridian-quic-linux-amd64
  components/1.2/meridian-tun-linux-amd64
  components/1.2/catalog.json
  components/1.2/SHA256SUMS
```

目录描述上传目标，不代表文件已经发布。管理程序编译前应将同一份 `catalog.json` 填入 `src/component_catalog.json`，确保页面体积、SHA-256 与正式文件一致。构建完成后的角色源码在 `target/mihomo-components-build/{base,quic,tun}/`，不含 `.git`、Go 工具链或二进制输出。源码包应保留各角色 `LICENSE`，并包含 `tools/mihomo-traffic/CA-COPYRIGHT` 和 CA 来源记录。仓库遵循 GNU GPL v3。

## 已完成的本机验证

核心回归先有 23 项通过，后补充 QUIC 关闭时 TCP/UDP 拒绝连接、不会落入 DIRECT 的验证，共 24 项。测试使用真实 amd64 核心、仅本机回环地址，覆盖身份、协议边界、混合订阅、HY2/TUIC TCP/UDP、错误密钥、未知节点、同名节点隔离、UDP 控制连接关闭和内存快照。六个文件另外检查 ELF 静态可执行结构、架构、大小和 SHA-256。三个 arm64 文件已在真实路由器的独立暂存目录中校验 SHA-256 并执行 `--component-info`，组件身份均通过；该项只验证文件能执行，未在设备实际运行代理流量或 TUN。

```sh
python3 tools/mihomo-components/test_components.py --artifacts .local/releases/meridian-1.2-components/components/1.2 --reference target/mihomo-traffic-build/mihomo-linux-amd64 --report .local/releases/meridian-1.2-components/core-tests.json
```

TUN 测试需要 Linux CAP_NET_ADMIN 和 `/dev/net/tun`，在一次性网络命名空间内运行，不修改宿主路由：

```sh
sudo python3 tools/mihomo-components/tun_netns_test.py --artifacts /absolute/path/components/1.2 --report /absolute/path/tun-netns-tests.json
sudo python3 tools/mihomo-components/tun_forwarding_test.py --artifacts /absolute/path/components/1.2 --report /absolute/path/tun-forwarding-tests.json
```

三种 TUN 栈均已验证标记绕过、策略表接管、SIGINT 清理，以及“客户端→真实 TUN→基础组 SOCKS→独立命名空间回显端”的 65,536 字节 TCP 和 1/1200/8192 字节 UDP。SIGKILL 测试记录残留规则，并只在测试的私有命名空间模拟精确清理；管理程序自身的恢复路径另行验收。
