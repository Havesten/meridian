# Meridian 组件核心（v1.3）

Meridian 组件 v1.3 采用深度裁剪与 UPX `--best --lzma` 压缩，提供 2 个可独立下载、启停和卸载的 Linux 静态可执行核心组件（已将 Hysteria2 / TUIC 直接合并进基础代理组，不再需要独立 QUIC 进程）：

| 组件 | 能力 | Linux arm64 大小 | Linux amd64 大小 |
|---|---|---:|---:|
| 基础代理组（`base`） | SS / VMess / VLESS / Trojan / AnyTLS / **Hysteria2 / TUIC**，DNS、规则和 HTTP / SOCKS5 / REDIRECT 入口 | 5,610,300 B（5.35 MiB） | 6,855,916 B（6.54 MiB） |
| TUN 组（`tun`，可选） | 内核 `system` 栈 TUN 虚拟网卡入口，通过本地 SOCKS5 转发至 `base` | 5,130,452 B（4.89 MiB） | 6,267,064 B（5.98 MiB） |

## 裁剪范围与运行特性

- **基础代理组（`base`，`v1.19.34-meridian.5-base`）**：
  - 启用 `with_low_memory`、`no_tailscale`、`no_easytier`、`no_zerotier`、`no_fake_tcp`；
  - 裁剪冷门传输与重型依赖（`restls`、`jls`、`kcptun`、`tlsmirror`、`shadowtls`、`sevenzip`、`zstd` MRS、protobuf `geodata-mode`）；
  - 默认配合 `geodata-mode: false` 与精简版 `country-lite.mmdb`（约 397 KB）。
- **TUN 组（`tun`，`v1.19.34-meridian.5-tun`）**：
  - 仅保留 Linux 内核 `system` 网络栈，移除 `gvisor`、`quic-go`、`protobuf` 及上述冷门传输依赖；
  - 需要 root、`/dev/net/tun` 与 `ip` 命令，与 LAN 重定向接管互斥。

## OSS 与 GitHub Release 发布路径

管理端优先从 OSS 下载组件，当 OSS 返回 404/410 时自动回退至对应版本 GitHub Release（`v1.5.1`）的同名资产，并严格校验大小、SHA-256、静态 ELF 格式与组件身份。

OSS 上传目录必须保留 `components/1.3/` 层级：

```text
https://oss-v1-sq1.fuukir.cn/DL/Meridian/
  components/1.3/meridian-base-linux-arm64
  components/1.3/meridian-base-linux-amd64
  components/1.3/meridian-tun-linux-arm64
  components/1.3/meridian-tun-linux-amd64
  components/1.3/catalog.json
  components/1.3/SHA256SUMS
```

管理端编译前应保证 `src/component_catalog.json` 与上述 `catalog.json` 一致。仓库遵循 GNU GPL v3。
