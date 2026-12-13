# Meridian

面向 Linux AArch64 路由器的轻量级网络管理面板，采用 Rust 构建为静态 musl 单文件程序，通过本机控制接口管理精简版 Mihomo 核心。

- 当前版本：**v1.5.2**（组件版本：**v1.3**）
- 项目主页：[Havesten/meridian](https://github.com/Havesten/meridian)

## 特性

- **代理与分流**：订阅与策略组管理、节点批量测速、活动连接查看与断开、Quantumult X 规则导入、定时广告规则更新、域名分流推演。
- **轻量核心组件（v1.3）**：
  - **基础代理组（`base`）**：原生内置常用协议及 Hysteria2 / TUIC，深度裁剪并经 UPX 压缩，ARM64 仅约 5.4 MiB。
  - **TUN 组（`tun`，可选）**：基于内核 `system` 栈的虚拟网卡接管，与 LAN 透明重定向互斥，ARM64 仅约 4.9 MiB。
  - 默认使用精简 `country-lite.mmdb`（约 400 KB），无需大型 GeoIP / ASN 数据库。
- **网络接管与防护**：LAN 接口 IPv4 TCP/DNS 透明接管、硬件直连加速（Fake-IP 精准接管，非代理直连走路由器硬件转发）、局域网设备绕过（IPv4/MAC）、IPv6 DNS 泄漏防护、域名拦截。
- **运行监测与维护**：CPU/内存/温度监测、流量统计、脱敏日志与连通性自检、配置备份恢复、缓存清理、GitHub Release 在线校验更新与回退。
- **安全与适配**：HTTPS 隐藏入口与登录保护；ZTE SR7410 专属功能（访问防护、Web SSH 等）由设置页总开关控制，默认关闭，通用 Linux AArch64 设备开箱可用。

## 运行要求

- Linux AArch64 设备（需 `root` 权限与 `iptables`；可选 `ip6tables`、`/dev/net/tun`）。
- 配套服务脚本见 [scripts/meridian.sh](scripts/meridian.sh)，公网访问防护脚本见 [scripts/router-access.sh](scripts/router-access.sh)。

## 构建

在 Linux 或 WSL/Ubuntu 环境中安装 Rust 工具链并确保 `rust-lld` 在 `PATH` 中：

```sh
rustup target add aarch64-unknown-linux-musl
sudo apt-get install -y gcc-aarch64-linux-gnu binutils-aarch64-linux-gnu
sh ./scripts/build-router-release.sh "$PWD/target/router-release"
```

产物包含静态可执行文件 `meridian-linux-arm64` 与校验文件 `SHA256SUMS`。核心组件及扩展说明见 [tools/mihomo-components/README.md](tools/mihomo-components/README.md) 与 [tools/mihomo-traffic/README.md](tools/mihomo-traffic/README.md)。

## 许可证

本项目及核心补丁均以 [GNU GPL v3（GPL-3.0-only）](LICENSE) 发布。第三方组件适用各自许可证。
