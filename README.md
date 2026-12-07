# Meridian 1.0

Meridian 是中兴 ZXSLC SR7410 的网络管理面板。集中管理代理、分流规则与设备访问，查看连接和流量。

基于 Rust，面向 Linux AArch64（musl）。通过本机控制接口管理独立安装的 Mihomo 核心。

项目主页：[Havesten/meridian](https://github.com/Havesten/meridian)。

## 功能

- 管理核心启停、订阅节点、策略组、DNS 与分流规则。
- 导入 Quantumult X 分流配置。广告策略和每个额外规则源可独立启停。
- 配置 IPv4 LAN 透明接管与域名拦截，查看活动连接和流量历史。
- 设置 HTTPS、登录保护与访问控制，使用本机 Web SSH 终端。
- 通过 SQLite 保存设置，支持定时更新和日志维护。

LAN 透明接管覆盖 IPv4 TCP 和 DNS，其他 UDP 与 IPv6 暂不接管。独立代理流量累计需要核心提供相应统计字段，见 [核心扩展说明](tools/mihomo-traffic/README.md)。

## 构建

构建环境为 Linux 或 WSL/Ubuntu。安装 Rust 工具链，确保 `rust-lld` 在 PATH 中，然后执行：

```sh
rustup target add aarch64-unknown-linux-musl
sudo apt-get install -y gcc-aarch64-linux-gnu binutils-aarch64-linux-gnu
sh ./scripts/build-router-release.sh "$PWD/target/router-release"
```

输出目录包含 `meridian` 和 SHA-256 校验清单。脚本仅生成本地产物。Mihomo 核心需单独安装，并在管理页面设置可执行文件和数据目录。

## 许可证

Meridian 管理程序以 [GNU GPL v3（GPL-3.0-only）](LICENSE) 发布。项目基于 [geekdex/zxproxy](https://github.com/geekdex/zxproxy) 的 MIT 许可代码，原版权声明和许可全文完整保留在 [LICENSE-MIT](LICENSE-MIT)。

Mihomo 核心及本仓库提供的核心补丁遵循 GNU GPL v3，来源、修改与重建方式见 [核心扩展目录](tools/mihomo-traffic/README.md)。第三方组件适用各自许可证。
