# Meridian 1.0

Meridian 是面向 Linux AArch64 路由器的网络管理面板。集中管理代理、分流规则与设备访问，查看连接和流量。

使用 Rust 构建，以 musl 目标发布。通过本机控制接口管理独立安装的 Mihomo 核心。

项目主页：[Havesten/meridian](https://github.com/Havesten/meridian)。

## 功能

- 管理核心启停、订阅节点、策略组、DNS 与分流规则。
- 导入 Quantumult X 分流配置。Quantumult X、广告策略和每个额外规则源可独立启停。
- 选择 LAN 接管接口，配置 IPv4 透明接管与域名拦截，查看活动连接和流量历史。
- 设置 HTTPS、登录保护与访问控制，使用本机 Web SSH 终端。
- 查看规则源状态，刷新单个规则源，按域名推演分流配置。
- 按需查看资源、接口与证书诊断，复制脱敏报告。
- 通过 SQLite 保存设置，支持定时更新、日志维护和断线后恢复管理任务。
- 校验并安装本地程序文件，支持更新失败恢复与回退。

LAN 透明接管覆盖 IPv4 TCP 和 DNS，其他 UDP 与 IPv6 暂不接管。独立代理流量累计需要核心提供相应统计字段，见 [核心扩展说明](tools/mihomo-traffic/README.md)。

域名推演依据配置评估规则，不发起测试连接。依赖 IP、端口或进程等条件的规则会标注为未评估，结果不代表实际连接命中。

网页更新仅接受与设备架构一致的静态 Meridian 程序，校验大小、SHA-256 与格式；需要服务脚本启用更新支持。更新过程保留原程序并备份数据库，失败时尝试恢复。核心扩展与服务脚本需单独部署。

## 运行要求

需要 root 权限、iptables 及对应的内核网络功能。Web SSH、访问控制和服务管理还依赖目标设备的本机服务与固件。SR7410 是已适配设备，其他 Linux AArch64 路由器需验证接口、防火墙和服务配置，不保证所有型号均可直接使用。

## 构建

构建环境为 Linux 或 WSL/Ubuntu。安装 Rust 工具链，确保 `rust-lld` 在 PATH 中，然后执行：

```sh
rustup target add aarch64-unknown-linux-musl
sudo apt-get install -y gcc-aarch64-linux-gnu binutils-aarch64-linux-gnu
sh ./scripts/build-router-release.sh "$PWD/target/router-release"
```

输出目录包含 `meridian` 和 SHA-256 校验清单。脚本仅生成本地产物。Mihomo 核心需单独安装，并在管理页面设置可执行文件和数据目录。

## 许可证

Meridian 以 [GNU GPL v3（GPL-3.0-only）](LICENSE) 发布。

Mihomo 核心及本仓库提供的核心补丁遵循 GNU GPL v3，来源、修改与重建方式见 [核心扩展目录](tools/mihomo-traffic/README.md)。第三方组件适用各自许可证。
