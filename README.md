# Meridian 1.3.0

Meridian 是面向 Linux AArch64 路由器的网络管理工具，提供代理服务、分流策略、流量统计与访问控制。

采用 Rust 构建，以静态 musl 程序发布，通过本机控制接口管理独立部署的 Mihomo 核心。

管理程序版本为 1.3.0，组件版本仍为 1.2。更新管理程序保留已安装组件及其启停、自启配置。

项目主页：[Havesten/meridian](https://github.com/Havesten/meridian)。

## 功能

- 代理服务：核心管理、订阅节点、策略组与 DNS 配置。
- 策略管理：Quantumult X 配置导入、规则源刷新与域名分流推演。Quantumult X、广告策略及各额外规则源可独立启停。
- 网络接管：选择 LAN 接口，配置 IPv4 TCP、DNS 接管与域名拦截。
- 运行监测：24 小时 CPU 平均占用、可用温度传感器读数、内存、活动连接、流量历史与脱敏诊断。
- 访问控制：HTTPS、登录保护、设备访问策略与 Web SSH。
- 系统维护：SQLite 配置存储、定时更新、日志维护与任务恢复。
- 版本更新：通过代理或直连获取 GitHub Release，支持程序校验、安装及回退。
- 组件管理：基础代理、QUIC 与 TUN 可分别下载、启停和设置开机自启；安装空间按组件文件大小加 8 MiB 预留计算，连接明细按需加载。

## 使用说明

LAN 透明接管仅支持 IPv4 TCP 与 DNS。其他 UDP 和 IPv6 不在接管范围。独立代理流量累计需配套核心支持，见 [核心扩展说明](tools/mihomo-traffic/README.md)。

域名分流推演基于当前配置，不发起测试连接。IP、端口及进程等条件标记为未评估，结果不代表实际连接命中。

网页更新从官方 GitHub Release 获取匹配架构的程序，校验大小、SHA-256、格式及版本，完成后由管理员确认安装。默认使用已配置的下载代理；未配置时使用本机 Mihomo。可切换直连，代理失败时不自动改用直连。

更新需配套服务脚本支持。安装前保留原程序并备份数据库，失败时尝试恢复。网页更新仅替换 Meridian，核心扩展与服务脚本需单独部署。

组件模式需先下载并启用基础代理组。QUIC 组提供 Hysteria2 与 TUIC，未安装或未运行时对应节点不可用；TUN 组提供独立的网络接管入口，与 LAN 重定向互斥。辅助组件依赖基础组，开机自启也需先启用基础组的开机自启。首次启用基础组会切换核心；仅下载组件不会切换现有服务。

组件可安装到现有的可写、可执行持久目录，例如 U 盘或插件存储。程序在所选目录中创建专用子目录，保留已有文件；临时存储或挂载发生变化时拒绝安装。目录中已有完整组件时，先校验大小与 SHA-256，通过后直接复用，不再要求为重复下载预留空间；缓存失效时提示重新检查。新下载仍需足够的文件空间与预留空间。组件优先从固定 OSS HTTPS 下载源获取；仅在该文件返回 404 或 410 时，改从官方 GitHub 对应版本 Release 获取同名资产，保持用户所选的代理或直连方式。下载继续校验大小、SHA-256、静态可执行格式和组件身份；连接或校验失败不会改用直连。构建与上传路径见 [组件说明](tools/mihomo-components/README.md)。

## 运行要求

需要 root 权限、iptables 及相应内核网络功能。Web SSH、访问控制和服务管理依赖设备固件与本机服务。SR7410 已完成适配；其他 Linux AArch64 路由器需验证接口、防火墙和服务配置。

## 构建

构建环境为 Linux 或 WSL/Ubuntu。安装 Rust 工具链，确保 `rust-lld` 在 PATH 中，然后执行：

```sh
rustup target add aarch64-unknown-linux-musl
sudo apt-get install -y gcc-aarch64-linux-gnu binutils-aarch64-linux-gnu
sh ./scripts/build-router-release.sh "$PWD/target/router-release"
```

产物包括 `meridian`、发布资产 `meridian-linux-arm64` 与校验清单 `SHA256SUMS`。将发布资产和校验清单上传至正式 GitHub Release 后，可通过网页检查和下载。Mihomo 核心需单独部署，并配置可执行文件路径与数据目录。

## 许可证

Meridian 以 [GNU GPL v3（GPL-3.0-only）](LICENSE) 发布。

Mihomo 核心及本仓库提供的核心补丁遵循 GNU GPL v3，来源、修改与重建方式见 [核心扩展目录](tools/mihomo-traffic/README.md)。第三方组件适用各自许可证。
