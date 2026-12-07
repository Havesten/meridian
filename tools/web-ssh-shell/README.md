# Web SSH 登录启动器

本目录保存 `login-shell` 的完整源码、固定依赖和本地 PTY 测试。二进制保存在忽略的 `target/` 中。

启动器重复检查 SSH 的本机来源、目标端口、交互 PTY 和禁止远程命令，再清空继承的信号屏蔽并启动固定 `/bin/sh -il`。这是对 SR7410 原有服务继承屏蔽 SIGINT 的修复；不会调整现有 SSH 服务或其他会话。

## 准备固定版本客户端

在仓库根目录运行；需要 Python 3.10 或更新版本，以及相邻 OwnDing 项目中已缓存的固定版本 Entware 包。准备器只读缓存和锁文件，不下载、不连接路由器，也不读取私钥。

```sh
python3 scripts/prepare-web-ssh-client.py
python3 scripts/test-web-ssh-preparation.py
```

默认输入是 `../OwnDing-zte-sr7410/entware.lock.json` 和该项目 `.cache/entware/`，可用 `--ownding-root` 指定。默认输出是 `target/web-ssh-client/dbclient` 与清单，可用 `--output` 指定。

固定 Entware 包为 `dropbear_2025.89-1_aarch64-3.10.ipk`，包 SHA256 为 `00b2005611370cc20b432292dc06e0bce6b4d666b62e78ca96242d5bfa0bd6a4`。包内客户端原本是指向 `opt/sbin/dropbear` 的链接；准备器验证原始 ELF 和哈希后，仅进行与现有隔离运行库相同的等长路径替换。输出客户端 SHA256 为 `0409c20503b0448cf84d0db2db7cb13e41945422bd1fea6ff6158890da465077`。

客户端仍依赖现有 OwnDing `/Plugin/sr7410-ssh/lib` 以及 `/var/zsl`、`/var/zse` 链接。此版本通过独立 `HOME/.ssh/known_hosts` 固定服务器公钥；授权密钥通过强制入口检查来源。

## 构建和本地测试启动器

以下命令从仓库根目录在 Linux 或 WSL 执行。当前已验证构建记录使用 Rust 1.100.1、LLVM 23.1.5、固定 `libc 0.2.191`，目标是 `aarch64-unknown-linux-musl`。仓库 `.cargo/config.toml` 为该目标指定 `rust-lld`，需将对应工具链的 `rust-lld` 放在 PATH 中。

```sh
cargo +1.100.1 test --locked --manifest-path tools/web-ssh-shell/Cargo.toml --target-dir target/web-ssh-shell-native
cargo +1.100.1 build --locked --release --manifest-path tools/web-ssh-shell/Cargo.toml --target-dir target/web-ssh-shell-native
python3 tools/web-ssh-shell/test_launcher.py target/web-ssh-shell-native/release/login-shell
cargo +1.100.1 build --locked --release --manifest-path tools/web-ssh-shell/Cargo.toml --target aarch64-unknown-linux-musl --target-dir target/web-ssh-shell-build
sha256sum target/web-ssh-shell-build/aarch64-unknown-linux-musl/release/login-shell
```

先安装对应 Rust 工具链及 musl 目标。原生测试程序运行在本机 PTY：故意继承屏蔽 SIGINT/SIGPIPE 及忽略 SIGINT，检查 shell 的空屏蔽集合、Ctrl+C 中断前台命令，并确认非 PTY 调用返回 126；测试不连接路由器。

当前已审核 ARM64 二进制 SHA256 为 `3ad74ac12070892b4edefb53f154b73df49371ef1284966635e18c7a4479937c`，对应 `scripts/setup-web-ssh.sh` 的 `EXPECTED_SHELL_SHA256`。这里保存源码未重新编译或改变该值。重新构建时记录工具链、目标、构建选项和输出哈希；工具链或构建环境变化造成哈希变化时，需要重新测试审核，再更新安装器的固定值。

## 安装接口

安装器接受两个绝对暂存路径：

```sh
sh setup-web-ssh.sh /absolute/staged-dbclient /absolute/staged-login-shell
```

部署端须先核对本机产物哈希，再通过已验证的 SSH 通道上传并回读验证两个暂存文件，同时回读核对现有 server multi binary。路由器若无 `sha256sum`，安装器使用 `cmp` 验证客户端与该已校验程序一致、启动器副本与已校验暂存源一致；安装后还须回读校验两个最终文件。

安装器在路由器生成专用密钥，固定现有服务器公钥，保留原授权文件备份，以 700/600 权限原子安装。它不会启动或重启 SSH、修改防火墙或调整生产监听设置。
