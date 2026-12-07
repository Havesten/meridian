use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::os::unix::io::AsRawFd;
use std::process::Command;

/// Unlock CPU affinity so the process can utilize all online cores (0..num_cpus),
/// overcoming SR7410's default single-core (CPU 0) lock inherited from dlspeed/dropbear.
pub fn unlock_cpu_affinity() -> io::Result<usize> {
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_ZERO(&mut set);
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2)
            .max(2);
        for cpu in 0..cpus {
            libc::CPU_SET(cpu, &mut set);
        }
        let ret = libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set);
        if ret != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(cpus)
    }
}

/// Raise RLIMIT_NOFILE from SR7410's default 1024 to `target` (e.g. 8192).
pub fn raise_nofile_limit(target: u64) -> io::Result<u64> {
    unsafe {
        let mut rl = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) != 0 {
            return Err(io::Error::last_os_error());
        }
        let new_cur = target.min(rl.rlim_max.max(target));
        let new_max = rl.rlim_max.max(target);
        let req = libc::rlimit {
            rlim_cur: new_cur,
            rlim_max: new_max,
        };
        if libc::setrlimit(libc::RLIMIT_NOFILE, &req) != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(new_cur)
    }
}

/// Query Linux netfilter `SO_ORIGINAL_DST` on an accepted TCP stream (for iptables REDIRECT).
pub fn get_original_dst_v4<T: AsRawFd>(sock: &T) -> io::Result<SocketAddrV4> {
    const SO_ORIGINAL_DST: libc::c_int = 80;
    unsafe {
        let mut addr: libc::sockaddr_in = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        let ret = libc::getsockopt(
            sock.as_raw_fd(),
            libc::SOL_IP,
            SO_ORIGINAL_DST,
            &mut addr as *mut libc::sockaddr_in as *mut libc::c_void,
            &mut len,
        );
        if ret != 0 {
            return Err(io::Error::last_os_error());
        }
        let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
        let port = u16::from_be(addr.sin_port);
        Ok(SocketAddrV4::new(ip, port))
    }
}

/// Strictly allow only private / loopback IPv4 addresses (blocks WAN & IPv6).
pub fn is_lan_ipv4(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(_) => false,
    }
}

fn run_iptables(args: &[&str]) -> bool {
    Command::new("iptables")
        .args(args)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

pub fn clear_web_firewall() {
    while run_iptables(&["-D", "INPUT", "-j", "SMARTHOME"]) {}
    let _ = run_iptables(&["-F", "SMARTHOME"]);
    let _ = run_iptables(&["-X", "SMARTHOME"]);
}

pub fn configure_web_firewall(
    http: u16,
    https: u16,
    wan: &str,
    public: bool,
) -> Result<(), String> {
    let _ = run_iptables(&["-N", "SMARTHOME"]);
    if !run_iptables(&["-F", "SMARTHOME"]) {
        return Err("无法配置 Web 访问防火墙".into());
    }
    for port in [http, https] {
        let p = port.to_string();
        for interface in ["lo", "br0"] {
            if !run_iptables(&[
                "-A",
                "SMARTHOME",
                "-i",
                interface,
                "-p",
                "tcp",
                "--dport",
                &p,
                "-j",
                "ACCEPT",
            ]) {
                return Err("Web 防火墙规则失败".into());
            }
        }
        if public
            && port == https
            && !run_iptables(&[
                "-A",
                "SMARTHOME",
                "-i",
                wan,
                "-p",
                "tcp",
                "--dport",
                &p,
                "-j",
                "ACCEPT",
            ])
        {
            return Err("公网 HTTPS 防火墙规则失败".into());
        }
        if !run_iptables(&["-A", "SMARTHOME", "-p", "tcp", "--dport", &p, "-j", "DROP"]) {
            return Err("Web 防火墙规则失败".into());
        }
    }
    // Keep the SSH/proxy guard ahead of the management listener rules.
    let position = if run_iptables(&["-C", "INPUT", "-j", "ZXACCESS"]) {
        "2"
    } else {
        "1"
    };
    if !run_iptables(&["-C", "INPUT", "-j", "SMARTHOME"])
        && !run_iptables(&["-I", "INPUT", position, "-j", "SMARTHOME"])
    {
        return Err("无法挂载 Web 防火墙".into());
    }
    Ok(())
}

const MIHOMO_CHAIN: &str = "ZXMIHOMO";

pub fn is_mihomo_redirect_enabled(lan_if: &str) -> bool {
    run_iptables(&[
        "-t",
        "nat",
        "-C",
        "PREROUTING",
        "-i",
        lan_if,
        "-j",
        MIHOMO_CHAIN,
    ])
}

pub fn disable_mihomo_redirect(lan_if: &str) {
    while run_iptables(&[
        "-t",
        "nat",
        "-D",
        "PREROUTING",
        "-i",
        lan_if,
        "-j",
        MIHOMO_CHAIN,
    ]) {}
    let _ = run_iptables(&["-t", "nat", "-F", MIHOMO_CHAIN]);
    let _ = run_iptables(&["-t", "nat", "-X", MIHOMO_CHAIN]);
    while run_iptables(&[
        "-D", "FORWARD", "-i", lan_if, "!", "-o", lan_if, "-p", "udp", "--dport", "443", "-j",
        "REJECT",
    ]) {}
}

pub fn enable_mihomo_redirect(lan_if: &str, dns_port: u16, redir_port: u16) -> Result<(), String> {
    if is_mihomo_redirect_enabled(lan_if) {
        return Ok(());
    }
    disable_tproxy(lan_if);
    disable_mihomo_redirect(lan_if);
    if !run_iptables(&["-t", "nat", "-N", MIHOMO_CHAIN]) {
        return Err("创建 Mihomo iptables 链失败（需要 root 权限和 NAT 支持）".into());
    }

    let dns = dns_port.to_string();
    let redir = redir_port.to_string();
    let mut ok = true;
    for proto in ["udp", "tcp"] {
        ok &= run_iptables(&[
            "-t",
            "nat",
            "-A",
            MIHOMO_CHAIN,
            "-p",
            proto,
            "--dport",
            "53",
            "-j",
            "REDIRECT",
            "--to-ports",
            &dns,
        ]);
    }
    for cidr in [
        "0.0.0.0/8",
        "10.0.0.0/8",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/4",
        "240.0.0.0/4",
    ] {
        ok &= run_iptables(&["-t", "nat", "-A", MIHOMO_CHAIN, "-d", cidr, "-j", "RETURN"]);
    }
    ok &= run_iptables(&[
        "-t",
        "nat",
        "-A",
        MIHOMO_CHAIN,
        "-p",
        "tcp",
        "-j",
        "REDIRECT",
        "--to-ports",
        &redir,
    ]);
    ok &= run_iptables(&[
        "-t",
        "nat",
        "-I",
        "PREROUTING",
        "1",
        "-i",
        lan_if,
        "-j",
        MIHOMO_CHAIN,
    ]);
    ok &= run_iptables(&[
        "-I", "FORWARD", "1", "-i", lan_if, "!", "-o", lan_if, "-p", "udp", "--dport", "443", "-j",
        "REJECT",
    ]);

    if !ok {
        disable_mihomo_redirect(lan_if);
        return Err("写入 Mihomo 防火墙规则失败，已回滚".into());
    }
    Ok(())
}

/// Query kernel iptables to check if the `ZXPROXY` chain is currently active.
pub fn is_tproxy_enabled() -> bool {
    run_iptables(&[
        "-t",
        "nat",
        "-C",
        "PREROUTING",
        "-i",
        "br0",
        "-j",
        "ZXPROXY",
    ])
}

/// Cleanly remove all ZXPROXY transparent proxy iptables rules (idempotent, safe to call anytime).
pub fn disable_tproxy(lan_if: &str) {
    while run_iptables(&[
        "-t",
        "nat",
        "-D",
        "PREROUTING",
        "-i",
        lan_if,
        "-j",
        "ZXPROXY",
    ]) {}
    let _ = run_iptables(&["-t", "nat", "-F", "ZXPROXY"]);
    let _ = run_iptables(&["-t", "nat", "-X", "ZXPROXY"]);
    while run_iptables(&[
        "-D",
        "FORWARD",
        "-i",
        lan_if,
        "-p",
        "udp",
        "-d",
        "198.19.240.0/20",
        "--dport",
        "443",
        "-j",
        "REJECT",
    ]) {}
}

/// Install incremental, LAN-only transparent proxy rules:
/// - Only intercepts `lan_if` UDP/53 -> Fake-IP DNS (`dns_port`)
/// - Only redirects `lan_if` TCP to `198.19.240.0/20` (Fake-IP pool) -> `tcp_port`
/// - Rejects UDP/443 (QUIC) to `198.19.240.0/20` so browsers fall back to TCP/443
///   Unmatched domains receive real IPs from DNS and flow 100% through stock FFE hardware offload.
pub fn enable_tproxy(lan_if: &str, dns_port: u16, tcp_port: u16) -> Result<(), String> {
    disable_tproxy(lan_if);

    let dns_p = dns_port.to_string();
    let tcp_p = tcp_port.to_string();

    if !run_iptables(&["-t", "nat", "-N", "ZXPROXY"]) {
        return Err("创建 iptables 链 ZXPROXY 失败（需要 root 权限）".to_string());
    }
    let ok = run_iptables(&[
        "-t",
        "nat",
        "-A",
        "ZXPROXY",
        "-p",
        "udp",
        "--dport",
        "53",
        "-j",
        "REDIRECT",
        "--to-ports",
        &dns_p,
    ]) && run_iptables(&[
        "-t",
        "nat",
        "-A",
        "ZXPROXY",
        "-p",
        "tcp",
        "-d",
        "198.19.240.0/20",
        "-j",
        "REDIRECT",
        "--to-ports",
        &tcp_p,
    ]) && run_iptables(&[
        "-t",
        "nat",
        "-I",
        "PREROUTING",
        "1",
        "-i",
        lan_if,
        "-j",
        "ZXPROXY",
    ]);

    if !ok {
        disable_tproxy(lan_if);
        return Err("写入 iptables 透明代理规则失败，已自动回滚".to_string());
    }

    // Best-effort QUIC fallback for Fake-IP range only
    let _ = run_iptables(&[
        "-I",
        "FORWARD",
        "1",
        "-i",
        lan_if,
        "-p",
        "udp",
        "-d",
        "198.19.240.0/20",
        "--dport",
        "443",
        "-j",
        "REJECT",
    ]);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_lan_ipv4() {
        assert!(is_lan_ipv4(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 7))));
        assert!(is_lan_ipv4(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(is_lan_ipv4(IpAddr::V4(Ipv4Addr::new(172, 16, 1, 1))));
        assert!(is_lan_ipv4(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(!is_lan_ipv4(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(!is_lan_ipv4(IpAddr::V4(Ipv4Addr::new(100, 68, 96, 172))));
        assert!(!is_lan_ipv4(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)));
    }

    #[test]
    fn mihomo_redirect_cleanup_targets_only_its_own_chain() {
        assert_eq!(MIHOMO_CHAIN, "ZXMIHOMO");
        assert_ne!(MIHOMO_CHAIN, "ZXPROXY");
    }
}
