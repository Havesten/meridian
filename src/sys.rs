use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read};
use std::net::IpAddr;
use std::os::unix::io::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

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

/// Strictly allow only private / loopback IPv4 addresses (blocks WAN & IPv6).
pub fn is_lan_ipv4(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(_) => false,
    }
}

const IPTABLES_COMMAND_TIMEOUT: Duration = Duration::from_secs(2);
const CAPTURE_OPERATION_TIMEOUT: Duration = Duration::from_secs(12);
const MAX_IPTABLES_OUTPUT: usize = 2 * 1024 * 1024;

struct FirewallOutput {
    status: ExitStatus,
    stdout: Vec<u8>,
}

fn terminate_firewall_command(mut child: Child) {
    // Isolate command descendants as well: a timed-out helper must not retain
    // pipe descriptors or continue changing rules after we report failure.
    if let Ok(pid) = libc::pid_t::try_from(child.id()) {
        unsafe { libc::kill(-pid, libc::SIGKILL) };
    }
    let _ = child.kill();
    let deadline = Instant::now() + Duration::from_millis(100);
    while Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) => std::thread::sleep(Duration::from_millis(5)),
            Err(_) => break,
        }
    }
    // A kernel-stuck process must not make the caller wait without a bound.
    // Reaping remains independent of the async runtime's worker threads.
    std::thread::spawn(move || {
        let _ = child.wait();
    });
}

fn firewall_command(
    program: &std::ffi::OsStr,
    args: &[&str],
    timeout: Duration,
    output_limit: usize,
) -> Result<FirewallOutput, String> {
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        command.pre_exec(|| {
            if libc::setpgid(0, 0) == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command
        .spawn()
        .map_err(|_| "无法执行防火墙命令".to_string())?;
    let (Some(mut stdout), Some(mut stderr)) = (child.stdout.take(), child.stderr.take()) else {
        terminate_firewall_command(child);
        return Err("无法读取防火墙命令输出".into());
    };
    for fd in [stdout.as_raw_fd(), stderr.as_raw_fd()] {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags == -1 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == -1
        {
            terminate_firewall_command(child);
            return Err("无法设置防火墙命令读取期限".into());
        }
    }
    let deadline = Instant::now() + timeout;
    let mut output = Vec::new();
    let mut total = 0usize;
    let mut stdout_closed = false;
    let mut stderr_closed = false;
    let mut status = None;
    loop {
        // Read only a bounded batch before checking the process deadline.
        for (reader, closed, retain) in [
            (&mut stdout as &mut dyn Read, &mut stdout_closed, true),
            (&mut stderr as &mut dyn Read, &mut stderr_closed, false),
        ] {
            let mut buffer = [0u8; 8192];
            for _ in 0..8 {
                match reader.read(&mut buffer) {
                    Ok(0) => {
                        *closed = true;
                        break;
                    }
                    Ok(count) => {
                        total = total.saturating_add(count);
                        if total > output_limit {
                            terminate_firewall_command(child);
                            return Err("防火墙命令输出超过安全上限".into());
                        }
                        if retain {
                            output.extend_from_slice(&buffer[..count]);
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        terminate_firewall_command(child);
                        return Err("读取防火墙命令输出失败".into());
                    }
                }
            }
        }
        if status.is_none() {
            match child.try_wait() {
                Ok(value) => status = value,
                Err(_) => {
                    terminate_firewall_command(child);
                    return Err("检查防火墙命令状态失败".into());
                }
            }
        }
        if stdout_closed && stderr_closed {
            if let Some(status) = status {
                return Ok(FirewallOutput {
                    status,
                    stdout: output,
                });
            }
        }
        if Instant::now() >= deadline {
            terminate_firewall_command(child);
            return Err("防火墙命令执行超时，已请求终止命令".into());
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            terminate_firewall_command(child);
            return Err("防火墙命令执行超时，已请求终止命令".into());
        }
        let mut fds = [
            libc::pollfd {
                fd: -1,
                events: libc::POLLIN,
                revents: 0,
            };
            2
        ];
        let mut nfds: libc::nfds_t = 0;
        if !stdout_closed {
            fds[nfds as usize].fd = stdout.as_raw_fd();
            nfds += 1;
        }
        if !stderr_closed {
            fds[nfds as usize].fd = stderr.as_raw_fd();
            nfds += 1;
        }
        if nfds > 0 {
            // Wake immediately when iptables writes or closes its pipes instead
            // of sleeping 5 ms per poll cycle.
            let wait_ms = remaining
                .min(Duration::from_millis(25))
                .as_millis()
                .clamp(1, 25) as libc::c_int;
            let _ = unsafe { libc::poll(fds.as_mut_ptr(), nfds, wait_ms) };
        } else {
            std::thread::sleep(remaining.min(Duration::from_millis(2)));
        }
    }
}

fn iptables_output(args: &[&str], deadline: Instant) -> Result<FirewallOutput, String> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .ok_or("防火墙操作超时")?;
    firewall_command(
        std::ffi::OsStr::new("iptables"),
        args,
        remaining.min(IPTABLES_COMMAND_TIMEOUT),
        MAX_IPTABLES_OUTPUT,
    )
}

fn require_iptables(args: &[&str], deadline: Instant) -> Result<(), String> {
    let output = iptables_output(args, deadline)?;
    if !output.status.success() {
        return Err(format!("防火墙命令失败（{}）", output.status));
    }
    Ok(())
}

fn run_iptables(args: &[&str]) -> bool {
    require_iptables(args, Instant::now() + IPTABLES_COMMAND_TIMEOUT).is_ok()
}

fn run_ip6tables(args: &[&str]) -> bool {
    firewall_command(
        std::ffi::OsStr::new("ip6tables"),
        args,
        IPTABLES_COMMAND_TIMEOUT,
        MAX_IPTABLES_OUTPUT,
    )
    .is_ok_and(|out| out.status.success())
}

pub fn clear_web_firewall() {
    while run_iptables(&["-D", "INPUT", "-j", "SMARTHOME"]) {}
    let _ = run_iptables(&["-F", "SMARTHOME"]);
    let _ = run_iptables(&["-X", "SMARTHOME"]);
}

pub fn configure_web_firewall(
    http: u16,
    https: u16,
    lan_if: &str,
    wan: &str,
    public: bool,
) -> Result<(), String> {
    let lan_iface = if !lan_if.is_empty() && validate_lan_interface_name(lan_if).is_ok() {
        lan_if
    } else {
        "br0"
    };
    let _ = run_iptables(&["-N", "SMARTHOME"]);
    if !run_iptables(&["-F", "SMARTHOME"]) {
        return Err("无法配置 Web 访问防火墙".into());
    }
    for port in [http, https] {
        let p = port.to_string();
        for interface in ["lo", lan_iface] {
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
    let position = if run_iptables(&["-C", "INPUT", "-j", "MERIDIAN_ACCESS"]) {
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

const MIHOMO_CHAIN: &str = "MERIDIAN_NAT";
const MIHOMO_QUIC_CHAIN: &str = "MERIDIAN_QUIC";
const MIHOMO_IPV6_DNS_CHAIN: &str = "MERIDIAN6";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BypassClient {
    Ipv4(std::net::Ipv4Addr),
    Mac(String),
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct LanClient {
    pub ip: String,
    pub mac: String,
    pub interface: String,
    pub reachable: bool,
}

/// Validate a single LAN bypass target: either an IPv4 address or a 6-octet MAC address.
pub fn validate_bypass_client(raw: &str) -> Result<BypassClient, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 32 {
        return Err("绕过客户端格式无效（请填写 IPv4 地址或 MAC 地址）".into());
    }
    if let Ok(ip) = trimmed.parse::<std::net::Ipv4Addr>() {
        if ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() {
            return Err(format!("绕过 IP 地址无效：{}", trimmed));
        }
        return Ok(BypassClient::Ipv4(ip));
    }
    let parts: Vec<&str> = trimmed.split(':').collect();
    if parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        let normalized = trimmed.to_ascii_lowercase();
        if normalized == "00:00:00:00:00:00" || normalized == "ff:ff:ff:ff:ff:ff" {
            return Err(format!("绕过 MAC 地址无效：{}", trimmed));
        }
        return Ok(BypassClient::Mac(normalized));
    }
    Err(format!(
        "绕过客户端格式无效（请填写 IPv4 或 xx:xx:xx:xx:xx:xx MAC 地址）：{}",
        trimmed
    ))
}

/// Read `/proc/net/arp` to discover LAN devices without spawning any subprocess.
pub fn discover_lan_clients(lan_if: &str) -> Vec<LanClient> {
    let Ok(raw) = std::fs::read_to_string("/proc/net/arp") else {
        return Vec::new();
    };
    parse_proc_net_arp(&raw, lan_if)
}

fn parse_proc_net_arp(raw: &str, lan_if: &str) -> Vec<LanClient> {
    let mut clients = Vec::new();
    for line in raw.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 {
            continue;
        }
        let ip = cols[0];
        let flags = cols[2];
        let mac = cols[3].to_ascii_lowercase();
        let iface = cols[5];
        if !lan_if.is_empty() && iface != lan_if {
            continue;
        }
        if ip.parse::<std::net::Ipv4Addr>().is_err() || mac == "00:00:00:00:00:00" {
            continue;
        }
        let flag_num = u32::from_str_radix(flags.trim_start_matches("0x"), 16).unwrap_or(0);
        clients.push(LanClient {
            ip: ip.to_string(),
            mac,
            interface: iface.to_string(),
            reachable: (flag_num & 0x2) != 0,
        });
    }
    clients.sort_by(|a, b| a.ip.cmp(&b.ip));
    clients.dedup_by(|a, b| a.ip == b.ip && a.mac == b.mac);
    clients
}

/// Detect whether the configured LAN interface has a global unicast IPv6 address (first byte 0x20..=0x3f).
pub fn lan_has_global_ipv6(lan_if: &str) -> bool {
    if lan_if.is_empty() {
        return false;
    }
    let Ok(raw) = std::fs::read_to_string("/proc/net/if_inet6") else {
        return false;
    };
    parse_lan_has_global_ipv6(&raw, lan_if)
}

fn parse_lan_has_global_ipv6(raw: &str, lan_if: &str) -> bool {
    raw.lines().any(|line| {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 || cols[5] != lan_if || cols[0].len() < 2 {
            return false;
        }
        let first_byte = u8::from_str_radix(&cols[0][0..2], 16).unwrap_or(0);
        // Global unicast IPv6 addresses have first byte in 0x20..=0x3f.
        (0x20..=0x3f).contains(&first_byte)
    })
}

pub fn disable_ipv6_dns_guard() {
    let Ok(out) = firewall_command(
        std::ffi::OsStr::new("ip6tables"),
        &["-t", "filter", "-S", "FORWARD"],
        IPTABLES_COMMAND_TIMEOUT,
        MAX_IPTABLES_OUTPUT,
    ) else {
        return;
    };
    if out.status.success() {
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            if let Some(tokens) = capture_rule_tokens(line) {
                if targets_capture_chain(&tokens, MIHOMO_IPV6_DNS_CHAIN) {
                    let mut del = vec!["-t".to_string(), "filter".to_string(), "-D".to_string()];
                    del.extend(tokens.into_iter().skip(1));
                    let refs: Vec<&str> = del.iter().map(String::as_str).collect();
                    let _ = run_ip6tables(&refs);
                }
            }
        }
    }
    let _ = run_ip6tables(&["-t", "filter", "-F", MIHOMO_IPV6_DNS_CHAIN]);
    let _ = run_ip6tables(&["-t", "filter", "-X", MIHOMO_IPV6_DNS_CHAIN]);
}

pub fn enable_ipv6_dns_guard(lan_if: &str) -> Result<(), String> {
    validate_existing_lan_interface(lan_if)?;
    disable_ipv6_dns_guard();
    if !run_ip6tables(&["-t", "filter", "-N", MIHOMO_IPV6_DNS_CHAIN]) {
        return Err("创建 IPv6 DNS 防泄漏规则链失败（设备可能不支持 ip6tables）".into());
    }
    let mut ok = true;
    for proto in ["udp", "tcp"] {
        for port in ["53", "853"] {
            ok &= run_ip6tables(&[
                "-t",
                "filter",
                "-A",
                MIHOMO_IPV6_DNS_CHAIN,
                "-p",
                proto,
                "--dport",
                port,
                "-j",
                "REJECT",
            ]);
        }
    }
    ok &= run_ip6tables(&[
        "-t",
        "filter",
        "-I",
        "FORWARD",
        "1",
        "-i",
        lan_if,
        "!",
        "-o",
        lan_if,
        "-j",
        MIHOMO_IPV6_DNS_CHAIN,
    ]);
    if !ok {
        disable_ipv6_dns_guard();
        return Err("写入 IPv6 DNS 防泄漏规则失败".into());
    }
    Ok(())
}
const MAX_CAPTURE_RULES: usize = 4096;
const REDIRECT_STATUS_CACHE_TTL: Duration = Duration::from_secs(15);
const LAN_INTERFACES_CACHE_TTL: Duration = Duration::from_secs(30);

fn redirect_status_cache() -> &'static Mutex<Option<(String, bool, Instant)>> {
    static CACHE: OnceLock<Mutex<Option<(String, bool, Instant)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

fn invalidate_mihomo_redirect_cache() {
    *redirect_status_cache().lock().unwrap() = None;
}

fn record_mihomo_redirect_cache(lan_if: &str, enabled: bool) {
    *redirect_status_cache().lock().unwrap() = Some((lan_if.to_owned(), enabled, Instant::now()));
}

fn capture_mutation_lock() -> Arc<tokio::sync::Mutex<()>> {
    static LOCK: OnceLock<Arc<tokio::sync::Mutex<()>>> = OnceLock::new();
    Arc::clone(LOCK.get_or_init(|| Arc::new(tokio::sync::Mutex::new(()))))
}

fn capture_mutation_with<T>(
    lock: Arc<tokio::sync::Mutex<()>>,
    operation: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    // Synchronous startup callers must not block an async worker or race a
    // mutation that outlived its async caller. They can safely retry if busy.
    let _guard = lock
        .try_lock_owned()
        .map_err(|_| "接管防火墙正在更新，请稍后重试".to_string())?;
    operation()
}

async fn capture_mutation_async_with<T, F>(
    lock: Arc<tokio::sync::Mutex<()>>,
    operation: F,
) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, String> + Send + 'static,
{
    // Wait before spawning so queued mutations do not occupy blocking-pool
    // workers. Once acquired, move ownership directly into the closure: task
    // cancellation must not unlock while that closure still changes rules.
    let guard = lock.lock_owned().await;
    tokio::task::spawn_blocking(move || {
        let _guard = guard;
        operation()
    })
    .await
    .map_err(|_| "接管防火墙任务失败".to_string())?
}

/// Validate a concrete Linux interface name, never an iptables interface pattern.
pub fn validate_lan_interface_name(name: &str) -> Result<(), String> {
    let bytes = name.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 15
        || name == "lo"
        || !(bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_')
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'-' | b'.'))
    {
        return Err("LAN 接口名称无效，请使用 1–15 位字母、数字、下划线、连字符或点，且以字母、数字或下划线开头".into());
    }
    Ok(())
}

pub fn available_lan_interfaces() -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir("/sys/class/net")
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| validate_lan_interface_name(name).is_ok())
        .collect();
    names.sort_unstable();
    names
}

pub fn available_lan_interfaces_cached() -> Vec<String> {
    static CACHE: OnceLock<Mutex<Option<(Vec<String>, Instant)>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(None));
    {
        let guard = cache.lock().unwrap();
        if let Some((names, updated_at)) = guard.as_ref() {
            if updated_at.elapsed() < LAN_INTERFACES_CACHE_TTL {
                return names.clone();
            }
        }
    }
    let names = available_lan_interfaces();
    *cache.lock().unwrap() = Some((names.clone(), Instant::now()));
    names
}

pub fn validate_existing_lan_interface(name: &str) -> Result<(), String> {
    validate_lan_interface_name(name)?;
    if !std::path::Path::new("/sys/class/net").join(name).is_dir() {
        return Err(format!("LAN 接口不存在：{name}"));
    }
    Ok(())
}

fn capture_rule_tokens(line: &str) -> Option<Vec<String>> {
    // Our rules contain no quoted arguments. Do not interpret arbitrary shell
    // syntax from other applications' iptables output. Command receives argv.
    if line.contains(['\"', '\\', '\'']) {
        return None;
    }
    let tokens: Vec<_> = line.split_ascii_whitespace().map(str::to_owned).collect();
    (tokens.len() >= 4 && tokens[0] == "-A").then_some(tokens)
}

fn targets_capture_chain(rule: &[String], chain: &str) -> bool {
    rule.windows(2)
        .any(|pair| matches!(pair[0].as_str(), "-j" | "-g") && pair[1] == chain)
}

/// Recognize only the complete untagged QUIC rule emitted by older releases.
/// Optional options are the defaults added by `iptables -S`, not extra matches.
fn legacy_quic_interface(rule: &[String], native: bool) -> Option<String> {
    if rule.get(1)?.as_str() != "FORWARD" {
        return None;
    }
    let mut parts = BTreeMap::new();
    let mut index = 2;
    while index < rule.len() {
        let mut key = rule[index].as_str();
        index += 1;
        if key == "!" {
            if rule.get(index)?.as_str() != "-o" {
                return None;
            }
            key = "! -o";
            index += 1;
        }
        if !matches!(
            key,
            "-i" | "! -o" | "-p" | "-d" | "-m" | "--dport" | "-j" | "--reject-with"
        ) {
            return None;
        }
        let value = rule.get(index)?.as_str();
        index += 1;
        if parts.insert(key, value).is_some() {
            return None;
        }
    }
    let interface = *parts.get("-i")?;
    if validate_lan_interface_name(interface).is_err()
        || parts.remove("-p")? != "udp"
        || parts.remove("--dport")? != "443"
        || parts.remove("-j")? != "REJECT"
        || parts.remove("-m").is_some_and(|value| value != "udp")
        || parts
            .remove("--reject-with")
            .is_some_and(|value| value != "icmp-port-unreachable")
    {
        return None;
    }
    parts.remove("-i");
    if native {
        if parts.remove("-d")? != "198.19.240.0/20" {
            return None;
        }
    } else if parts.remove("! -o")? != interface {
        return None;
    }
    parts.is_empty().then(|| interface.to_owned())
}

#[derive(Default, Clone)]
struct CaptureCleanup {
    nat: Vec<Vec<String>>,
    filter: Vec<Vec<String>>,
}

fn capture_cleanup_plan(nat: &str, filter: &str, native: bool) -> CaptureCleanup {
    let chain = if native { "MERIDIAN_NATIVE" } else { MIHOMO_CHAIN };
    let mut plan = CaptureCleanup::default();
    let mut legacy_interfaces: BTreeMap<String, usize> = BTreeMap::new();
    for line in nat.lines().take(MAX_CAPTURE_RULES) {
        let Some(rule) = capture_rule_tokens(line) else {
            continue;
        };
        if !targets_capture_chain(&rule, chain) {
            continue;
        }
        if let Some(interface) = rule.windows(2).find_map(|pair| {
            (pair[0] == "-i" && validate_lan_interface_name(&pair[1]).is_ok())
                .then(|| pair[1].clone())
        }) {
            *legacy_interfaces.entry(interface).or_default() += 1;
        }
        plan.nat.push(rule);
    }
    for line in filter.lines().take(MAX_CAPTURE_RULES) {
        let Some(rule) = capture_rule_tokens(line) else {
            continue;
        };
        if !native && targets_capture_chain(&rule, MIHOMO_QUIC_CHAIN) {
            plan.filter.push(rule);
        } else if let Some(interface) = legacy_quic_interface(&rule, native) {
            // Old releases did not tag REJECT rules. Require an owned NAT
            // reference on the same interface, and remove at most one per
            // reference. Never sweep other interfaces' generic QUIC policy.
            if let Some(count) = legacy_interfaces.get_mut(&interface) {
                if *count > 0 {
                    *count -= 1;
                    plan.filter.push(rule);
                }
            }
        }
    }
    plan
}

fn capture_rule_snapshot_with(
    table: &str,
    deadline: Instant,
    run: &mut impl FnMut(&[&str], Instant) -> Result<FirewallOutput, String>,
) -> Result<String, String> {
    let output = run(&["-t", table, "-S"], deadline)
        .map_err(|error| format!("读取 {table} 防火墙规则失败：{error}"))?;
    if !output.status.success() {
        return Err(format!("读取 {table} 防火墙规则失败（{}）", output.status));
    }
    let snapshot =
        String::from_utf8(output.stdout).map_err(|_| format!("{table} 防火墙规则包含无效文本"))?;
    if snapshot.lines().count() > MAX_CAPTURE_RULES {
        return Err(format!(
            "{table} 防火墙规则超过 {MAX_CAPTURE_RULES} 行，未执行清理"
        ));
    }
    Ok(snapshot)
}

fn capture_rule_snapshot(table: &str) -> Result<String, String> {
    capture_rule_snapshot_with(
        table,
        Instant::now() + IPTABLES_COMMAND_TIMEOUT,
        &mut iptables_output,
    )
}

fn snapshot_has_chain(snapshot: &str, chain: &str) -> bool {
    snapshot.lines().any(|line| {
        let mut tokens = line.split_ascii_whitespace();
        matches!(tokens.next(), Some("-N" | "-P")) && tokens.next() == Some(chain)
    })
}

fn record_cleanup_error(errors: &mut Vec<String>, error: String) {
    if errors.len() < 8 && !errors.contains(&error) {
        errors.push(error);
    }
}

fn clear_capture_rules_with(
    native: bool,
    run: &mut impl FnMut(&[&str], Instant) -> Result<FirewallOutput, String>,
) -> Result<(), String> {
    let deadline = Instant::now() + CAPTURE_OPERATION_TIMEOUT;
    // Both successful snapshots are required before any mutation. A failed
    // read is unknown state, never an empty or already-clean firewall.
    let nat = capture_rule_snapshot_with("nat", deadline, run)?;
    let filter = capture_rule_snapshot_with("filter", deadline, run)?;
    let plan = capture_cleanup_plan(&nat, &filter, native);
    let mut errors = Vec::new();
    // Remove legacy REJECTs while the NAT snapshot still proves ownership.
    // Each deletion uses an exact snapshot rule, never a moving rule number.
    for (table, rules) in [("filter", &plan.filter), ("nat", &plan.nat)] {
        for original in rules {
            let mut rule = original.clone();
            rule[0] = "-D".into();
            let args: Vec<&str> = ["-t", table]
                .into_iter()
                .chain(rule.iter().map(String::as_str))
                .collect();
            match run(&args, deadline) {
                Ok(output) if output.status.success() => {}
                Ok(output) => record_cleanup_error(
                    &mut errors,
                    format!("删除 {table} 接管规则失败（{}）", output.status),
                ),
                Err(error) => record_cleanup_error(&mut errors, error),
            }
            if Instant::now() >= deadline {
                record_cleanup_error(&mut errors, "防火墙清理超时".into());
                break;
            }
        }
        if table == "filter" && !rules.is_empty() {
            match capture_rule_snapshot_with("filter", deadline, run) {
                Ok(snapshot) => {
                    let remaining: BTreeSet<_> =
                        snapshot.lines().filter_map(capture_rule_tokens).collect();
                    if rules.iter().any(|rule| remaining.contains(rule)) {
                        record_cleanup_error(&mut errors, "filter 接管规则清理后仍存在".into());
                    }
                }
                Err(error) => record_cleanup_error(&mut errors, error),
            }
            // Keep the NAT ownership evidence if a legacy untagged REJECT
            // could remain. Removing NAT first would make a later retry
            // unable to distinguish that rule from another application's.
            if !errors.is_empty() {
                return Err(errors.join("；"));
            }
        }
    }
    let chain = if native { "MERIDIAN_NATIVE" } else { MIHOMO_CHAIN };
    for (table, target, snapshot) in [("filter", MIHOMO_QUIC_CHAIN, &filter), ("nat", chain, &nat)]
    {
        if (native && table == "filter") || !snapshot_has_chain(snapshot, target) {
            continue;
        }
        for action in ["-F", "-X"] {
            match run(&["-t", table, action, target], deadline) {
                Ok(output) if output.status.success() => {}
                Ok(output) => record_cleanup_error(
                    &mut errors,
                    format!("清理专用链 {target} 失败（{}）", output.status),
                ),
                Err(error) => record_cleanup_error(&mut errors, error),
            }
        }
    }
    // Verify both the owned chains and every previously proven owned rule.
    // A legacy QUIC rule loses its ownership evidence once NAT is removed.
    for (table, rules) in [("filter", &plan.filter), ("nat", &plan.nat)] {
        match capture_rule_snapshot_with(table, deadline, run) {
            Ok(snapshot) => {
                let remaining: BTreeSet<_> =
                    snapshot.lines().filter_map(capture_rule_tokens).collect();
                if rules.iter().any(|rule| remaining.contains(rule)) {
                    record_cleanup_error(&mut errors, format!("{table} 接管规则清理后仍存在"));
                }
                let target = if table == "nat" {
                    chain
                } else {
                    MIHOMO_QUIC_CHAIN
                };
                if (table == "nat" || !native) && snapshot_has_chain(&snapshot, target) {
                    record_cleanup_error(&mut errors, format!("专用链 {target} 清理后仍存在"));
                }
            }
            Err(error) => record_cleanup_error(&mut errors, error),
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("；"))
    }
}

fn clear_capture_rules(native: bool) -> Result<(), String> {
    if !native {
        invalidate_mihomo_redirect_cache();
    }
    let result = clear_capture_rules_with(native, &mut iptables_output);
    if !native {
        invalidate_mihomo_redirect_cache();
    }
    result
}

/// Remove only this program's redirect chains, on every previously used interface.
pub fn disable_all_mihomo_redirects() -> Result<(), String> {
    capture_mutation_with(capture_mutation_lock(), || {
        disable_ipv6_dns_guard();
        clear_capture_rules(false)
    })
}

pub fn is_mihomo_redirect_enabled_checked(lan_if: &str) -> Result<bool, String> {
    validate_lan_interface_name(lan_if)?;
    let enabled = capture_rule_snapshot("nat")?
        .lines()
        .filter_map(capture_rule_tokens)
        .any(|rule| {
            rule[1] == "PREROUTING"
                && targets_capture_chain(&rule, MIHOMO_CHAIN)
                && rule
                    .windows(2)
                    .any(|pair| pair[0] == "-i" && pair[1] == lan_if)
        });
    record_mihomo_redirect_cache(lan_if, enabled);
    Ok(enabled)
}

pub async fn disable_all_mihomo_redirects_async() -> Result<(), String> {
    capture_mutation_async_with(capture_mutation_lock(), || {
        disable_ipv6_dns_guard();
        clear_capture_rules(false)
    })
    .await
}

pub const FAKE_IP_CIDR: &str = "198.18.0.0/16";

pub fn sr7410_rps_cpu_mask(online_cpus: usize) -> String {
    let count = online_cpus.clamp(2, 8);
    format!("{:x}", (1u32 << count) - 1)
}

fn write_sys_value_if_changed(path: &std::path::Path, desired: &str) -> bool {
    if !path.exists() {
        return false;
    }
    if let Ok(current) = std::fs::read_to_string(path) {
        if current.trim() == desired {
            return false;
        }
    }
    std::fs::write(path, desired).is_ok()
}

/// Apply ZTE SR7410 kernel network optimizations (only when SR7410 exclusive mode is enabled):
/// - RPS/RFS across all online CPU cores so NET_RX SoftIRQs do not pin CPU0 at ~120-170 Mbps
/// - 4 MiB UDP/socket rmem_max/wmem_max for QUIC/Hysteria2 throughput
/// - PPPoE MTU probing, TFO, backlog, and ppp0 tx_queue_len (>= 128)
pub fn apply_sr7410_network_tuning(lan_if: &str) {
    if !crate::platform::sr7410_enabled() {
        return;
    }
    let sysctls = [
        ("/proc/sys/net/core/rmem_max", "4194304"),
        ("/proc/sys/net/core/wmem_max", "4194304"),
        ("/proc/sys/net/core/netdev_max_backlog", "2048"),
        ("/proc/sys/net/ipv4/tcp_mtu_probing", "1"),
        ("/proc/sys/net/ipv4/tcp_fastopen", "3"),
        ("/proc/sys/net/core/rps_sock_flow_entries", "4096"),
    ];
    let mut changed = 0usize;
    for (path, value) in sysctls {
        if write_sys_value_if_changed(std::path::Path::new(path), value) {
            changed += 1;
        }
    }
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2);
    let mask = sr7410_rps_cpu_mask(cpus);
    let mut ifaces: Vec<&str> = vec!["eth0", "eth1", "br0", "ppp0"];
    if !lan_if.is_empty()
        && validate_lan_interface_name(lan_if).is_ok()
        && !ifaces.contains(&lan_if)
    {
        ifaces.push(lan_if);
    }
    for iface in ifaces {
        let rps_path = format!("/sys/class/net/{iface}/queues/rx-0/rps_cpus");
        let flow_path = format!("/sys/class/net/{iface}/queues/rx-0/rps_flow_cnt");
        if write_sys_value_if_changed(std::path::Path::new(&rps_path), &mask) {
            changed += 1;
        }
        if write_sys_value_if_changed(std::path::Path::new(&flow_path), "1024") {
            changed += 1;
        }
    }
    let ppp_qlen = std::path::Path::new("/sys/class/net/ppp0/tx_queue_len");
    if let Ok(cur) = std::fs::read_to_string(ppp_qlen) {
        if cur.trim().parse::<u32>().is_ok_and(|v| v < 128) && std::fs::write(ppp_qlen, "128").is_ok()
        {
            changed += 1;
        }
    }
    if changed > 0 {
        eprintln!(
            "[sys] SR7410 network tuning applied ({changed} updates, RPS mask=0x{mask}, UDP buf=4MiB)"
        );
    }
}

/// Reset RPS/RFS overrides when SR7410 exclusive mode is disabled.
pub fn reset_sr7410_network_tuning(lan_if: &str) {
    let _ = write_sys_value_if_changed(
        std::path::Path::new("/proc/sys/net/core/rps_sock_flow_entries"),
        "0",
    );
    let mut ifaces: Vec<&str> = vec!["eth0", "eth1", "br0", "ppp0"];
    if !lan_if.is_empty()
        && validate_lan_interface_name(lan_if).is_ok()
        && !ifaces.contains(&lan_if)
    {
        ifaces.push(lan_if);
    }
    for iface in ifaces {
        let _ = write_sys_value_if_changed(
            std::path::Path::new(&format!("/sys/class/net/{iface}/queues/rx-0/rps_cpus")),
            "0",
        );
        let _ = write_sys_value_if_changed(
            std::path::Path::new(&format!("/sys/class/net/{iface}/queues/rx-0/rps_flow_cnt")),
            "0",
        );
    }
}

pub async fn enable_mihomo_redirect_with_options_async(
    lan_if: String,
    dns_port: u16,
    redir_port: u16,
    bypass_clients: Vec<String>,
    ipv6_dns_guard: bool,
    fake_ip_only: bool,
) -> Result<(), String> {
    capture_mutation_async_with(capture_mutation_lock(), move || {
        enable_mihomo_redirect_unlocked(
            &lan_if,
            dns_port,
            redir_port,
            &bypass_clients,
            ipv6_dns_guard,
            fake_ip_only,
        )
    })
    .await
}

/// Repair firmware-removed or incomplete owned rules without restarting a core.
/// Check and repair share the same mutation lock as ordinary capture changes.
pub async fn ensure_mihomo_redirect_with_options_async(
    lan_if: String,
    dns_port: u16,
    redir_port: u16,
    bypass_clients: Vec<String>,
    ipv6_dns_guard: bool,
    fake_ip_only: bool,
) -> Result<(), String> {
    capture_mutation_async_with(capture_mutation_lock(), move || {
        validate_existing_lan_interface(&lan_if)?;
        let deadline = Instant::now() + CAPTURE_OPERATION_TIMEOUT;
        let nat = capture_rule_snapshot_with("nat", deadline, &mut iptables_output)?;
        let filter = capture_rule_snapshot_with("filter", deadline, &mut iptables_output)?;
        if mihomo_redirect_snapshot_complete_with_options(
            &nat,
            &filter,
            &lan_if,
            dns_port,
            redir_port,
            &bypass_clients,
            fake_ip_only,
        ) {
            record_mihomo_redirect_cache(&lan_if, true);
            if ipv6_dns_guard {
                let _ = enable_ipv6_dns_guard(&lan_if);
            } else {
                disable_ipv6_dns_guard();
            }
            return Ok(());
        }
        enable_mihomo_redirect_unlocked(
            &lan_if,
            dns_port,
            redir_port,
            &bypass_clients,
            ipv6_dns_guard,
            fake_ip_only,
        )
    })
    .await
}

fn normalize_capture_rule(rule: Vec<String>) -> Vec<String> {
    let protocol = rule
        .windows(2)
        .find_map(|pair| (pair[0] == "-p").then(|| pair[1].clone()));
    let mut normalized = Vec::new();
    let mut index = 0;
    while index < rule.len() {
        // iptables -S adds these protocol/default options on some firmware.
        if index + 1 < rule.len()
            && ((rule[index] == "-m"
                && matches!(rule[index + 1].as_str(), "tcp" | "udp")
                && protocol.as_deref() == Some(rule[index + 1].as_str()))
                || (rule[index] == "--reject-with" && rule[index + 1] == "icmp-port-unreachable"))
        {
            index += 2;
        } else {
            normalized.push(rule[index].clone());
            index += 1;
        }
    }
    normalized
}

#[cfg(test)]
fn mihomo_redirect_snapshot_complete(
    nat: &str,
    filter: &str,
    lan_if: &str,
    dns_port: u16,
    redir_port: u16,
) -> bool {
    mihomo_redirect_snapshot_complete_with_options(
        nat,
        filter,
        lan_if,
        dns_port,
        redir_port,
        &[],
        false,
    )
}

fn mihomo_redirect_snapshot_complete_with_options(
    nat: &str,
    filter: &str,
    lan_if: &str,
    dns_port: u16,
    redir_port: u16,
    bypass_clients: &[String],
    fake_ip_only: bool,
) -> bool {
    if validate_lan_interface_name(lan_if).is_err()
        || !snapshot_has_chain(nat, MIHOMO_CHAIN)
        || !snapshot_has_chain(filter, MIHOMO_QUIC_CHAIN)
    {
        return false;
    }
    let parse = |line: &str| capture_rule_tokens(line).map(normalize_capture_rule);
    let nat_rules: Vec<_> = nat.lines().filter_map(parse).collect();
    let filter_rules: Vec<_> = filter.lines().filter_map(parse).collect();
    let expected = |line: String| {
        line.split_ascii_whitespace()
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    let mut expected_nat = Vec::new();
    let mut expected_filter = Vec::new();
    for raw in bypass_clients {
        let Ok(client) = validate_bypass_client(raw) else {
            return false;
        };
        match client {
            BypassClient::Ipv4(ip) => {
                expected_nat.push(expected(format!("-A {MIHOMO_CHAIN} -s {ip}/32 -j RETURN")));
                expected_filter.push(expected(format!("-A {MIHOMO_QUIC_CHAIN} -s {ip}/32 -j RETURN")));
            }
            BypassClient::Mac(mac) => {
                let mac_upper = mac.to_ascii_uppercase();
                expected_nat.push(expected(format!(
                    "-A {MIHOMO_CHAIN} -m mac --mac-source {mac_upper} -j RETURN"
                )));
                expected_filter.push(expected(format!(
                    "-A {MIHOMO_QUIC_CHAIN} -m mac --mac-source {mac_upper} -j RETURN"
                )));
            }
        }
    }
    for protocol in ["udp", "tcp"] {
        expected_nat.push(expected(format!(
            "-A {MIHOMO_CHAIN} -p {protocol} --dport 53 -j REDIRECT --to-ports {dns_port}"
        )));
    }
    if fake_ip_only {
        expected_nat.push(expected(format!(
            "-A {MIHOMO_CHAIN} -d {FAKE_IP_CIDR} -p tcp -j REDIRECT --to-ports {redir_port}"
        )));
        expected_filter.push(expected(format!(
            "-A {MIHOMO_QUIC_CHAIN} -d {FAKE_IP_CIDR} -p udp --dport 443 -j REJECT"
        )));
    } else {
        for cidr in [
            "0.0.0.0/8",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "224.0.0.0/4",
            "240.0.0.0/4",
        ] {
            expected_nat.push(expected(format!("-A {MIHOMO_CHAIN} -d {cidr} -j RETURN")));
        }
        expected_nat.push(expected(format!(
            "-A {MIHOMO_CHAIN} -p tcp -j REDIRECT --to-ports {redir_port}"
        )));
        expected_filter.push(expected(format!(
            "-A {MIHOMO_QUIC_CHAIN} -p udp --dport 443 -j REJECT"
        )));
    }
    let owned_nat: Vec<_> = nat_rules
        .iter()
        .filter(|rule| rule[1] == MIHOMO_CHAIN)
        .cloned()
        .collect();
    let nat_references: Vec<_> = nat_rules
        .into_iter()
        .filter(|rule| targets_capture_chain(rule, MIHOMO_CHAIN))
        .collect();
    let owned_filter: Vec<_> = filter_rules
        .iter()
        .filter(|rule| rule[1] == MIHOMO_QUIC_CHAIN)
        .cloned()
        .collect();
    let filter_references: Vec<_> = filter_rules
        .into_iter()
        .filter(|rule| targets_capture_chain(rule, MIHOMO_QUIC_CHAIN))
        .collect();
    owned_nat == expected_nat
        && nat_references
            == [expected(format!(
                "-A PREROUTING -i {lan_if} -j {MIHOMO_CHAIN}"
            ))]
        && owned_filter == expected_filter
        && filter_references
            == [expected(format!(
                "-A FORWARD -i {lan_if} ! -o {lan_if} -j {MIHOMO_QUIC_CHAIN}"
            ))]
}

pub async fn is_mihomo_redirect_enabled_async(lan_if: String) -> Result<bool, String> {
    tokio::task::spawn_blocking(move || is_mihomo_redirect_enabled_checked(&lan_if))
        .await
        .map_err(|_| "防火墙状态任务失败".to_string())?
}

pub async fn is_mihomo_redirect_enabled_cached_async(lan_if: String) -> Result<bool, String> {
    validate_lan_interface_name(&lan_if)?;
    if let Some((cached_if, enabled, updated_at)) = redirect_status_cache().lock().unwrap().as_ref()
    {
        if cached_if == &lan_if && updated_at.elapsed() < REDIRECT_STATUS_CACHE_TTL {
            return Ok(*enabled);
        }
    }
    is_mihomo_redirect_enabled_async(lan_if).await
}

#[cfg(test)]
pub fn enable_mihomo_redirect(lan_if: &str, dns_port: u16, redir_port: u16) -> Result<(), String> {
    capture_mutation_with(capture_mutation_lock(), || {
        enable_mihomo_redirect_unlocked(lan_if, dns_port, redir_port, &[], false, false)
    })
}

fn enable_mihomo_redirect_unlocked(
    lan_if: &str,
    dns_port: u16,
    redir_port: u16,
    bypass_clients: &[String],
    ipv6_dns_guard: bool,
    fake_ip_only: bool,
) -> Result<(), String> {
    // Reject stale/missing interfaces before even reading or changing iptables.
    validate_existing_lan_interface(lan_if)?;
    let parsed_bypass: Vec<BypassClient> = bypass_clients
        .iter()
        .map(|raw| validate_bypass_client(raw))
        .collect::<Result<_, _>>()?;
    clear_capture_rules(true)?;
    clear_capture_rules(false)?;
    if !run_iptables(&["-t", "nat", "-N", MIHOMO_CHAIN]) {
        return Err("创建 Mihomo iptables 链失败（需要 root 权限和 NAT 支持）".into());
    }

    let dns = dns_port.to_string();
    let redir = redir_port.to_string();
    let mut ok = true;
    ok &= run_iptables(&["-t", "filter", "-N", MIHOMO_QUIC_CHAIN]);
    for client in &parsed_bypass {
        match client {
            BypassClient::Ipv4(ip) => {
                let src = format!("{ip}/32");
                ok &= run_iptables(&["-t", "nat", "-A", MIHOMO_CHAIN, "-s", &src, "-j", "RETURN"]);
                ok &= run_iptables(&[
                    "-t",
                    "filter",
                    "-A",
                    MIHOMO_QUIC_CHAIN,
                    "-s",
                    &src,
                    "-j",
                    "RETURN",
                ]);
            }
            BypassClient::Mac(mac) => {
                let mac_upper = mac.to_ascii_uppercase();
                ok &= run_iptables(&[
                    "-t",
                    "nat",
                    "-A",
                    MIHOMO_CHAIN,
                    "-m",
                    "mac",
                    "--mac-source",
                    &mac_upper,
                    "-j",
                    "RETURN",
                ]);
                ok &= run_iptables(&[
                    "-t",
                    "filter",
                    "-A",
                    MIHOMO_QUIC_CHAIN,
                    "-m",
                    "mac",
                    "--mac-source",
                    &mac_upper,
                    "-j",
                    "RETURN",
                ]);
            }
        }
    }
    if fake_ip_only {
        ok &= run_iptables(&[
            "-t",
            "filter",
            "-A",
            MIHOMO_QUIC_CHAIN,
            "-d",
            FAKE_IP_CIDR,
            "-p",
            "udp",
            "--dport",
            "443",
            "-j",
            "REJECT",
        ]);
    } else {
        ok &= run_iptables(&[
            "-t",
            "filter",
            "-A",
            MIHOMO_QUIC_CHAIN,
            "-p",
            "udp",
            "--dport",
            "443",
            "-j",
            "REJECT",
        ]);
    }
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
    if fake_ip_only {
        ok &= run_iptables(&[
            "-t",
            "nat",
            "-A",
            MIHOMO_CHAIN,
            "-d",
            FAKE_IP_CIDR,
            "-p",
            "tcp",
            "-j",
            "REDIRECT",
            "--to-ports",
            &redir,
        ]);
    } else {
        for cidr in [
            "0.0.0.0/8",
            "10.0.0.0/8",
            "100.64.0.0/10",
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
    }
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
        "-I",
        "FORWARD",
        "1",
        "-i",
        lan_if,
        "!",
        "-o",
        lan_if,
        "-j",
        MIHOMO_QUIC_CHAIN,
    ]);

    if !ok {
        return Err(match clear_capture_rules(false) {
            Ok(()) => "写入 Mihomo 防火墙规则失败，变更已清理".into(),
            Err(error) => format!("写入 Mihomo 防火墙规则失败；清理失败：{error}"),
        });
    }
    if ipv6_dns_guard {
        if let Err(err) = enable_ipv6_dns_guard(lan_if) {
            eprintln!("[sys] warn: {err}");
        }
    } else {
        disable_ipv6_dns_guard();
    }
    record_mihomo_redirect_cache(lan_if, true);
    Ok(())
}

/// Cleanly remove all MERIDIAN_NATIVE transparent proxy iptables rules (idempotent, safe to call anytime).
pub fn disable_tproxy(_lan_if: &str) -> Result<(), String> {
    capture_mutation_with(capture_mutation_lock(), || clear_capture_rules(true))
}

pub async fn disable_tproxy_async(_lan_if: String) -> Result<(), String> {
    capture_mutation_async_with(capture_mutation_lock(), || clear_capture_rules(true)).await
}

#[cfg(test)]
#[path = "sys_firewall_tests.rs"]
mod firewall_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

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
        assert_eq!(MIHOMO_CHAIN, "MERIDIAN_NAT");
        assert_ne!(MIHOMO_CHAIN, "MERIDIAN_NATIVE");
    }

    #[test]
    fn concrete_lan_interface_names_have_no_patterns_or_aliases() {
        for name in ["br0", "br-lan", "eth0.100", "_lan", "123456789012345"] {
            assert!(validate_lan_interface_name(name).is_ok(), "{name}");
        }
        for name in [
            "",
            "lo",
            ".",
            "..",
            ".lan",
            "-lan",
            "br+",
            "br*",
            "br 0",
            "br\t0",
            "br\n0",
            "eth0:1",
            "../br0",
            "br/0",
            "桥0",
            "1234567890123456",
        ] {
            assert!(validate_lan_interface_name(name).is_err(), "{name:?}");
            // These calls stop at pure validation, so no real iptables runs.
            assert!(enable_mihomo_redirect(name, 15354, 12346).is_err());
        }
        assert!(available_lan_interfaces()
            .windows(2)
            .all(|pair| pair[0] < pair[1]));
        assert!(available_lan_interfaces()
            .iter()
            .all(|name| validate_lan_interface_name(name).is_ok()));
    }

    #[test]
    fn capture_cleanup_correlates_old_interfaces_without_sweeping_other_quic_rules() {
        let nat = "-N MERIDIAN_NAT\n\
            -A PREROUTING -i old-lan -j MERIDIAN_NAT\n\
            -A PREROUTING -i br0 -j MERIDIAN_NAT\n\
            -A PREROUTING -i eth9 -j OTHER_APP\n\
            -A PREROUTING -i br0 -j MERIDIAN_NATIVE\n";
        let filter = "-A FORWARD -i old-lan ! -o old-lan -p udp -m udp --dport 443 -j REJECT --reject-with icmp-port-unreachable\n\
            -A FORWARD -i br0 ! -o br0 -p udp --dport 443 -j REJECT\n\
            -A FORWARD -i br0 ! -o br0 -p udp --dport 443 -j REJECT\n\
            -A FORWARD -i eth9 ! -o eth9 -p udp --dport 443 -j REJECT\n\
            -A FORWARD -s 192.168.1.2/32 -i old-lan ! -o old-lan -p udp --dport 443 -j REJECT\n\
            -A INPUT -j SMARTHOME\n\
            -A INPUT -j MERIDIAN_ACCESS\n";
        let plan = capture_cleanup_plan(nat, filter, false);
        assert_eq!(plan.nat.len(), 2);
        assert_eq!(plan.filter.len(), 2);
        assert!(plan.filter[0].iter().any(|value| value == "old-lan"));
        assert!(plan.filter[1].iter().any(|value| value == "br0"));
        assert!(!plan.nat.iter().flatten().any(|value| value == "MERIDIAN_NATIVE"));
    }

    #[test]
    fn owned_quic_chain_cleanup_works_even_after_nat_reference_is_gone() {
        let filter = "-A FORWARD -i old-lan ! -o old-lan -j MERIDIAN_QUIC\n\
            -A CUSTOM -g MERIDIAN_QUIC\n\
            -A FORWARD -i br9 -p udp --dport 443 -j REJECT\n\
            -A FORWARD -m comment --comment \"MERIDIAN_QUIC example\" -j OTHER_APP\n";
        let plan = capture_cleanup_plan("", filter, false);
        assert!(plan.nat.is_empty());
        assert_eq!(plan.filter.len(), 2);
        assert!(plan
            .filter
            .iter()
            .all(|rule| targets_capture_chain(rule, MIHOMO_QUIC_CHAIN)));
    }

    #[test]
    fn capture_cleanup_is_bounded_and_recognizes_native_legacy_output() {
        let nat = "-A PREROUTING -i br-lan -j MERIDIAN_NATIVE\n";
        let filter = "-A FORWARD -d 198.19.240.0/20 -i br-lan -p udp -m udp --dport 443 -j REJECT --reject-with icmp-port-unreachable\n\
            -A FORWARD -d 198.19.240.0/20 -i other-lan -p udp -m udp --dport 443 -j REJECT --reject-with icmp-port-unreachable\n";
        let plan = capture_cleanup_plan(nat, filter, true);
        assert_eq!(plan.nat.len(), 1);
        assert_eq!(plan.filter.len(), 1);
        let oversized = nat.repeat(MAX_CAPTURE_RULES + 10);
        assert_eq!(
            capture_cleanup_plan(&oversized, "", true).nat.len(),
            MAX_CAPTURE_RULES
        );
    }

    #[test]
    fn bypass_client_validation_and_arp_and_ipv6_parsers() {
        assert_eq!(
            validate_bypass_client("192.0.2.20").unwrap(),
            BypassClient::Ipv4("192.0.2.20".parse().unwrap())
        );
        assert_eq!(
            validate_bypass_client("AA:BB:CC:DD:EE:FF").unwrap(),
            BypassClient::Mac("aa:bb:cc:dd:ee:ff".into())
        );
        assert!(validate_bypass_client("0.0.0.0").is_err());
        assert!(validate_bypass_client("00:00:00:00:00:00").is_err());
        assert!(validate_bypass_client("not-an-ip").is_err());

        let arp = "IP address       HW type     Flags       HW address            Mask     Device\n\
                   192.0.2.20       0x1         0x2         aa:bb:cc:dd:ee:ff     *        br0\n\
                   192.0.2.21       0x1         0x0         00:00:00:00:00:00     *        br0\n\
                   192.0.2.22       0x1         0x2         11:22:33:44:55:66     *        wan0\n";
        let clients = parse_proc_net_arp(arp, "br0");
        assert_eq!(clients.len(), 1);
        assert_eq!(clients[0].ip, "192.0.2.20");
        assert_eq!(clients[0].mac, "aa:bb:cc:dd:ee:ff");
        assert!(clients[0].reachable);

        let if_inet6 = "fe800000000000000000000000000001 05 40 20 80 br0\n\
                        240e0000000000000000000000000001 05 40 00 80 br0\n";
        assert!(parse_lan_has_global_ipv6(if_inet6, "br0"));
        assert!(!parse_lan_has_global_ipv6(
            "fe800000000000000000000000000001 05 40 20 80 br0\n",
            "br0"
        ));
    }

    #[test]
    fn fake_ip_only_redirect_snapshot_matches_selective_capture() {
        let nat = "-P PREROUTING ACCEPT\n\
            -N MERIDIAN_NAT\n\
            -A PREROUTING -i br0 -j MERIDIAN_NAT\n\
            -A MERIDIAN_NAT -p udp -m udp --dport 53 -j REDIRECT --to-ports 15354\n\
            -A MERIDIAN_NAT -p tcp -m tcp --dport 53 -j REDIRECT --to-ports 15354\n\
            -A MERIDIAN_NAT -d 198.18.0.0/16 -p tcp -m tcp -j REDIRECT --to-ports 12346\n";
        let filter = "-P FORWARD ACCEPT\n\
            -N MERIDIAN_QUIC\n\
            -A FORWARD -i br0 ! -o br0 -j MERIDIAN_QUIC\n\
            -A MERIDIAN_QUIC -d 198.18.0.0/16 -p udp -m udp --dport 443 -j REJECT --reject-with icmp-port-unreachable\n";
        assert!(mihomo_redirect_snapshot_complete_with_options(
            nat, filter, "br0", 15354, 12346, &[], true
        ));
        assert!(!mihomo_redirect_snapshot_complete_with_options(
            nat, filter, "br0", 15354, 12346, &[], false
        ));
    }

    #[test]
    fn sr7410_rps_cpu_mask_covers_online_cores() {
        assert_eq!(sr7410_rps_cpu_mask(1), "3");
        assert_eq!(sr7410_rps_cpu_mask(2), "3");
        assert_eq!(sr7410_rps_cpu_mask(4), "f");
    }
}
