//! Fixed loopback SSH login shell. No executable, command or target is accepted.
//! Firmware service parents can block SIGINT across fork/exec. Reset only this
//! new login process; the existing SSH listener and other sessions are untouched.
use std::io;
use std::os::unix::process::CommandExt;
use std::process::{self, Command};

fn connection_allowed(connection: &str) -> bool {
    let fields: Vec<&str> = connection.split_ascii_whitespace().collect();
    fields.len() == 4
        && matches!(fields[0], "127.0.0.1" | "::1")
        && fields[1].bytes().all(|byte| byte.is_ascii_digit())
        && fields[1].parse::<u16>().is_ok_and(|port| port != 0)
        && matches!(fields[2], "127.0.0.1" | "::1")
        && fields[3] == "22"
}

fn allowed() -> bool {
    std::env::args_os().count() == 1
        && std::env::var_os("SSH_ORIGINAL_COMMAND").is_none_or(|value| value.is_empty())
        && std::env::var("SSH_CONNECTION").is_ok_and(|value| connection_allowed(&value))
        && unsafe { libc::isatty(0) == 1 && libc::isatty(1) == 1 }
}

fn reset_signals() -> io::Result<()> {
    // This single-threaded helper resets its own dispositions and signal mask
    // immediately before exec. It never signals or changes another process.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = libc::SIG_DFL;
        if libc::sigemptyset(&mut action.sa_mask) != 0 {
            return Err(io::Error::last_os_error());
        }
        for signal in [
            libc::SIGHUP, libc::SIGINT, libc::SIGQUIT, libc::SIGPIPE, libc::SIGTERM,
            libc::SIGCHLD, libc::SIGWINCH, libc::SIGTSTP, libc::SIGTTIN, libc::SIGTTOU,
            libc::SIGALRM, libc::SIGUSR1, libc::SIGUSR2, libc::SIGCONT,
        ] {
            if libc::sigaction(signal, &action, std::ptr::null_mut()) != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        let mut empty: libc::sigset_t = std::mem::zeroed();
        if libc::sigemptyset(&mut empty) != 0
            || libc::sigprocmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut()) != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn main() {
    if !allowed() {
        eprintln!("Web SSH shell denied");
        process::exit(126);
    }
    if reset_signals().is_err() {
        eprintln!("Cannot prepare Web SSH shell signals");
        process::exit(126);
    }
    // Keep the fixed firmware shell. Login initialization and interactive job
    // control are required; no caller-provided command is ever executed here.
    let _error = Command::new("/bin/sh")
        .arg("-il")
        .env("PATH", "/bin:/sbin:/usr/bin:/usr/sbin")
        .env_remove("ENV")
        .env_remove("BASH_ENV")
        .env_remove("SSH_ORIGINAL_COMMAND")
        .exec();
    eprintln!("Cannot start Web SSH shell");
    process::exit(127);
}

#[cfg(test)]
mod tests {
    use super::connection_allowed;

    #[test]
    fn only_fixed_loopback_connections_are_accepted() {
        assert!(connection_allowed("127.0.0.1 40000 127.0.0.1 22"));
        assert!(connection_allowed("::1 40000 ::1 22"));
        for connection in [
            "", "127.0.0.1 40000 127.0.0.1 22 extra",
            "203.0.113.7 40000 127.0.0.1 22", "127.0.0.1 40000 192.0.2.4 22",
            "127.0.0.1 40000 127.0.0.1 2222", "127.0.0.1 bad 127.0.0.1 22",
            "127.0.0.1 0 127.0.0.1 22", "127.0.0.1 65536 127.0.0.1 22",
            "127.0.0.1 +123 127.0.0.1 22", "127.0.0.1 1;id 127.0.0.1 22",
        ] {
            assert!(!connection_allowed(connection), "accepted {connection:?}");
        }
    }
}
