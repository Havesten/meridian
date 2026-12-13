mod access;
mod blocking;
mod config;
mod diagnostics;
mod gzip;
mod mihomo;
mod platform;
mod project;
mod project_update;
mod proxy;
mod quanx;
mod rule_tools;
mod storage;
mod sys;
mod system_metrics;
mod temperature;
mod terminal;
mod traffic;
mod traffic_runtime;
mod web;
mod web_security;

use proxy::AppState;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

fn parse_arg(args: &[String], flag: &str, default: &str) -> String {
    for i in 0..args.len() {
        if args[i] == flag && i + 1 < args.len() {
            return args[i + 1].clone();
        }
    }
    default.to_string()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if let Some(result) = mihomo::MihomoManager::maybe_component_maintenance(&args) {
        return result.map_err(|error| std::io::Error::other(error).into());
    }
    if let Some(result) = project_update::maybe_worker(&args) {
        return result.map_err(|error| std::io::Error::other(error).into());
    }
    if args.iter().any(|arg| arg == "--version") {
        println!("{}", project_update::RELEASE_MARKER);
        return Ok(());
    }
    project_update::recover_after_reboot(&args).map_err(std::io::Error::other)?;

    // 1. Unlock dual-core CPU affinity (critical on SR7410 where dlspeed/dropbear pins CPU 0)
    match sys::unlock_cpu_affinity() {
        Ok(n) => eprintln!("[sys] CPU affinity unlocked across {} cores", n),
        Err(e) => eprintln!("[sys] warn: sched_setaffinity failed: {}", e),
    }

    // 2. Raise open file descriptor limit (default 1024 -> 8192)
    match sys::raise_nofile_limit(8192) {
        Ok(n) => eprintln!("[sys] RLIMIT_NOFILE raised to {}", n),
        Err(e) => eprintln!("[sys] warn: raise RLIMIT_NOFILE failed: {}", e),
    }

    let state_arg = parse_arg(&args, "--state", "");
    let state_path = if state_arg.is_empty() {
        None
    } else {
        Some(state_arg)
    };

    let mihomo_dir_arg = parse_arg(&args, "--mihomo-dir", "");
    let mihomo_home = if mihomo_dir_arg.is_empty() {
        state_path
            .as_deref()
            .and_then(|p| std::path::Path::new(p).parent())
            .map(|p| p.join("mihomo"))
            .unwrap_or_else(|| PathBuf::from("mihomo"))
    } else {
        PathBuf::from(mihomo_dir_arg)
    };

    if args.iter().any(|a| a == "--reset-web-security") {
        web_security::reset(state_path.as_deref())?;
        println!("Web captcha, public access and login lockouts reset; password retained");
        return Ok(());
    }
    // CLI helper: reset Web UI admin password back to default ("admin")
    if args.iter().any(|a| a == "--reset-password") {
        let Some(ref sp) = state_path else {
            eprintln!("[auth] --state <path> is required with --reset-password");
            std::process::exit(1);
        };
        if let Some(mut st) = config::load_saved_state(sp) {
            st.admin_password_hash.clear();
            config::save_state_atomic(sp, &st)?;
            println!(
                "[auth] admin password cleared in {}; open the login page to initialize a new password",
                sp
            );
        } else {
            println!(
                "[auth] no saved state at {}, open the login page to initialize a new password",
                sp
            );
        }
        return Ok(());
    }

    // Retain the existing administrator identity; networking is owned by Mihomo.
    let saved_pw_hash = state_path
        .as_deref()
        .and_then(config::load_saved_state)
        .map(|state| state.admin_password_hash)
        .unwrap_or_default();

    let lan_if = parse_arg(&args, "--lan-if", "br0");
    // Always ensure transparent proxy starts clean (OFF) on boot/restart
    if let Err(error) = sys::disable_tproxy(&lan_if) {
        eprintln!("[sys] startup capture cleanup failed: {error}");
    }
    if let Err(error) = sys::disable_all_mihomo_redirects() {
        eprintln!("[sys] startup core capture cleanup failed: {error}");
    }

    let web_listen: SocketAddr = parse_arg(&args, "--web-listen", "0.0.0.0:9090").parse()?;

    platform::init_from_state_path(state_path.as_deref());
    sys::apply_sr7410_network_tuning(&lan_if);
    let state = Arc::new(AppState::new(saved_pw_hash, state_path));
    let mihomo = Arc::new(mihomo::MihomoManager::new(mihomo_home, lan_if.clone()));

    // Pin Tokio worker threads to 2 (exact match for Dual Cortex-A53)
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;

    let exit_error: Option<String> = rt.block_on(async move {
        if let Err(error) = mihomo.component_boot().await {
            mihomo.component_abort_boot(error.clone());
            eprintln!("[components] startup configuration unavailable: {error}");
        }
        if let Err(e) = mihomo.start_if_enabled().await {
            eprintln!("[mihomo] startup failed: {}", e);
        }

        let st_web = Arc::clone(&state);
        let mihomo_web = Arc::clone(&mihomo);
        let mut web_task = tokio::spawn(async move {
            web::run_web_server(web_listen, st_web, mihomo_web).await
        });

        let mihomo_supervisor = Arc::clone(&mihomo);
        let mihomo_task = tokio::spawn(async move {
            mihomo::run_supervisor(mihomo_supervisor).await;
        });

        let mihomo_quanx = Arc::clone(&mihomo);
        let mihomo_quanx_task = tokio::spawn(async move {
            mihomo::run_quanx_updater(mihomo_quanx).await;
        });
        let traffic_manager = Arc::clone(&mihomo);
        let traffic_task = tokio::spawn(async move {
            traffic_runtime::run_sampler(traffic_manager).await;
        });
        let system_metrics = Arc::clone(&state.system_metrics);
        let metrics_task = tokio::spawn(async move {
            system_metrics::run_sampler(system_metrics).await;
        });
        let ad_block_log_manager = Arc::clone(&mihomo);
        let ad_block_log_task = tokio::spawn(async move {
            ad_block_log_manager.run_ad_block_log_capture().await;
        });

        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        let mut web_failed: Option<String> = None;
        tokio::select! {
            result = &mut web_task => {
                let reason = match result {
                    Ok(Err(e)) => format!("web server fatal error: {e}"),
                    Ok(Ok(())) => "web server exited unexpectedly".to_string(),
                    Err(e) => format!("web server task failed: {e}"),
                };
                eprintln!("[web] {reason}; initiating clean shutdown for watchdog restart.");
                web_failed = Some(reason);
            }
            _ = tokio::signal::ctrl_c() => {
                eprintln!("[sys] SIGINT received, shutting down cleanly.");
            }
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                eprintln!("[sys] SIGTERM received, shutting down cleanly.");
            }
        }
        // Always clean up transparent proxy iptables chain on exit so router traffic is never stranded
        if web_failed.is_none() {
            web_task.abort();
            let _ = web_task.await;
        }
        mihomo_task.abort();
        mihomo_quanx_task.abort();
        traffic_task.abort();
        metrics_task.abort();
        ad_block_log_task.abort();
        let _ = tokio::join!(
            mihomo_task,
            mihomo_quanx_task,
            traffic_task,
            metrics_task,
            ad_block_log_task
        );
        // Accepted mutations own detached tasks so an HTTP timeout cannot
        // cancel a commit. Stop admitting them, then let every transaction
        // finish before removing the firewall or stopping its managed core.
        // In-flight HTTP handlers that reach admission later are rejected.
        web::shutdown_management_operations().await;
        if let Err(error) = sys::disable_tproxy_async(lan_if.clone()).await {
            eprintln!("[sys] shutdown capture cleanup failed: {error}");
        }
        sys::clear_web_firewall();
        mihomo.shutdown().await;
        if let Err(error) = mihomo.ad_block_writer.shutdown().await {
            eprintln!("[storage] could not flush ad records: {error}");
        }
        state.system_metrics.flush().await;
        mihomo.flush_traffic().await;
        web_failed
    });

    if let Some(error) = exit_error {
        return Err(std::io::Error::other(error).into());
    }
    Ok(())
}
