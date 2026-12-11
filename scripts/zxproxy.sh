#!/bin/sh
# Meridian service script for ZTE BE7200 Pro+ (SR7410).
# - Bounded daily service logs with automatic 30-day retention
# - Self-healing: clears owned capture rules after a crash, then restarts
# - Native transparent proxy starts OFF; Mihomo restores its saved LAN redirect setting
# - One-command clean uninstall: /Plugin/zxproxy/zxproxy.sh uninstall

DIR="/Plugin/zxproxy"
BIN="/mnt/usb1_1/zxproxy/meridian"
LOG_DIR="/mnt/usb1_1/zxproxy/logs"
STATE="$DIR/state.json"
# Startup fallback only; the saved backend setting takes precedence.
LAN_IF="${MERIDIAN_LAN_IF:-br0}"
WD_PID="/var/zxproxy-wd.pid"
STOP_FLAG="/var/zxproxy.stop"
HOOK_FILE="/Plugin/dlspeed_rt/dlspeed_monitor.sh"

# Restore the access policy before any proxy listener is started at boot.
case "$1" in
    start|_watchdog)
        if [ -x /Plugin/sr7410-ssh/network-access.sh ]; then
            /Plugin/sr7410-ssh/network-access.sh start || exit 1
        fi
        ;;
esac

valid_capture_interface() (
    LC_ALL=C
    export LC_ALL
    case $1 in ''|lo|[!A-Za-z0-9_]*|*[!A-Za-z0-9_.-]*) return 1 ;; esac
    [ ${#1} -le 15 ]
)

# Use bounded snapshots and exact argv deletion, never eval or shifting rule
# numbers. Legacy untagged REJECTs require a same-interface owned NAT jump.
# New Mihomo QUIC rules use their own chain, so orphaned rules remain identifiable.
cleanup_capture_chain() (
    capture_chain=$1
    capture_quic_chain=$2
    capture_native=$3
    capture_nat=$(iptables -t nat -S 2>/dev/null | awk 'NR > 4096 { exit } { print }')
    capture_filter=$(iptables -t filter -S 2>/dev/null | awk 'NR > 4096 { exit } { print }')
    {
        printf '%s\n' "$capture_nat"
        printf '%s\n' '--MERIDIAN-FILTER--'
        printf '%s\n' "$capture_filter"
    } | LC_ALL=C awk -v chain="$capture_chain" -v quic="$capture_quic_chain" -v native="$capture_native" '
        function valid(name) {
            return length(name) <= 15 && name != "lo" && name ~ /^[A-Za-z0-9_][A-Za-z0-9_.-]*$/
        }
        function targets(target, i) {
            if (target == "") return 0
            for (i=3; i<NF; i++) if (($i == "-j" || $i == "-g") && $(i+1) == target) return 1
            return 0
        }
        function legacy(i, key, value, interface, count) {
            if ($2 != "FORWARD") return ""
            for (key in part) delete part[key]
            for (i=3; i<=NF; i++) {
                key=$i
                if (key == "!") {
                    if ($(++i) != "-o") return ""
                    key="! -o"
                }
                if (key != "-i" && key != "! -o" && key != "-p" && key != "-d" && key != "-m" && key != "--dport" && key != "-j" && key != "--reject-with") return ""
                if (key in part || ++i > NF) return ""
                part[key]=$i
            }
            interface=part["-i"]
            if (!valid(interface) || part["-p"] != "udp" || part["--dport"] != "443" || part["-j"] != "REJECT") return ""
            if (("-m" in part) && part["-m"] != "udp") return ""
            if (("--reject-with" in part) && part["--reject-with"] != "icmp-port-unreachable") return ""
            delete part["-i"]; delete part["-p"]; delete part["--dport"]; delete part["-j"]
            delete part["-m"]; delete part["--reject-with"]
            if (native == "1") {
                if (part["-d"] != "198.19.240.0/20") return ""
                delete part["-d"]
            } else {
                if (part["! -o"] != interface) return ""
                delete part["! -o"]
            }
            count=0; for (key in part) count++
            return count == 0 ? interface : ""
        }
        $0 == "--MERIDIAN-FILTER--" { filtering=1; next }
        $1 != "-A" || NF < 4 || index($0, "\"") || index($0, "\047") || index($0, "\\") { next }
        !filtering && targets(chain) {
            nat[++n]=$0
            for (i=3; i<NF; i++) if ($i == "-i" && valid($(i+1))) { interfaces[$(i+1)]++; break }
            next
        }
        filtering {
            if (targets(quic)) print "filter " $0
            else {
                interface=legacy()
                if (interface != "" && interfaces[interface] > 0) {
                    interfaces[interface]--
                    print "filter " $0
                }
            }
        }
        END { for (i=1; i<=n; i++) print "nat " nat[i] }
    ' | while IFS=' ' read -r capture_table capture_action capture_rule; do
        [ "$capture_action" = '-A' ] || continue
        set -f
        set -- $capture_rule
        iptables -t "$capture_table" -D "$@" 2>/dev/null || :
    done
    if [ -n "$capture_quic_chain" ]; then
        iptables -t filter -F "$capture_quic_chain" 2>/dev/null
        iptables -t filter -X "$capture_quic_chain" 2>/dev/null
    fi
    iptables -t nat -F "$capture_chain" 2>/dev/null
    iptables -t nat -X "$capture_chain" 2>/dev/null
    :
)

cleanup_tproxy() {
    cleanup_capture_chain ZXPROXY '' 1
}

cleanup_mihomo_redirect() {
    cleanup_capture_chain ZXMIHOMO ZXMIHOMO_QUIC 0
}

capture_chain_enabled() {
    iptables -t nat -S 2>/dev/null | LC_ALL=C awk -v chain="$1" '
        $1 == "-A" && $2 == "PREROUTING" { for (i=3; i<NF; i++) if (($i == "-j" || $i == "-g") && $(i+1) == chain) found=1 }
        END { exit !found }
    '
}

cleanup_web_access() {
    while iptables -D INPUT -j SMARTHOME 2>/dev/null; do :; done
    iptables -F SMARTHOME 2>/dev/null
    iptables -X SMARTHOME 2>/dev/null
}

prune_logs() {
    find "$LOG_DIR" -type f -name 'meridian-*.log*' -mtime +30 -exec rm -f {} \; 2>/dev/null
}

log_cleanup_loop() {
    trap 'if [ -n "$CLEANUP_SLEEP" ]; then kill "$CLEANUP_SLEEP" 2>/dev/null || :; fi; exit 0' TERM INT
    while :; do
        prune_logs
        sleep 3600 &
        CLEANUP_SLEEP=$!
        wait "$CLEANUP_SLEEP" || :
        CLEANUP_SLEEP=
    done
}

rotate_log_file() {
    rm -f "$LOG_FILE.2"
    [ ! -f "$LOG_FILE.1" ] || mv "$LOG_FILE.1" "$LOG_FILE.2"
    [ ! -f "$LOG_FILE" ] || mv "$LOG_FILE" "$LOG_FILE.1"
}

open_log_fd() {
    command exec 3>>"$LOG_FILE" || return 1
    LOG_FD_OPEN=1
    return 0
}

close_log_fd() {
    if [ "${LOG_FD_OPEN:-0}" -eq 1 ]; then
        command exec 3>&- || :
        LOG_FD_OPEN=0
    fi
}

log_uptime_sec() {
    if [ -r /proc/uptime ] && read -r _up _ < /proc/uptime; then
        _up=${_up%%.*}
        case $_up in
            ''|*[!0-9]*) return 1 ;;
            *) NOW_SEC=$_up; return 0 ;;
        esac
    fi
    return 1
}

log_writer() {
    # Read the application's pipe with a persistent output descriptor and
    # throttled date checks (at most once per minute via /proc/uptime), so
    # files rotate at day boundaries and size limits without forking `date`
    # or reopening USB storage on every log line.
    LC_ALL=C
    export LC_ALL
    umask 077
    LOG_FILE=
    LOG_BYTES=0
    LOG_DISABLED=0
    LOG_FD_OPEN=0
    TODAY=
    NEXT_DATE_CHECK=0
    LINES_SINCE_DATE=0
    trap 'close_log_fd; exit 0' TERM INT

    while IFS= read -r line || [ -n "$line" ]; do
        NEED_DATE=0
        if [ -z "$TODAY" ]; then
            NEED_DATE=1
        elif log_uptime_sec; then
            [ "$NOW_SEC" -lt "$NEXT_DATE_CHECK" ] || NEED_DATE=1
        else
            LINES_SINCE_DATE=$((LINES_SINCE_DATE + 1))
            [ "$LINES_SINCE_DATE" -lt 64 ] || NEED_DATE=1
        fi
        if [ "$NEED_DATE" -eq 1 ]; then
            TODAY=$(date +%Y-%m-%d)
            LINES_SINCE_DATE=0
            if log_uptime_sec; then
                NEXT_DATE_CHECK=$((NOW_SEC + 60))
            fi
        fi

        NEXT_LOG="$LOG_DIR/meridian-$TODAY.log"
        if [ "$NEXT_LOG" != "$LOG_FILE" ]; then
            close_log_fd
            LOG_FILE=$NEXT_LOG
            LOG_BYTES=0
            [ ! -f "$LOG_FILE" ] || LOG_BYTES=$(wc -c < "$LOG_FILE" 2>/dev/null)
            LOG_BYTES=${LOG_BYTES##* }
            case $LOG_BYTES in ''|*[!0-9]*) LOG_BYTES=0 ;; esac
            if [ "$LOG_BYTES" -ge 5242880 ]; then
                rotate_log_file
                LOG_BYTES=0
            fi
            if open_log_fd; then
                LOG_DISABLED=0
            else
                LOG_DISABLED=1
            fi
        fi

        # Cap an individual line so even a malformed diagnostic cannot make
        # one rotation exceed the configured file limit by an arbitrary size.
        if [ "${#line}" -gt 65536 ]; then
            line=$(printf '%.65536s' "$line")' [line truncated]'
        fi
        LINE_BYTES=$((${#line} + 1))
        if [ "$LOG_DISABLED" -eq 0 ] && [ "$LOG_BYTES" -gt 0 ] \
            && [ $((LOG_BYTES + LINE_BYTES)) -gt 5242880 ]; then
            close_log_fd
            rotate_log_file
            LOG_BYTES=0
            if ! open_log_fd; then
                LOG_DISABLED=1
            fi
        fi
        if [ "$LOG_DISABLED" -eq 0 ]; then
            if printf '%s\n' "$line" >&3 2>/dev/null; then
                LOG_BYTES=$((LOG_BYTES + LINE_BYTES))
            else
                # Keep draining the pipe if storage fills; this avoids a
                # broken-pipe failure in the router service process.
                close_log_fd
                LOG_DISABLED=1
            fi
        fi
    done
    close_log_fd
}

is_wd_pid_running() {
    wd_pid=$1
    case $wd_pid in ''|*[!0-9]*) return 1 ;; esac
    kill -0 "$wd_pid" 2>/dev/null || return 1
    [ -r "/proc/$wd_pid/cmdline" ] || return 1
    wd_cmdline=$(tr '\000' ' ' < "/proc/$wd_pid/cmdline" 2>/dev/null)
    case $wd_cmdline in *'_watchdog'*) return 0 ;; esac
    return 1
}

is_wd_running() {
    [ -f "$WD_PID" ] || return 1
    P=$(cat "$WD_PID" 2>/dev/null)
    is_wd_pid_running "$P"
}

is_app_running() {
    for app_proc in /proc/[0-9]*; do
        app_exe=$(readlink "$app_proc/exe" 2>/dev/null)
        case "$app_exe" in
            "$BIN"|"$BIN (deleted)") return 0 ;;
        esac
    done
    return 1
}

signal_app() {
    signal=$1
    for app_proc in /proc/[0-9]*; do
        app_exe=$(readlink "$app_proc/exe" 2>/dev/null)
        case "$app_exe" in
            "$BIN"|"$BIN (deleted)")
                app_pid=${app_proc#/proc/}
                kill -"$signal" "$app_pid" 2>/dev/null || :
                ;;
        esac
    done
}

watchdog_loop() {
    if ! valid_capture_interface "$LAN_IF"; then
        echo "Invalid LAN interface fallback" >&2
        return 1
    fi
    echo $$ > "$WD_PID"
    rm -f "$STOP_FLAG"
    while [ ! -f "$STOP_FLAG" ]; do
        # The verified previous executable can recover an interrupted update
        # before a candidate (which might not execute) opens any state store.
        update_worker="${BIN%/*}/.meridian-update/worker"
        if [ -x "$update_worker" ] && [ -f "${BIN%/*}/.meridian-update/transaction.lock" ]; then
            "$update_worker" --meridian-update-recover "$BIN" || return 1
        fi
        mkdir -p "$LOG_DIR"
        "$0" _log_cleanup >/dev/null 2>&1 &
        CLEANER_PID=$!
        MERIDIAN_SERVICE_SCRIPT="$0" MERIDIAN_DEPLOYMENT_LOCK=/var/meridian-deployment.lock \
            "$BIN" --state "$STATE" --lan-if "$LAN_IF" \
            --web-listen 0.0.0.0:9090 \
            2>&1 | "$0" _log_writer
        kill "$CLEANER_PID" 2>/dev/null || :
        wait "$CLEANER_PID" 2>/dev/null || :
        # Immediately restore stock DNS/FFE if zxproxy exited for any reason
        cleanup_tproxy
        cleanup_mihomo_redirect
        cleanup_web_access
        [ -f "$STOP_FLAG" ] && break
        sleep 2
    done
    rm -f "$WD_PID" "$STOP_FLAG"
}

case "$1" in
    _log_writer)
        log_writer
        ;;
    _log_cleanup)
        log_cleanup_loop
        ;;
    _watchdog)
        watchdog_loop
        ;;
    start)
        if is_wd_running; then
            echo "zxproxy already running (watchdog pid $(cat "$WD_PID"))"
            exit 0
        fi
        rm -f "$STOP_FLAG"
        ("$0" _watchdog >/dev/null 2>&1 </dev/null &)
        sleep 1
        echo "Meridian started (self-healing enabled; logs retained for 30 days)"
        ;;
    stop)
        touch "$STOP_FLAG"
        P=
        [ ! -f "$WD_PID" ] || P=$(cat "$WD_PID" 2>/dev/null)
        is_wd_pid_running "$P" || P=
        signal_app TERM
        # Accepted configuration transactions own their deadlines. Give them
        # time to finish before flushing history and stopping the core. Never
        # force-kill a manager while it may still own a live core or SQLite write.
        wait_count=0
        while is_app_running; do
            wait_count=$((wait_count + 1))
            if [ "$wait_count" -ge 180 ]; then
                echo "Meridian is still finishing a transaction; stop is unconfirmed" >&2
                exit 1
            fi
            sleep 1
        done
        wait_count=0
        while [ -n "$P" ] && is_wd_pid_running "$P"; do
            wait_count=$((wait_count + 1))
            if [ "$wait_count" -ge 30 ]; then
                echo "Meridian watchdog did not stop cleanly; leaving its PID file in place" >&2
                exit 1
            fi
            sleep 1
        done
        if is_app_running; then
            echo "Meridian exit could not be confirmed" >&2
            exit 1
        fi
        cleanup_tproxy
        cleanup_mihomo_redirect
        cleanup_web_access
        rm -f "$WD_PID"
        echo "Meridian stopped and iptables cleaned"
        ;;
    restart)
        "$0" stop || exit 1
        sleep 1
        "$0" start
        ;;
    status)
        if is_wd_running; then
            echo "watchdog: running (pid $(cat "$WD_PID"))"
        else
            echo "watchdog: stopped"
        fi
        if is_app_running; then
            echo "Meridian: running"
        else
            echo "Meridian: stopped"
        fi
        if capture_chain_enabled ZXPROXY; then
            echo "tproxy: ENABLED"
        else
            echo "tproxy: disabled"
        fi
        if capture_chain_enabled ZXMIHOMO; then
            echo "mihomo transparent: ENABLED"
        else
            echo "mihomo transparent: disabled"
        fi
        ;;
    reset-security)
        "$BIN" --reset-web-security --state "$STATE" || exit 1
        if is_wd_running; then "$0" restart; fi
        echo "Captcha, public access and login lockouts reset; password retained"
        ;;
    reset-password)
        "$BIN" --reset-password --state "$STATE" || exit 1
        if is_wd_running; then
            "$0" restart
        fi
        echo "admin password has been reset to default: admin"
        ;;
    uninstall)
        "$0" stop || exit 1
        if [ -f "$HOOK_FILE" ]; then
            grep -v "zxproxy-autostart" "$HOOK_FILE" > "${HOOK_FILE}.tmp" && mv "${HOOK_FILE}.tmp" "$HOOK_FILE" && chmod +x "$HOOK_FILE"
        fi
        rm -rf "$DIR" "$STOP_FLAG" "$WD_PID"
        echo "zxproxy completely uninstalled (stock router state restored)"
        ;;
    *)
        echo "Usage: $0 {start|stop|restart|status|reset-password|reset-security|uninstall}"
        exit 1
        ;;
esac
