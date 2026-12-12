#!/bin/sh
# Fixed SR7410 dual-stack access policy; configuration is never sourced.
set -eu
umask 077
PATH=/bin:/sbin:/usr/bin:/usr/sbin
export PATH
BASE=/Plugin/sr7410-ssh
POLICY=/Plugin/meridian/access.conf
CONFIG=/Plugin/meridian/mihomo/config.yaml
PIDFILE=/var/sr7410-access.pid
LOCK=/var/sr7410-access.apply.lock
PAUSED=/var/meridian-proxy-wan.paused
PROC=/proc
SSH_PID=/var/sr7410-ssh/dropbear.pid
WAN=ppp0
CHAIN=MERIDIAN_ACCESS
NAT=MERIDIAN_AC_NAT
fail() { echo 'Access policy validation or firewall operation failed' >&2; exit 1; }
regular() { [ -f "$1" ] && [ ! -L "$1" ]; }
port() { case "$1" in ''|*[!0-9]*) return 1;; esac; [ "$1" -ge 1 ] && [ "$1" -le 65535 ]; }

load_policy() {
    SSH_WAN=1; PROXY_WAN=0; POLICY_VALID=1
    if [ -e "$POLICY" ] || [ -L "$POLICY" ]; then
        if ! regular "$POLICY" || ! policy_vals=$(awk '
            NR==1 && $0!="version=1" {exit 1}
            NR==2 && $0!~/^ssh_wan_enabled=[01]$/ {exit 1}
            NR==2 {ssh=substr($0,17)}
            NR==3 && $0!~/^proxy_wan_enabled=[01]$/ {exit 1}
            NR==3 {proxy=substr($0,19)}
            NR>3 {exit 1}
            END {if(NR!=3) exit 1; print ssh " " proxy}' "$POLICY"); then
            SSH_WAN=0; PROXY_WAN=0; POLICY_VALID=0
        else
            set -- $policy_vals
            SSH_WAN=$1; PROXY_WAN=$2
        fi
    fi
    regular "$BASE/settings.conf" || return 1
    parsed=$(awk -F= '
        /^SSH_LAN_IP=\047[0-9.]+\047$/ {ip=$2; sub(/^\047/,"",ip); sub(/\047$/,"",ip); ni++; next}
        /^SSH_PORT=\047[0-9]+\047$/ {p=$2; sub(/^\047/,"",p); sub(/\047$/,"",p); np++; next}
        {bad=1}
        END {if(bad || ni!=1 || np!=1) exit 1; print ip " " p}' "$BASE/settings.conf") || return 1
    set -- $parsed
    [ "$#" = 2 ] || return 1
    SSH_IP=$1; SSH_PORT=$2
    port "$SSH_PORT" || return 1
    awk -v ip="$SSH_IP" 'BEGIN {n=split(ip,a,"."); if(n!=4) exit 1; for(i=1;i<=4;i++) if(a[i]!~/^[0-9]+$/ || a[i]>255) exit 1; if(a[1]==0 || a[1]==127 || a[1]>=224) exit 1}' || return 1
    MIXED=2335; PORTS=2334,2335,12345,12346,15353,15354; AUTH_READY=0
    if regular "$CONFIG"; then
        # Accept only the canonical JSON produced by our renderer. Reject
        # escapes, duplicate auth keys and non-loopback auth bypass prefixes.
        config_values=$(awk '
            /^  "mixed-port": [0-9]+,?$/ {v=$2; sub(/,$/,"",v); mixed=v; nm++}
            /^  "(mixed-port|redir-port)": [0-9]+,?$/ {v=$2; sub(/,$/,"",v); if(v>=1 && v<=65535) ports=ports "," v}
            /^    "listen": "0.0.0.0:[0-9]+",?$/ {v=$2; sub(/^"0.0.0.0:/,"",v); sub(/",?$/,"",v); if(v>=1 && v<=65535) ports=ports "," v}
            /^  "authentication": \[$/ {na++; auth=1; next}
            auth && /^  \],?$/ {auth=0; next}
            auth {
                line=$0; sub(/^    "/,"",line); sub(/",?$/,"",line)
                if($0 !~ /^    "[A-Za-z0-9_.-]+:[A-Za-z0-9!@#%_+=.-]+",?$/) bad=1
                n=split(line,a,":"); pass=a[2]
                classes=(pass~/[A-Za-z]/)+(pass~/[0-9]/)+(pass~/[^A-Za-z0-9]/)
                if(n!=2 || length(a[1])<3 || length(a[1])>64 || length(pass)<16 || length(pass)>128 || classes<2) bad=1
                entries++; next
            }
            /^  "skip-auth-prefixes": \[\],?$/ {ns++; next}
            /^  "skip-auth-prefixes": \[$/ {ns++; skip=1; next}
            skip && /^  \],?$/ {skip=0; next}
            skip && $0 !~ /^    "(127.0.0.0\/8|::1\/128)",?$/ {bad=1}
            END {
                ready=(nm==1 && mixed>=1024 && mixed<=65535 && na==1 && entries==1 && !bad && !auth && !skip && ns<=1)
                if(nm!=1 || mixed<1 || mixed>65535) mixed=2335
                print mixed " " ready " " ports
            }' "$CONFIG") || return 1
        set -- $config_values
        MIXED=$1; AUTH_READY=$2
        [ "$#" -lt 3 ] || PORTS="$PORTS$3"
    fi
    PORTS=$(printf '%s,%s,%s\n' "$PORTS" "$SSH_PORT" "$MIXED" | awk -F, '{for(i=1;i<=NF;i++) if($i~/^[0-9]+$/ && !seen[$i]++) {printf "%s%s", sep,$i; sep=","}} END{print ""}')
    SSH_KEY_ONLY=0
    if regular "$SSH_PID"; then
        pid=$(cat "$SSH_PID")
        case "$pid" in ''|*[!0-9]*) ;; *)
            if [ -r "$PROC/$pid/cmdline" ] && tr '\000' '\n' < "$PROC/$pid/cmdline" | awk -v exe="$BASE/sbin/dropbear" -v ip="$SSH_IP:$SSH_PORT" -v lo="127.0.0.1:$SSH_PORT" '
                NR==1 && $0!=exe {bad=1}
                $0=="-s" {key=1}
                prev=="-p" && $0==ip {lan=1}
                prev=="-p" && $0==lo {loop=1}
                {prev=$0}
                END {if(bad || !key || !lan || !loop) exit 1}'; then SSH_KEY_ONLY=1; fi
            ;;
        esac
    fi
    PROXY_PAUSED=0
    [ ! -e "$PAUSED" ] && [ ! -L "$PAUSED" ] || PROXY_PAUSED=1
    SSH_EFFECTIVE=0; PROXY_EFFECTIVE=0
    [ "$SSH_WAN" = 0 ] || [ "$SSH_KEY_ONLY" = 0 ] || SSH_EFFECTIVE=1
    [ "$PROXY_WAN" = 0 ] || [ "$AUTH_READY" = 0 ] || [ "$PROXY_PAUSED" = 1 ] || PROXY_EFFECTIVE=1
}

current_child() { "$1" -S "$CHAIN" 2>/dev/null | awk -v ch="$CHAIN" '$1=="-A" && $2==ch && $3=="-j" && $4~/^MERIDIAN_AC_[AB]$/ {print $4; exit}'; }
prepare_family() {
    fw=$1; child=$2; family=$3
    "$fw" -N "$CHAIN" 2>/dev/null || "$fw" -S "$CHAIN" >/dev/null 2>&1 || return 1
    "$fw" -N "$child" 2>/dev/null || "$fw" -S "$child" >/dev/null 2>&1 || return 1
    "$fw" -F "$child" || return 1
    "$fw" -A "$child" -i lo -j RETURN || return 1
    "$fw" -A "$child" -i br0 -j RETURN || return 1
    if [ "$family" = 4 ] && [ "$SSH_EFFECTIVE" = 1 ]; then
        "$fw" -A "$child" -i "$WAN" -p tcp -d "$SSH_IP" --dport "$SSH_PORT" -j ACCEPT || return 1
    fi
    if [ "$PROXY_EFFECTIVE" = 1 ]; then
        "$fw" -A "$child" -i "$WAN" -p tcp --dport "$MIXED" -j ACCEPT || return 1
    fi
    for protocol in tcp udp; do
        "$fw" -A "$child" -p "$protocol" -m multiport --dports "$PORTS" -j DROP || return 1
    done
    "$fw" -A "$child" -j RETURN || return 1
}
activate_family() {
    fw=$1; child=$2; old=$3
    if [ -n "$old" ]; then "$fw" -R "$CHAIN" 1 -j "$child" || return 1
    else "$fw" -A "$CHAIN" -j "$child" || return 1; fi
    first=$("$fw" -S INPUT | awk '$1=="-A" {print; exit}') || return 1
    [ "$first" = "-A INPUT -j $CHAIN" ] || "$fw" -I INPUT 1 -j "$CHAIN" || return 1
}
apply_rules() {
    load_policy || return 1
    old4=$(current_child iptables); old6=$(current_child ip6tables)
    case "$old4" in MERIDIAN_AC_A) next4=MERIDIAN_AC_B;; *) next4=MERIDIAN_AC_A;; esac
    case "$old6" in MERIDIAN_AC_A) next6=MERIDIAN_AC_B;; *) next6=MERIDIAN_AC_A;; esac
    prepare_family iptables "$next4" 4 || return 1
    prepare_family ip6tables "$next6" 6 || return 1
    activate_family ip6tables "$next6" "$old6" || return 1
    if ! activate_family iptables "$next4" "$old4"; then
        [ -z "$old6" ] || ip6tables -R "$CHAIN" 1 -j "$old6" || true
        return 1
    fi
    iptables -t nat -N "$NAT" 2>/dev/null || iptables -t nat -S "$NAT" >/dev/null 2>&1 || return 1
    iptables -t nat -F "$NAT" || return 1
    if [ "$SSH_EFFECTIVE" = 1 ]; then
        iptables -t nat -A "$NAT" -i "$WAN" -p tcp --dport "$SSH_PORT" -j DNAT --to-destination "$SSH_IP:$SSH_PORT" || return 1
    fi
    iptables -t nat -C PREROUTING -j "$NAT" 2>/dev/null || iptables -t nat -I PREROUTING 1 -j "$NAT" || return 1
    # Migrate only the exact two rules owned by the previous access guard.
    while iptables -D INPUT -i "$WAN" -p tcp -d "$SSH_IP" --dport "$SSH_PORT" -j ACCEPT 2>/dev/null; do :; done
    while iptables -t nat -D PREROUTING -i "$WAN" -p tcp --dport "$SSH_PORT" -j DNAT --to-destination "$SSH_IP:$SSH_PORT" 2>/dev/null; do :; done
}
guarded() {
    fw=$1; child=$(current_child "$fw")
    first=$("$fw" -S INPUT 2>/dev/null | awk '$1=="-A" {print; exit}')
    [ "$first" = "-A INPUT -j $CHAIN" ] && [ -n "$child" ] && "$fw" -C INPUT -j "$CHAIN" 2>/dev/null &&
        "$fw" -C "$child" -i lo -j RETURN 2>/dev/null &&
        "$fw" -C "$child" -i br0 -j RETURN 2>/dev/null &&
        "$fw" -C "$child" -p tcp -m multiport --dports "$PORTS" -j DROP 2>/dev/null &&
        "$fw" -C "$child" -p udp -m multiport --dports "$PORTS" -j DROP 2>/dev/null
}
bool() { if [ "$1" = 1 ]; then printf true; else printf false; fi; }
policy_converged() {
    load_policy || return 1
    guarded iptables && guarded ip6tables || return 1
    child4=$(current_child iptables); child6=$(current_child ip6tables)
    actual_ssh=0; actual_proxy=0
    if iptables -C "$child4" -i "$WAN" -p tcp -d "$SSH_IP" --dport "$SSH_PORT" -j ACCEPT 2>/dev/null &&
        iptables -t nat -C PREROUTING -j "$NAT" 2>/dev/null &&
        iptables -t nat -C "$NAT" -i "$WAN" -p tcp --dport "$SSH_PORT" -j DNAT --to-destination "$SSH_IP:$SSH_PORT" 2>/dev/null; then
        actual_ssh=1
    fi
    if iptables -C "$child4" -i "$WAN" -p tcp --dport "$MIXED" -j ACCEPT 2>/dev/null &&
        ip6tables -C "$child6" -i "$WAN" -p tcp --dport "$MIXED" -j ACCEPT 2>/dev/null; then
        actual_proxy=1
    fi
    [ "$actual_ssh" = "$SSH_EFFECTIVE" ] && [ "$actual_proxy" = "$PROXY_EFFECTIVE" ]
}
status_json() {
    load_policy || return 1
    v4=0; v6=0; actual_ssh=0; actual_proxy=0
    guarded iptables && v4=1
    guarded ip6tables && v6=1
    child4=$(current_child iptables); child6=$(current_child ip6tables)
    if [ "$v4" = 1 ] &&
        iptables -C "$child4" -i "$WAN" -p tcp -d "$SSH_IP" --dport "$SSH_PORT" -j ACCEPT 2>/dev/null &&
        iptables -t nat -C PREROUTING -j "$NAT" 2>/dev/null &&
        iptables -t nat -C "$NAT" -i "$WAN" -p tcp --dport "$SSH_PORT" -j DNAT --to-destination "$SSH_IP:$SSH_PORT" 2>/dev/null; then actual_ssh=1; fi
    if [ "$v4" = 1 ] && [ "$v6" = 1 ] &&
        iptables -C "$child4" -i "$WAN" -p tcp --dport "$MIXED" -j ACCEPT 2>/dev/null &&
        ip6tables -C "$child6" -i "$WAN" -p tcp --dport "$MIXED" -j ACCEPT 2>/dev/null; then actual_proxy=1; fi
    watcher=0; watcher_running && watcher=1
    printf '{"available":true,"policy_valid":%s,"ipv4_guarded":%s,"ipv6_guarded":%s,"ssh_key_only":%s,"ssh_wan_effective":%s,"ssh_ipv6_enabled":false,"proxy_wan_effective":%s,"proxy_auth_ready":%s,"proxy_paused":%s,"watcher_running":%s,"ssh_port":%s,"proxy_port":%s}\n' \
        "$(bool "$POLICY_VALID")" "$(bool "$v4")" "$(bool "$v6")" "$(bool "$SSH_KEY_ONLY")" "$(bool "$actual_ssh")" \
        "$(bool "$actual_proxy")" "$(bool "$AUTH_READY")" "$(bool "$PROXY_PAUSED")" "$(bool "$watcher")" "$SSH_PORT" "$MIXED"
}
watcher_running() {
    regular "$PIDFILE" || return 1
    pid=$(cat "$PIDFILE")
    case "$pid" in ''|*[!0-9]*) return 1;; esac
    kill -0 "$pid" 2>/dev/null || return 1
    tr '\000' ' ' < "$PROC/$pid/cmdline" 2>/dev/null | grep -Fq "$0 _watch v2"
}
acquire_lock() {
    attempts=0
    until mkdir -m 700 "$LOCK" 2>/dev/null; do
        [ -d "$LOCK" ] && [ ! -L "$LOCK" ] || return 1
        owner=$(cat "$LOCK/pid" 2>/dev/null || true)
        case "$owner" in ''|*[!0-9]*) ;; *)
            if ! kill -0 "$owner" 2>/dev/null; then
                rm -f "$LOCK/pid"; rmdir "$LOCK" 2>/dev/null || true; continue
            fi;;
        esac
        attempts=$((attempts+1)); [ "$attempts" -lt 5 ] || return 1; sleep 1
    done
    echo $$ > "$LOCK/pid"
    trap 'rm -f "$LOCK/pid"; rmdir "$LOCK" 2>/dev/null || true' EXIT
    trap 'exit 1' HUP INT TERM
}
[ "$(id -u)" = 0 ] || fail
[ "$#" -le 2 ] || fail
action=start
[ "$#" = 0 ] || action=$1
case "$action" in
status) status_json || fail;;
apply|pause-proxy|resume-proxy)
    acquire_lock || fail
    case "$action" in
        pause-proxy) [ ! -L "$PAUSED" ] || fail; : > "$PAUSED"; chmod 600 "$PAUSED";;
        resume-proxy) [ ! -L "$PAUSED" ] || fail; rm -f "$PAUSED";;
    esac
    apply_rules || fail
    status_json || fail
    ;;
start)
    "$0" apply >/dev/null || fail
    watcher_running && exit 0
    if regular "$PIDFILE"; then
        pid=$(cat "$PIDFILE"); case "$pid" in ''|*[!0-9]*) ;; *)
            if [ -r "$PROC/$pid/cmdline" ] && tr '\000' ' ' < "$PROC/$pid/cmdline" | grep -Fq "$0 _watch"; then kill "$pid" 2>/dev/null || true; fi;; esac
    fi
    "$0" _watch v2 >/dev/null 2>&1 </dev/null &
    echo $! > "$PIDFILE"
    ;;
_watch_tick)
    acquire_lock || fail
    policy_converged || apply_rules || fail
    ;;
_watch)
    [ "$#" = 2 ] && [ "$2" = v2 ] || fail
    while :; do "$0" _watch_tick >/dev/null 2>&1 || true; sleep 60; done
    ;;
*) fail;;
esac
