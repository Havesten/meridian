#!/bin/sh
# Run manually on the router after reviewing and staging both prepared programs.
# Usage: sh setup-web-ssh.sh /absolute/staged-dbclient /absolute/staged-login-shell
# Generates its own router-local key. Never copies the workstation private key.
# Before running, the deployment helper must read back and verify both the
# staged client and existing server against EXPECTED_CLIENT_SHA256. The router's
# BusyBox may not have sha256sum; cmp then proves the staged file is byte-for-
# byte the same previously verified multi binary as the installed server.
# The helper must also verify the staged login shell against the build hash
# below, then read back both installed programs after this setup completes.
# Source and reproducible preparation steps: tools/web-ssh-shell/README.md.
set -eu
umask 077
PATH=/bin:/sbin:/usr/bin:/usr/sbin
export PATH
BASE=/Plugin/sr7410-ssh
WEB=$BASE/web-ssh
EXPECTED_CLIENT_SHA256=0409c20503b0448cf84d0db2db7cb13e41945422bd1fea6ff6158890da465077
EXPECTED_SHELL_SHA256=3ad74ac12070892b4edefb53f154b73df49371ef1284966635e18c7a4479937c

fail() { echo "Web SSH setup: $*" >&2; exit 1; }
regular() { [ -f "$1" ] && [ ! -L "$1" ] || fail "Not a regular file: $1"; }
directory() {
    [ ! -L "$1" ] || fail "Refusing symlink: $1"
    if [ -e "$1" ]; then
        [ -d "$1" ] || fail "Not a directory: $1"
    else
        mkdir -m 700 "$1"
    fi
    chown 0:0 "$1"
    chmod 700 "$1"
}

[ "$(id -u)" = 0 ] || fail "Root is required"
[ "$(uname -m)" = aarch64 ] || fail "Only aarch64 is supported"
[ "$#" = 2 ] || fail "Supply absolute staged dbclient and login-shell paths"
case "$1" in /*) CLIENT_SOURCE=$1;; *) fail "The staged client path must be absolute";; esac
case "$2" in /*) SHELL_SOURCE=$2;; *) fail "The staged login-shell path must be absolute";; esac
case "$EXPECTED_SHELL_SHA256" in ''|*[!0-9a-f]*) fail "The login-shell build hash has not been configured";; esac
[ "${#EXPECTED_SHELL_SHA256}" = 64 ] || fail "Invalid login-shell build hash"
for tool in awk cat chmod chown cmp cp id mkdir mv readlink rm rmdir uname; do
    command -v "$tool" >/dev/null 2>&1 || fail "Missing command: $tool"
done
[ -d /Plugin ] && [ ! -L /Plugin ] || fail "Missing real /Plugin directory"
[ -d "$BASE" ] && [ ! -L "$BASE" ] || fail "OwnDing SSH runtime is missing"
regular "$BASE/sbin/dropbear"
[ -x "$BASE/sbin/dropbearkey" ] || fail "dropbearkey is unavailable"
regular "$BASE/dropbear_ed25519_host_key"
regular "$BASE/authorized_keys"
[ -L /var/zsl ] && [ "$(readlink /var/zsl)" = "$BASE/lib" ] || fail "SSH library relocation is not active"
[ -L /var/zse ] && [ "$(readlink /var/zse)" = /etc ] || fail "SSH settings relocation is not active"
regular "$CLIENT_SOURCE"
regular "$SHELL_SOURCE"
cmp -s "$CLIENT_SOURCE" "$BASE/sbin/dropbear" || fail "Staged dbclient differs from the existing verified server multi binary"
if command -v sha256sum >/dev/null 2>&1; then
    [ "$(sha256sum "$CLIENT_SOURCE" | awk '{print $1}')" = "$EXPECTED_CLIENT_SHA256" ] || fail "Staged dbclient SHA256 mismatch"
    [ "$(sha256sum "$SHELL_SOURCE" | awk '{print $1}')" = "$EXPECTED_SHELL_SHA256" ] || fail "Staged login-shell SHA256 mismatch"
fi

directory "$WEB"
directory "$WEB/home"
directory "$WEB/home/.ssh"
for file in dbclient login-shell id_ed25519 id_ed25519.pub local-only-shell.sh home/.ssh/known_hosts; do
    [ ! -L "$WEB/$file" ] || fail "Refusing symlink: $WEB/$file"
    if [ -e "$WEB/$file" ]; then regular "$WEB/$file"; fi
done
# Dropbear reads known_hosts from HOME and may read client configuration there.
# Keep this dedicated home free of configuration and existing SSH control files.
[ ! -e "$WEB/home/.ssh/config" ] && [ ! -L "$WEB/home/.ssh/config" ] || fail "Unexpected dedicated SSH configuration"

LOCK=$WEB/.setup.lock
mkdir -m 700 "$LOCK" 2>/dev/null || fail "Setup is already running or a stale setup lock exists"
WORK=
cleanup() {
    if [ -n "$WORK" ]; then
        rm -f "$WORK/dbclient" "$WORK/login-shell" "$WORK/id_ed25519" "$WORK/keygen.log" \
            "$WORK/id_ed25519.pub" "$WORK/host.pub" "$WORK/known_hosts" \
            "$WORK/local-only-shell.sh" "$WORK/authorized_keys"
        rmdir "$WORK"
    fi
    rmdir "$LOCK"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
WORK=$LOCK/work
mkdir -m 700 "$WORK"

cp "$CLIENT_SOURCE" "$WORK/dbclient"
cmp -s "$WORK/dbclient" "$BASE/sbin/dropbear" || fail "Copied dbclient differs from the existing verified server multi binary"
chmod 700 "$WORK/dbclient"
cp "$SHELL_SOURCE" "$WORK/login-shell"
cmp -s "$WORK/login-shell" "$SHELL_SOURCE" || fail "Copied login-shell differs from its verified source"
if command -v sha256sum >/dev/null 2>&1; then
    [ "$(sha256sum "$WORK/login-shell" | awk '{print $1}')" = "$EXPECTED_SHELL_SHA256" ] || fail "Copied login-shell SHA256 mismatch"
fi
chmod 700 "$WORK/login-shell"
if [ ! -e "$WEB/id_ed25519" ]; then
    "$BASE/sbin/dropbearkey" -t ed25519 -f "$WORK/id_ed25519" >"$WORK/keygen.log" 2>&1 || fail "Dedicated key generation failed"
    chmod 600 "$WORK/id_ed25519"
    mv "$WORK/id_ed25519" "$WEB/id_ed25519"
fi
regular "$WEB/id_ed25519"
chown 0:0 "$WEB/id_ed25519"
chmod 600 "$WEB/id_ed25519"

# Derive both public values from the actual local private keys, never from a
# network connection or a possibly stale exported .pub file.
"$BASE/sbin/dropbearkey" -y -f "$WEB/id_ed25519" |
    awk '$1 == "ssh-ed25519" && $2 ~ "^[A-Za-z0-9+/=]+$" {print $1 " " $2; n++} END {if (n != 1) exit 1}' \
    >"$WORK/id_ed25519.pub" || fail "Cannot derive dedicated public key"
"$BASE/sbin/dropbearkey" -y -f "$BASE/dropbear_ed25519_host_key" |
    awk '$1 == "ssh-ed25519" && $2 ~ "^[A-Za-z0-9+/=]+$" {print $1 " " $2; n++} END {if (n != 1) exit 1}' \
    >"$WORK/host.pub" || fail "Cannot derive existing server public key"
PUBLIC_KEY=$(cat "$WORK/id_ed25519.pub")
PUBLIC_DATA=$(awk '{print $2}' "$WORK/id_ed25519.pub")
printf '127.0.0.1 %s\n' "$(cat "$WORK/host.pub")" >"$WORK/known_hosts"

# Dropbear 2025.89 does not implement authorized_keys from=. The server
# creates SSH_CONNECTION from its real socket and rejects client env requests.
# This forced command limits this identity to an interactive loopback shell.
cat >"$WORK/local-only-shell.sh" <<'LOCAL_SHELL'
#!/bin/sh
set -efu
PATH=/bin:/sbin:/usr/bin:/usr/sbin
export PATH
[ -z "${SSH_ORIGINAL_COMMAND-}" ] || exit 126
[ -n "${SSH_TTY-}" ] && [ -t 0 ] || exit 126
IFS=' '
set -- ${SSH_CONNECTION-}
[ "$#" = 4 ] || exit 126
case "$1" in 127.0.0.1|::1) ;; *) exit 126;; esac
case "$2" in ''|*[!0-9]*) exit 126;; esac
case "$3" in 127.0.0.1|::1) ;; *) exit 126;; esac
[ "$4" = 22 ] || exit 126
unset SSH_ORIGINAL_COMMAND ENV BASH_ENV
exec /Plugin/sr7410-ssh/web-ssh/login-shell
LOCAL_SHELL
chmod 700 "$WORK/local-only-shell.sh"
chmod 600 "$WORK/id_ed25519.pub" "$WORK/known_hosts"

# Preserve a one-time recovery copy and all unrelated administrator keys.
# Remove older copies of this dedicated identity so a less restricted duplicate
# cannot override the restrictions on the newly written entry.
BACKUP=$BASE/authorized_keys.before-web-ssh
[ ! -L "$BACKUP" ] || fail "Refusing symlinked authorized_keys backup"
if [ ! -e "$BACKUP" ]; then
    cp "$BASE/authorized_keys" "$BACKUP"
    chmod 600 "$BACKUP"
else
    regular "$BACKUP"
fi
awk -v key="$PUBLIC_DATA" '
    {
        owned = ($NF == "meridian-web-terminal")
        for (i = 1; i < NF; i++)
            if ($i == "ssh-ed25519" && $(i + 1) == key) owned = 1
        if (!owned) print
    }' "$BASE/authorized_keys" >"$WORK/authorized_keys"
printf 'command="/Plugin/sr7410-ssh/web-ssh/local-only-shell.sh",no-agent-forwarding,no-port-forwarding,no-X11-forwarding %s meridian-web-terminal\n' \
    "$PUBLIC_KEY" >>"$WORK/authorized_keys"
chmod 600 "$WORK/authorized_keys"

# Install authentication last. No SSH listener, firewall, firmware setting or
# existing SSH startup script is changed by this setup.
mv "$WORK/dbclient" "$WEB/dbclient"
mv "$WORK/login-shell" "$WEB/login-shell"
mv "$WORK/local-only-shell.sh" "$WEB/local-only-shell.sh"
mv "$WORK/id_ed25519.pub" "$WEB/id_ed25519.pub"
mv "$WORK/known_hosts" "$WEB/home/.ssh/known_hosts"
mv "$WORK/authorized_keys" "$BASE/authorized_keys"
echo "Web SSH client, login shell and loopback-only dedicated identity prepared"
echo "The HTTPS backend must use HOME=$WEB/home and strict host-key checking"
