#!/bin/bash
#
# sing-box one-click installer (Hysteria 2 + VLESS REALITY, hardened)

# Bash-specific features such as [[ ]] and ${var,,} cause errors in sh or dash.
if [ -z "${BASH_VERSION:-}" ]; then
    echo "Run this script with Bash: bash singbox.sh" >&2
    exit 1
fi

set -uo pipefail

CONFIG_DIR=/etc/sing-box
BASE_CONFIG=$CONFIG_DIR/00-base.json
HY2_CONFIG=$CONFIG_DIR/10-hysteria2.json
VLESS_CONFIG=$CONFIG_DIR/20-vless.json
PKG_DEFAULT_CONFIG=$CONFIG_DIR/config.json
ACME_DIR=$CONFIG_DIR/acme
MASQ_DIR=$CONFIG_DIR/masq
META_DIR=$CONFIG_DIR/meta
HY2_META=$META_DIR/hysteria2.env
VLESS_META=$META_DIR/vless.env

SERVICE=sing-box.service
DROPIN_DIR=/etc/systemd/system/sing-box.service.d
DROPIN_FILE=$DROPIN_DIR/10-hardening.conf
SYSCTL_FILE=/etc/sysctl.d/99-singbox-net.conf
STATE_DIR=/var/lib/sing-box
SVC_USER=sing-box
INSTALLER_URL=https://sing-box.app/install.sh

GREEN=$'\033[32m'; YELLOW=$'\033[33m'; RED=$'\033[31m'; CYAN=$'\033[36m'; NC=$'\033[0m'
info()    { printf '%s[+]%s %s\n' "$GREEN" "$NC" "$*"; }
warn()    { printf '%s[!]%s %s\n' "$YELLOW" "$NC" "$*"; }
err()     { printf '%s[x]%s %s\n' "$RED" "$NC" "$*" >&2; }
die()     { err "$*"; exit 1; }
has_cmd() { command -v "$1" >/dev/null 2>&1; }

confirm() {
    local ans
    read -rp "$1 [y/N]: " ans || return 1
    [[ $ans =~ ^[Yy]$ ]]
}

trim_ws() {
    local s=$1
    s=${s#"${s%%[![:space:]]*}"}
    printf '%s' "${s%"${s##*[![:space:]]}"}"
}

valid_port()   { [[ $1 =~ ^[0-9]+$ ]] && (( 10#$1 >= 1 && 10#$1 <= 65535 )); }
valid_domain() { [[ $1 =~ ^([A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,}$ ]]; }
valid_email()  { [[ $1 =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]]; }
valid_speed()    { [[ $1 =~ ^[0-9]+$ ]]; }
valid_uuid()     { [[ $1 =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]]; }
valid_short_id() { [[ $1 =~ ^([0-9a-fA-F]{2}){1,8}$ ]]; }
valid_ipv4()   {
    local IFS=. a b c d
    [[ $1 =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
    read -r a b c d <<< "$1"
    (( 10#$a <= 255 && 10#$b <= 255 && 10#$c <= 255 && 10#$d <= 255 ))
}
valid_ipv6()   {
    [[ $1 == *:* && $1 =~ ^[0-9a-fA-F:]+$ && $1 =~ [0-9a-fA-F] && $1 != *:::* ]] || return 1
    local rest=${1#*::}
    [ "$rest" = "$1" ] || [[ $rest != *::* ]]
}
valid_host()   { valid_ipv4 "$1" || valid_ipv6 "$1" || valid_domain "$1"; }

normalize_domain() {
    local d
    d=$(trim_ws "$1"); d=${d,,}
    d=${d#http://}; d=${d#https://}; d=${d%%/*}; d=${d%%:*}; d=${d%.}
    printf '%s' "$d"
}

normalize_host() {
    local h
    h=$(trim_ws "$1")
    h=${h#http://}; h=${h#https://}; h=${h#\[}; h=${h%%\]*}; h=${h%%/*}
    valid_ipv6 "$h" && { printf '%s' "$h"; return 0; }
    h=${h%%:*}; h=${h%.}
    printf '%s' "${h,,}"
}

json_quote() {
    local s=$1
    s=${s//\\/\\\\}; s=${s//\"/\\\"}; s=${s//$'\t'/\\t}; s=${s//$'\r'/\\r}; s=${s//$'\n'/\\n}
    printf '"%s"' "$s"
}

url_encode() {
    local LC_ALL=C s=$1 i c out=""
    for (( i = 0; i < ${#s}; i++ )); do
        c=${s:i:1}
        case $c in
            [A-Za-z0-9._~-]) out+=$c ;;
            *) printf -v c '%%%02X' "'$c"; out+=$c ;;
        esac
    done
    printf '%s' "$out"
}

format_uri_host() { [[ $1 == *:* ]] && printf '[%s]' "$1" || printf '%s' "$1"; }

# Read a KEY=VALUE entry from a metadata file without executing it.
meta_get() {
    [ -r "$1" ] || return 1
    awk -v k="$2" 'index($0, k "=") == 1 { print substr($0, length(k) + 2); f=1; exit } END { exit !f }' "$1"
}

gen_password() {
    if has_cmd openssl; then
        openssl rand -base64 32 | tr -d '/+=' | cut -c1-20
    else
        (tr -dc 'A-Za-z0-9' </dev/urandom 2>/dev/null || true) | head -c 20
        printf '\n'
    fi
}

gen_short_id() {
    if has_cmd sing-box; then
        sing-box generate rand --hex 8 2>/dev/null && return 0
    fi
    if has_cmd openssl; then
        openssl rand -hex 8
    else
        od -An -tx1 -N8 /dev/urandom 2>/dev/null | tr -d ' \n'; printf '\n'
    fi
}

# Return 0 if proto/port is in use, 1 if free, or 2 if no tool is available.
port_in_use() {
    local flag pat="[:.]$2[[:space:]]"
    case $1 in tcp) flag=t ;; udp) flag=u ;; *) return 2 ;; esac
    if has_cmd ss; then
        ss -H -"${flag}"ln 2>/dev/null | grep -qE "$pat" && return 0; return 1
    elif has_cmd netstat; then
        netstat -"${flag}"ln 2>/dev/null | grep -qE "$pat" && return 0; return 1
    fi
    return 2
}

warn_if_port_used() {
    local proto=$1 port=$2 msg=$3 st
    port_in_use "$proto" "$port"; st=$?
    case $st in
        0) warn "$msg"; confirm "Continue anyway?" || return 1 ;;
        2) warn "Neither ss nor netstat is available. Skipping ${proto^^} port $port check." ;;
    esac
    return 0
}

# Use dual-stack "::" only when IPv6 is enabled and dual-stack binding is allowed.
detect_listen_addr() {
    if [ -r /proc/net/if_inet6 ] \
        && [ "$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null || echo 1)" = "0" ] \
        && [ "$(cat /proc/sys/net/ipv6/bindv6only 2>/dev/null || echo 0)" = "0" ]; then
        printf '::'
    else
        printf '0.0.0.0'
    fi
}

detect_public_ip() {
    local entry flag url ip
    for entry in "4 https://api.ipify.org" "4 https://ifconfig.me/ip" "6 https://api64.ipify.org"; do
        read -r flag url <<< "$entry"
        ip=$(curl "-${flag}fsSL" --max-time 4 "$url" 2>/dev/null | tr -d '[:space:]')
        if { [ "$flag" = 4 ] && valid_ipv4 "$ip"; } || { [ "$flag" = 6 ] && valid_ipv6 "$ip"; }; then
            printf '%s' "$ip"; return 0
        fi
    done
    return 1
}

check_reality_target() {
    local out cmd=(openssl s_client -connect "${1}:443" -servername "$1" -tls1_3 -alpn h2)
    has_cmd openssl || return 2
    has_cmd timeout && cmd=(timeout 5 "${cmd[@]}")
    out=$("${cmd[@]}" </dev/null 2>&1) || return 1
    printf '%s\n' "$out" | grep -qiE 'Protocol[[:space:]]*:[[:space:]]*TLSv1\.3|New, TLSv1\.3' \
        && printf '%s\n' "$out" | grep -qiE 'ALPN protocol:[[:space:]]*h2'
}

firewall_hint() {
    local desc=$1; shift
    local ports=("$@") ufw_cmd="" fcmd="" p
    warn "$desc"
    for p in "${ports[@]}"; do
        ufw_cmd+="${ufw_cmd:+ && }ufw allow $p"
        fcmd+=" --add-port=$p"
    done
    if has_cmd ufw && ufw status 2>/dev/null | grep -q '^Status: active'; then
        warn "ufw is active. Allow required ports: $ufw_cmd"
    elif has_cmd firewall-cmd && systemctl is-active --quiet firewalld; then
        warn "firewalld is active. Allow required ports:"
        warn "  firewall-cmd --permanent${fcmd} && firewall-cmd --reload"
    elif has_cmd iptables && iptables -S INPUT 2>/dev/null | grep -qE -- '-j (DROP|REJECT)'; then
        warn "iptables has drop or reject rules. Allow: ${ports[*]}"
    fi
}

singbox_version()  { has_cmd sing-box && sing-box version 2>/dev/null | awk 'NR==1 {print $3}'; }
has_any_protocol() { [ -s "$HY2_CONFIG" ] || [ -s "$VLESS_CONFIG" ]; }

# Return the PID holding a POSIX/flock lock on file $1, if any (zero extra deps).
lock_holder_pid() {
    local f=$1 ino pid fd
    [ -e "$f" ] && [ -r /proc/locks ] || return 1
    ino=$(stat -c %i "$f" 2>/dev/null) || return 1
    for pid in $(awk -v s=":$ino" 'substr($6, length($6)-length(s)+1) == s {print $5}' /proc/locks); do
        for fd in /proc/"$pid"/fd/*; do
            [ "$(readlink "$fd" 2>/dev/null)" = "$f" ] && { printf '%s' "$pid"; return 0; }
        done
    done
    return 1
}

# Wait politely if another apt/dpkg process (e.g. unattended-upgrades) holds the dpkg lock.
wait_for_dpkg_lock() {
    has_cmd dpkg || return 0
    local i pid comm waited=0
    for i in $(seq 1 30); do
        pid=$(lock_holder_pid /var/lib/dpkg/lock-frontend || lock_holder_pid /var/lib/dpkg/lock || true)
        [ -z "$pid" ] && return 0
        if [ "$waited" = 0 ]; then
            comm=$(tr -d '\n' <"/proc/$pid/comm" 2>/dev/null || echo "unknown")
            warn "dpkg lock is held by PID $pid ($comm). Waiting up to 90s for it to finish ..."
            waited=1
        fi
        sleep 3
    done
    comm=$(tr -d '\n' <"/proc/$pid/comm" 2>/dev/null || echo "unknown")
    err "dpkg lock is still held by PID $pid ($comm) after 90s. Wait for background apt updates to finish and try again."
    return 1
}

# Download to a temp directory so failed downloads or dpkg errors leave no stray files.
run_official_installer() {
    wait_for_dpkg_lock || return 1
    local tmpd rc
    tmpd=$(mktemp -d) || { err "Could not create a temporary directory"; return 1; }
    if ! curl -fsSL "$INSTALLER_URL" -o "$tmpd/install.sh"; then
        rm -rf "$tmpd"
        err "Could not download the official sing-box installer from $INSTALLER_URL."
        return 1
    fi
    (cd "$tmpd" && sh "$tmpd/install.sh" "$@"); rc=$?
    rm -rf "$tmpd"
    return $rc
}

# Install sing-box if missing, enforce non-root systemd drop-in, sanitize the
# package-default sample config (Shadowsocks on 8080), and prepare base config.
ensure_singbox_ready() {
    if ! has_cmd sing-box; then
        info "Installing sing-box via the official installer ($INSTALLER_URL) ..."
        run_official_installer || die "The official sing-box installer failed."
        has_cmd sing-box || die "sing-box binary not found after installation."
    fi

    if ! id "$SVC_USER" >/dev/null 2>&1; then
        local nologin=/usr/sbin/nologin
        [ -x "$nologin" ] || nologin=/sbin/nologin
        [ -x "$nologin" ] || nologin=/bin/false
        if has_cmd useradd; then
            useradd --system --no-create-home --shell "$nologin" "$SVC_USER" || die "Failed to create user $SVC_USER"
        elif has_cmd adduser; then
            adduser --system --no-create-home --group --shell "$nologin" "$SVC_USER" || die "Failed to create user $SVC_USER"
        else
            die "Neither useradd nor adduser is available to create $SVC_USER."
        fi
    fi

    mkdir -p "$DROPIN_DIR"
    cat > "$DROPIN_FILE" <<EOF
[Service]
User=$SVC_USER
Group=$SVC_USER
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
UMask=0077
EOF
    chmod 644 "$DROPIN_FILE"
    systemctl daemon-reload

    # Backups must NOT end in .json because sing-box loads every *.json under -C.
    if [ -f "$PKG_DEFAULT_CONFIG" ]; then
        local bak="${PKG_DEFAULT_CONFIG}.pkg-default.$(date +%Y%m%d-%H%M%S).bak"
        mv "$PKG_DEFAULT_CONFIG" "$bak" && chmod 600 "$bak"
        info "Moved package-default config.json aside to $bak"
    fi

    mkdir -p "$CONFIG_DIR" "$ACME_DIR" "$MASQ_DIR" "$META_DIR" "$STATE_DIR"
    chown "root:$SVC_USER" "$CONFIG_DIR" "$MASQ_DIR"; chmod 750 "$CONFIG_DIR" "$MASQ_DIR"
    chown -R "$SVC_USER:$SVC_USER" "$ACME_DIR" "$STATE_DIR"; chmod 700 "$ACME_DIR"
    chown root:root "$META_DIR"; chmod 700 "$META_DIR"

    if [ ! -s "$BASE_CONFIG" ]; then
        write_base_config auto
    fi
    chown "root:$SVC_USER" "$BASE_CONFIG"; chmod 640 "$BASE_CONFIG"
}

fmt_bytes() {
    local b=${1:-0}
    if (( 10#$b >= 1048576 )); then
        printf '%d MB' $(( 10#$b / 1048576 ))
    elif (( 10#$b >= 1024 )); then
        printf '%d KB' $(( 10#$b / 1024 ))
    else
        printf '%s B' "$b"
    fi
}

apply_sysctl_file() {
    local content=$1 desc=$2
    mkdir -p "$(dirname "$SYSCTL_FILE")"
    printf '%s' "$content" > "$SYSCTL_FILE"
    chmod 644 "$SYSCTL_FILE"
    rm -f /etc/sysctl.d/99-singbox-quic.conf
    if has_cmd sysctl && sysctl -p "$SYSCTL_FILE" >/dev/null 2>&1; then
        info "Applied $desc ($SYSCTL_FILE)."
        if systemctl is-active --quiet "$SERVICE" 2>/dev/null; then
            systemctl restart "$SERVICE" && info "Restarted $SERVICE so new socket buffers take effect."
        fi
    else
        warn "Could not apply $SYSCTL_FILE (read-only /proc/sys or container environment)."
        return 1
    fi
}

# Menu option: raise UDP/socket rmem_max & wmem_max to >=16 MB (QUIC / Hysteria 2).
do_tune_udp() {
    local target=16777216 rmem wmem
    rmem=$(cat /proc/sys/net/core/rmem_max 2>/dev/null || echo 0)
    wmem=$(cat /proc/sys/net/core/wmem_max 2>/dev/null || echo 0)
    (( 10#${rmem:-0} < target )) && rmem=$target
    (( 10#${wmem:-0} < target )) && wmem=$target
    apply_sysctl_file "net.core.rmem_max = ${rmem}"$'\n'"net.core.wmem_max = ${wmem}"$'\n' \
        "16 MB UDP buffer tuning"
}

# Menu option: enable kernel TCP BBR + fq, raise buffers (>=16 MB) and connection backlogs.
do_tune_tcp_bbr() {
    local target=16777216 rmem wmem tr_max tw_max kv p v cur lines=""
    has_cmd modprobe && modprobe tcp_bbr 2>/dev/null || true

    if grep -qw bbr /proc/sys/net/ipv4/tcp_available_congestion_control 2>/dev/null; then
        lines+="net.core.default_qdisc = fq"$'\n'"net.ipv4.tcp_congestion_control = bbr"$'\n'
    else
        warn "Kernel TCP BBR is unavailable on this kernel; applying 16 MB TCP/UDP buffers only."
    fi

    rmem=$(cat /proc/sys/net/core/rmem_max 2>/dev/null || echo 0)
    wmem=$(cat /proc/sys/net/core/wmem_max 2>/dev/null || echo 0)
    tr_max=$(awk '{print $3}' /proc/sys/net/ipv4/tcp_rmem 2>/dev/null || echo 0)
    tw_max=$(awk '{print $3}' /proc/sys/net/ipv4/tcp_wmem 2>/dev/null || echo 0)
    (( 10#${rmem:-0} < target ))   && rmem=$target
    (( 10#${wmem:-0} < target ))   && wmem=$target
    (( 10#${tr_max:-0} < target )) && tr_max=$target
    (( 10#${tw_max:-0} < target )) && tw_max=$target

    lines+="net.core.rmem_max = $rmem"$'\n'"net.core.wmem_max = $wmem"$'\n'
    lines+="net.ipv4.tcp_rmem = 4096 131072 $tr_max"$'\n'"net.ipv4.tcp_wmem = 4096 131072 $tw_max"$'\n'
    for kv in core.somaxconn:4096 core.netdev_max_backlog:4096 ipv4.tcp_max_syn_backlog:8192; do
        p="/proc/sys/net/${kv%%:*}"; p=${p//./\/}; v=${kv##*:}
        [ -r "$p" ] && cur=$(cat "$p" 2>/dev/null || echo 0) && (( 10#${cur:-0} < v )) && lines+="net.${kv%%:*} = $v"$'\n'
    done
    [ -e /proc/sys/net/ipv4/tcp_notsent_lowat ] && lines+="net.ipv4.tcp_notsent_lowat = 131072"$'\n'
    lines+="net.ipv4.tcp_slow_start_after_idle = 0"$'\n'"net.ipv4.tcp_mtu_probing = 1"$'\n'

    apply_sysctl_file "$lines" "kernel TCP BBR/fq + 16 MB buffer + queue tuning"
}

do_remove_tuning() {
    if [ ! -f "$SYSCTL_FILE" ] && [ ! -f /etc/sysctl.d/99-singbox-quic.conf ]; then
        warn "No custom sing-box sysctl tuning file is installed ($SYSCTL_FILE)."
        return 0
    fi
    rm -f "$SYSCTL_FILE" /etc/sysctl.d/99-singbox-quic.conf
    has_cmd sysctl && sysctl --system >/dev/null 2>&1 || true
    info "Removed custom sysctl tuning file. Reboot to fully revert runtime kernel values to OS defaults."
}

# Report active outbound IP mode from BASE_CONFIG (auto|46|4|64|6|custom).
detect_outbound_mode() {
    local cfg=${1:-$BASE_CONFIG}
    [ -r "$cfg" ] || { printf 'auto'; return 0; }
    if grep -qE '"strategy":[[:space:]]*"prefer_ipv4"' "$cfg"; then
        printf '46'
    elif grep -qE '"strategy":[[:space:]]*"ipv4_only"' "$cfg"; then
        printf '4'
    elif grep -qE '"strategy":[[:space:]]*"prefer_ipv6"' "$cfg"; then
        printf '64'
    elif grep -qE '"strategy":[[:space:]]*"ipv6_only"' "$cfg"; then
        printf '6'
    elif grep -qE '"route"|"dns"' "$cfg"; then
        printf 'custom'
    else
        printf 'auto'
    fi
}

write_base_config() {
    local mode=${1:-auto} cfg=${2:-$BASE_CONFIG} strategy="" tmp
    case $mode in
        46) strategy="prefer_ipv4" ;;
        4)  strategy="ipv4_only" ;;
        64) strategy="prefer_ipv6" ;;
        6)  strategy="ipv6_only" ;;
        auto) strategy="" ;;
        *) return 1 ;;
    esac
    mkdir -p "$(dirname "$cfg")"
    tmp=$(mktemp "${cfg}.XXXXXX") || return 1
    if [ -n "$strategy" ]; then
        cat > "$tmp" <<EOF
{
  "log": { "level": "warn", "timestamp": true },
  "dns": {
    "servers": [{ "type": "local", "tag": "local" }]
  },
  "route": {
    "rules": [{ "action": "resolve", "strategy": "$strategy" }],
    "default_domain_resolver": "local"
  },
  "outbounds": [{ "type": "direct", "tag": "direct" }]
}
EOF
    else
        cat > "$tmp" <<'EOF'
{
  "log": { "level": "warn", "timestamp": true },
  "outbounds": [{ "type": "direct", "tag": "direct" }]
}
EOF
    fi
    chown "root:$SVC_USER" "$tmp" 2>/dev/null || true
    chmod 640 "$tmp"
    mv -f "$tmp" "$cfg"
}

# Report whether Hysteria 2 ignore_client_bandwidth is enabled (on|off).
detect_ignore_bw() {
    [ -r "${1:-$HY2_CONFIG}" ] && grep -qE '"ignore_client_bandwidth":[[:space:]]*true' "${1:-$HY2_CONFIG}" \
        && printf 'on' || printf 'off'
}

write_ignore_bw() {
    local target=$1 cfg=${2:-$HY2_CONFIG} tmp
    tmp=$(mktemp "${cfg}.XXXXXX") || return 1
    awk -v tgt="$target" '
        /"ignore_client_bandwidth"[[:space:]]*:/ { next }
        {
            print
            if (tgt == "on" && !done && $0 ~ /"type":[[:space:]]*"hysteria2"/) {
                print "      \"ignore_client_bandwidth\": true,"
                done = 1
            }
        }
    ' "$cfg" > "$tmp" || { rm -f "$tmp"; return 1; }
    chown "root:$SVC_USER" "$tmp" 2>/dev/null || true
    chmod 640 "$tmp"
    mv -f "$tmp" "$cfg"
}

apply_config_change() {
    local target=$1 msg=$2; shift 2
    local bak
    bak=$(mktemp "${target}.bak.XXXXXX") && cp -a "$target" "$bak" || { rm -f "${bak:-}"; err "Backup failed."; return 1; }
    if ! "$@" || ! sing-box check -C "$CONFIG_DIR" >/dev/null 2>&1; then
        err "Configuration update or sing-box check failed; restoring previous $target."
        sing-box check -C "$CONFIG_DIR" 2>&1 || true
        mv -f "$bak" "$target"
        chown "root:$SVC_USER" "$target" 2>/dev/null || true
        chmod 640 "$target"
        return 1
    fi
    if systemctl is-active --quiet "$SERVICE" 2>/dev/null; then
        if systemctl restart "$SERVICE" && sleep 1 && systemctl is-active --quiet "$SERVICE" 2>/dev/null; then
            info "$msg (restarted $SERVICE)."
        else
            mv -f "$bak" "$target"
            chown "root:$SVC_USER" "$target" 2>/dev/null || true
            chmod 640 "$target"
            systemctl restart "$SERVICE" 2>/dev/null || true
            err "Restart failed; restored previous $target."; return 1
        fi
    else
        info "$msg."
    fi
    rm -f "$bak"
}

do_outbound_mode() {
    has_cmd sing-box || { warn "sing-box is not installed yet. Install Hysteria 2 or VLESS first."; return 1; }
    [ -s "$BASE_CONFIG" ] || { warn "Base config ($BASE_CONFIG) is missing. Install a protocol first."; return 1; }
    local cur choice mode
    cur=$(detect_outbound_mode "$BASE_CONFIG")
    echo
    info "Current outbound IP mode: $cur"
    printf '  1. auto (default)  2. 46 (IPv4-first)  3. 4 (IPv4-only)  4. 64 (IPv6-first)  5. 6 (IPv6-only)  0. Cancel\n'
    read -rp "Select outbound IP mode [0-5]: " choice || return 0
    case $choice in
        1) mode=auto ;; 2) mode=46 ;; 3) mode=4 ;; 4) mode=64 ;; 5) mode=6 ;;
        0|"") return 0 ;; *) warn "Invalid option: $choice"; return 1 ;;
    esac
    [ "$cur" = "$mode" ] && { info "Outbound IP mode is already $mode."; return 0; }
    [ "$cur" = "custom" ] && { warn "Custom route/dns rules detected in $BASE_CONFIG."; confirm "Overwrite it?" || return 0; }
    apply_config_change "$BASE_CONFIG" "Outbound IP mode set to $mode" write_base_config "$mode" "$BASE_CONFIG"
}

do_toggle_ignore_bw() {
    [ -s "$HY2_CONFIG" ] || { warn "Hysteria 2 is not configured yet. Run option 1 first."; return 1; }
    local cur next
    cur=$(detect_ignore_bw "$HY2_CONFIG")
    [ "$cur" = "on" ] && next=off || next=on
    apply_config_change "$HY2_CONFIG" "Hysteria 2 ignore_client_bandwidth set to $next" write_ignore_bw "$next" "$HY2_CONFIG"
}

validate_or_rollback() {
    local target=$1 backup=$2 out
    if out=$(sing-box check -C "$CONFIG_DIR" 2>&1); then
        return 0
    fi
    err "sing-box configuration check failed:"
    printf '%s\n' "$out" >&2
    if [ -n "$backup" ] && [ -f "$backup" ]; then
        cp -a "$backup" "$target" && chown "root:$SVC_USER" "$target" && chmod 640 "$target"
        warn "Restored previous configuration from $backup"
    else
        rm -f "$target"
    fi
    return 1
}

write_masq_page() {
    local domain=$1
    mkdir -p "$MASQ_DIR"
    cat > "$MASQ_DIR/index.html" <<HTML
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>$domain</title>
<style>
  html { color-scheme: light dark; }
  body { max-width: 34rem; margin: 12vh auto; padding: 0 1.5rem;
         font: 16px/1.7 system-ui, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
  h1 { font-size: 1.15rem; font-weight: 600; margin: 0 0 1.25rem; }
  p { margin: 0 0 .85rem; }
  footer { margin-top: 3.5rem; font-size: .78rem; opacity: .55; }
</style>
</head>
<body>
<h1>$domain</h1>
<p>This domain is reserved for future use.</p>
<p>Nothing is currently hosted here.</p>
<footer>&copy; $(date +%Y) $domain &middot; All rights reserved.</footer>
</body>
</html>
HTML
    chown "root:$SVC_USER" "$MASQ_DIR" "$MASQ_DIR/index.html"
    chmod 750 "$MASQ_DIR" && chmod 640 "$MASQ_DIR/index.html"
}

print_hy2_info() {
    [ -s "$HY2_META" ] || { warn "Hysteria 2 is not configured."; return 1; }
    local domain port password email bw_up bw_down server_ip bw_line hop hop_line="" hop_q=""
    domain=$(meta_get "$HY2_META" DOMAIN);     port=$(meta_get "$HY2_META" PORT)
    password=$(meta_get "$HY2_META" PASSWORD); email=$(meta_get "$HY2_META" EMAIL)
    bw_up=$(meta_get "$HY2_META" BW_UP);       bw_down=$(meta_get "$HY2_META" BW_DOWN)
    hop=$(meta_get "$HY2_META" HOP 2>/dev/null || true)
    server_ip=$(meta_get "$HY2_META" SERVER_IP 2>/dev/null || true)
    [ -n "$server_ip" ] || server_ip=$(detect_public_ip || true)
    [ -n "$server_ip" ] || server_ip=$domain

    if [ "${bw_up:-0}" = "0" ] && [ "${bw_down:-0}" = "0" ]; then
        bw_line="Unlimited (no server cap; client controls BBR vs Brutal)"
    else
        bw_line="${bw_up:-0} Mbps server upload (client download) / ${bw_down:-0} Mbps server download (client upload)"
    fi

    if [ -n "$hop" ]; then
        hop_line="  Port hopping   : $hop/udp (server redirects to $port)"$'\n'
        hop_q="&mport=$hop"
    fi

    cat <<EOF
${CYAN}[Hysteria 2]${NC}
  Server IP      : $server_ip
  Domain / SNI   : $domain
  Port           : $port/udp
${hop_line}  Password       : $password
  ACME email     : $email
  Config         : $HY2_CONFIG
  Masquerade page: $MASQ_DIR/index.html
  Bandwidth      : $bw_line
  Outbound IP    : $(detect_outbound_mode "$BASE_CONFIG")
  Force BBR      : $(detect_ignore_bw "$HY2_CONFIG")
  Client URL     : hysteria2://$(url_encode "$password")@$(format_uri_host "$server_ip"):${port}/?sni=${domain}${hop_q}#$(url_encode "$domain")
EOF
}

print_vless_info() {
    [ -s "$VLESS_META" ] || { warn "VLESS REALITY is not configured."; return 1; }
    local host port uuid sni privkey pubkey sid remark
    host=$(meta_get "$VLESS_META" HOST);       port=$(meta_get "$VLESS_META" PORT)
    uuid=$(meta_get "$VLESS_META" UUID);       sni=$(meta_get "$VLESS_META" SNI)
    privkey=$(meta_get "$VLESS_META" PRIVATE_KEY 2>/dev/null || sed -n 's/.*"private_key":[[:space:]]*"\([^"]*\)".*/\1/p' "$VLESS_CONFIG" 2>/dev/null | head -n1)
    pubkey=$(meta_get "$VLESS_META" PUBLIC_KEY); sid=$(meta_get "$VLESS_META" SHORT_ID)
    remark=$(meta_get "$VLESS_META" REMARK)

    cat <<EOF
${CYAN}[VLESS REALITY + XTLS-Vision]${NC}
  Address        : $host
  Port           : $port/tcp
  UUID           : $uuid
  Flow           : xtls-rprx-vision
  Security       : reality
  SNI / Target   : $sni (handshake $sni:443)
  Fingerprint    : chrome
  Private Key    : ${privkey:-<inspect $VLESS_CONFIG>}
  Public Key     : $pubkey
  Short ID       : $sid
  Config         : $VLESS_CONFIG
  Outbound IP    : $(detect_outbound_mode "$BASE_CONFIG")
  Client URL     : vless://${uuid}@$(format_uri_host "$host"):${port}?encryption=none&flow=xtls-rprx-vision&security=reality&sni=$(url_encode "$sni")&fp=chrome&pbk=$(url_encode "$pubkey")&sid=${sid}&type=tcp#$(url_encode "$remark")
EOF
}

wait_acme_cert() {
    local domain=$1 i
    systemctl restart "$SERVICE"
    for i in $(seq 1 30); do
        if systemctl is-active --quiet "$SERVICE" \
            && [ -n "$(find "$ACME_DIR" -name "${domain}.crt" -size +0c 2>/dev/null | head -n1)" ]; then
            return 0
        fi
        systemctl is-failed --quiet "$SERVICE" && return 1
        sleep 2
    done
    return 1
}

# ---- Port hopping (UDP range redirected to the Hysteria 2 listen port) ----
HOP_SERVICE=hy2-port-hop.service
HOP_UNIT=/etc/systemd/system/$HOP_SERVICE

valid_hop_range() {
    local a b
    [[ $1 =~ ^([0-9]+)-([0-9]+)$ ]] || return 1
    a=$((10#${BASH_REMATCH[1]})); b=$((10#${BASH_REMATCH[2]}))
    valid_port "$a" && valid_port "$b" && (( a < b ))
}

hop_remove() {
    if [ -f "$HOP_UNIT" ]; then
        systemctl disable --now "$HOP_SERVICE" >/dev/null 2>&1 || true
        rm -f "$HOP_UNIT"
        systemctl daemon-reload
    fi
}

# hop_apply RANGE(a-b) PORT: persist iptables REDIRECT rules via a systemd oneshot unit.
hop_apply() {
    local a=${1%-*} b=${1#*-} port=$2 rule
    has_cmd iptables || { err "iptables not found. Install it first (e.g. apt -y install iptables)."; return 1; }
    hop_remove
    rule="-p udp --dport $a:$b -m comment --comment hy2-port-hop -j REDIRECT --to-ports $port"
    cat > "$HOP_UNIT" <<EOF
[Unit]
Description=Hysteria 2 port hopping ($a-$b -> $port/udp)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'iptables -t nat -C PREROUTING $rule 2>/dev/null || iptables -t nat -A PREROUTING $rule'
ExecStart=-/bin/sh -c 'ip6tables -t nat -C PREROUTING $rule 2>/dev/null || ip6tables -t nat -A PREROUTING $rule'
ExecStop=-/bin/sh -c 'iptables -t nat -D PREROUTING $rule'
ExecStop=-/bin/sh -c 'ip6tables -t nat -D PREROUTING $rule'

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    if systemctl enable --now "$HOP_SERVICE" >/dev/null 2>&1; then
        info "Port hopping enabled: UDP $a-$b -> $port"
    else
        err "Failed to enable $HOP_SERVICE. Check: journalctl -u $HOP_SERVICE"; return 1
    fi
}

# Prompt for a hop range; result in $HOP_RANGE (empty = disabled). $1 = previous value.
ask_hop_range() {
    local prev=$1 in
    while true; do
        read -rp "UDP port hopping range, e.g. 20000-30000 (Enter = ${prev:-disabled}, 0 = disable): " in || return 1
        in=$(trim_ws "$in")
        [ -z "$in" ] && in=${prev:-0}
        if [ "$in" = 0 ]; then HOP_RANGE=""; return 0; fi
        valid_hop_range "$in" && { HOP_RANGE=$in; return 0; }
        err "Invalid range: $in (format START-END, START < END, within 1-65535)"
    done
}

# Update the HOP= entry of a metadata file.
meta_set_hop() {
    local f=$1 r=$2
    sed -i '/^HOP=/d' "$f"
    [ -n "$r" ] && printf 'HOP=%s\n' "$r" >> "$f"
    return 0
}

do_port_hop() {
    local meta=$1 port prev
    [ -s "$meta" ] || { warn "Hysteria 2 is not configured yet. Install it first."; return 1; }
    port=$(meta_get "$meta" PORT) || return 1
    prev=$(meta_get "$meta" HOP 2>/dev/null || true)
    ask_hop_range "$prev" || return 0
    if [ -n "$HOP_RANGE" ]; then
        hop_apply "$HOP_RANGE" "$port" || return 1
        firewall_hint "Port hopping needs ${HOP_RANGE}/udp open." "${HOP_RANGE/-/:}/udp"
    else
        hop_remove; info "Port hopping disabled."
    fi
    meta_set_hop "$meta" "$HOP_RANGE"
    echo; print_hy2_info
}

do_install_hy2() {
    local hop_prev port domain email password bw_up bw_down listen_addr bak="" ok=0 bw_json="" prev_ignore_bw=off ignore_json=""

    echo
    info "Hysteria 2 installation wizard (press Enter to accept defaults)"

    if systemctl is-active --quiet hysteria-server.service 2>/dev/null; then
        warn "Legacy hysteria-server.service is active and may conflict on port 80 or the same UDP port."
        confirm "Continue anyway?" || return 0
    fi

    read -rp "UDP port (default 8443): " port || return 0
    port=$(trim_ws "${port:-8443}")
    valid_port "$port" || { err "Invalid port: $port"; return 1; }
    port=$((10#$port))

    hop_prev=$(meta_get "$HY2_META" HOP 2>/dev/null || true)
    ask_hop_range "$hop_prev" || return 0

    read -rp "Domain name (must resolve to this server's IP with CDN disabled): " domain || return 0
    domain=$(normalize_domain "$domain")
    valid_domain "$domain" || { err "Invalid domain: $domain (e.g. us.example.com)"; return 1; }

    read -rp "ACME email address (default admin@$domain): " email || return 0
    email=$(trim_ws "${email:-admin@$domain}")
    valid_email "$email" || { err "Invalid email address: $email"; return 1; }

    read -rp "Password (leave blank to generate a strong random password): " password || return 0
    if [ -z "$password" ]; then
        password=$(gen_password)
        info "Generated password: $password"
    fi

    read -rp "Server upload / client download (integer Mbps, default 0 for unlimited): " bw_up || return 0
    bw_up=$(trim_ws "${bw_up:-0}")
    valid_speed "$bw_up" || { err "Invalid bandwidth: $bw_up (use a non-negative integer)"; return 1; }
    bw_up=$((10#$bw_up))

    read -rp "Server download / client upload (integer Mbps, default 0 for unlimited): " bw_down || return 0
    bw_down=$(trim_ws "${bw_down:-0}")
    valid_speed "$bw_down" || { err "Invalid bandwidth: $bw_down (use a non-negative integer)"; return 1; }
    bw_down=$((10#$bw_down))

    warn_if_port_used tcp 80 "TCP port 80 is in use; the ACME HTTP-01 challenge may fail." || return 0
    warn_if_port_used udp "$port" "UDP port $port is in use (expected if reconfiguring Hysteria 2)." || return 0

    ensure_singbox_ready
    listen_addr=$(detect_listen_addr)
    if [ -s "$HY2_CONFIG" ]; then
        prev_ignore_bw=$(detect_ignore_bw "$HY2_CONFIG")
        bak="${HY2_CONFIG}.$(date +%Y%m%d-%H%M%S).bak"
        cp -a "$HY2_CONFIG" "$bak" && info "Backed up previous Hysteria 2 config to $bak"
    fi
    write_masq_page "$domain"

    [ "$prev_ignore_bw" = "on" ] && ignore_json=$'\n'"      \"ignore_client_bandwidth\": true,"
    [ "$bw_up" != "0" ]   && bw_json+=$'\n'"      \"up_mbps\": $bw_up,"
    [ "$bw_down" != "0" ] && bw_json+=$'\n'"      \"down_mbps\": $bw_down,"

    install -m 640 -o root -g "$SVC_USER" /dev/null "$HY2_CONFIG"
    cat > "$HY2_CONFIG" <<EOF
{
  "inbounds": [
    {
      "type": "hysteria2",${ignore_json}
      "tag": "hy2-in",
      "listen": $(json_quote "$listen_addr"),
      "listen_port": $port,${bw_json}
      "users": [{ "name": "default", "password": $(json_quote "$password") }],
      "masquerade": { "type": "file", "directory": $(json_quote "$MASQ_DIR") },
      "tls": {
        "enabled": true,
        "certificate_provider": {
          "type": "acme",
          "domain": [$(json_quote "$domain")],
          "email": $(json_quote "$email"),
          "data_directory": $(json_quote "$ACME_DIR"),
          "disable_tls_alpn_challenge": true
        }
      }
    }
  ]
}
EOF
    validate_or_rollback "$HY2_CONFIG" "$bak" || return 1
    [ "$prev_ignore_bw" = "on" ] && info "Preserved ignore_client_bandwidth: true."

    local server_ip
    server_ip=$(detect_public_ip || true)
    install -m 600 -o root -g root /dev/null "$HY2_META"
    printf 'SERVER_IP=%s\nDOMAIN=%s\nPORT=%s\nPASSWORD=%s\nEMAIL=%s\nBW_UP=%s\nBW_DOWN=%s\n' \
        "$server_ip" "$domain" "$port" "$password" "$email" "$bw_up" "$bw_down" > "$HY2_META"
    if [ -n "$HOP_RANGE" ]; then
        hop_apply "$HOP_RANGE" "$port" && meta_set_hop "$HY2_META" "$HOP_RANGE" \
            || warn "Port hopping was not enabled; use the menu option later to retry."
    else
        hop_remove
    fi

    systemctl enable "$SERVICE" >/dev/null 2>&1
    info "Restarting $SERVICE and waiting up to 60 seconds for ACME certificate issuance ..."
    if wait_acme_cert "$domain"; then
        ok=1
    else
        err "Failed to obtain an ACME certificate via Let's Encrypt. Recent logs:"
        journalctl -u "$SERVICE" -n 25 --no-pager 2>/dev/null || true
        echo
        if confirm "Retry ACME certificate issuance using ZeroSSL instead?"; then
            sed -i '/"type":[[:space:]]*"acme",/a\          "provider": "zerossl",' "$HY2_CONFIG"
            if sing-box check -C "$CONFIG_DIR" >/dev/null 2>&1; then
                info "Switched ACME CA to ZeroSSL; waiting up to 60 seconds for certificate issuance ..."
                if wait_acme_cert "$domain"; then
                    ok=1
                else
                    err "ZeroSSL certificate issuance also failed. Recent logs:"
                    journalctl -u "$SERVICE" -n 25 --no-pager 2>/dev/null || true
                    echo
                fi
            else
                err "Failed to enable ZeroSSL provider in $HY2_CONFIG."
                sing-box check -C "$CONFIG_DIR" 2>&1 || true
            fi
        fi
    fi

    echo
    if [ "$ok" = 1 ]; then
        info "Hysteria 2 installation complete. Service is active and certificate issued."
        print_hy2_info
    else
        warn "Check DNS, TCP port 80 reachability, Cloudflare CDN (must be off), and firewall rules."
        warn "Config saved to $HY2_CONFIG. After fixing, run: systemctl restart $SERVICE"
    fi
    firewall_hint "Hysteria 2 uses ${port}/udp${HOP_RANGE:+ (+ hopping ${HOP_RANGE}/udp)}; ACME HTTP-01 requires 80/tcp." "80/tcp" "${port}/udp" ${HOP_RANGE:+"${HOP_RANGE/-/:}/udp"}
    echo
}

do_install_vless() {
    local port sni uuid host remark detected_ip listen_addr bak="" st keypair privkey pubkey sid

    echo
    info "VLESS (REALITY + XTLS-Vision) installation wizard (press Enter to accept defaults)"

    if systemctl is-active --quiet xray.service 2>/dev/null && [ -s /usr/local/etc/xray/config.json ]; then
        warn "xray.service currently has an active config (/usr/local/etc/xray/config.json)."
        warn "Running both on the same TCP port will conflict."
        confirm "Continue anyway?" || return 0
    fi

    read -rp "TCP port (default 443): " port || return 0
    port=$(trim_ws "${port:-443}")
    valid_port "$port" || { err "Invalid port: $port"; return 1; }
    port=$((10#$port))

    read -rp "REALITY target SNI (TLS 1.3 + H2 site, default www.nvidia.com): " sni || return 0
    sni=$(normalize_domain "${sni:-www.nvidia.com}")
    valid_domain "$sni" || { err "Invalid target domain: $sni (e.g. www.nvidia.com)"; return 1; }

    info "Checking TLS 1.3 and HTTP/2 support on ${sni}:443 ..."
    check_reality_target "$sni"; st=$?
    case $st in
        0) info "Target ${sni}:443 supports TLS 1.3 and H2." ;;
        1) warn "Could not verify TLS 1.3 + H2 on ${sni}:443."
           confirm "Continue with $sni anyway?" || return 0 ;;
        2) warn "openssl is not installed; skipping TLS 1.3 + H2 probe." ;;
    esac

    detected_ip=$(detect_public_ip || true)
    if [ -n "$detected_ip" ]; then
        read -rp "Public server IP or domain for client configs (default $detected_ip): " host || return 0
        host=$(normalize_host "${host:-$detected_ip}")
    else
        read -rp "Public server IP or domain for client configs: " host || return 0
        host=$(normalize_host "$host")
    fi
    valid_host "$host" || { err "Invalid server address: $host"; return 1; }

    read -rp "Node remark / label (default VLESS-$host): " remark || return 0
    remark=$(trim_ws "${remark:-VLESS-$host}")
    remark=${remark:-VLESS-$host}

    read -rp "UUID (leave blank to generate random): " uuid || return 0
    uuid=$(trim_ws "$uuid"); uuid=${uuid,,}
    if [ -n "$uuid" ]; then
        valid_uuid "$uuid" || { err "Invalid UUID: $uuid (expected 8-4-4-4-12 hex)"; return 1; }
    fi

    read -rp "REALITY short ID (2-16 even-length hex chars, leave blank to generate random): " sid || return 0
    sid=$(trim_ws "$sid"); sid=${sid,,}
    if [ -n "$sid" ]; then
        valid_short_id "$sid" || { err "Invalid short ID: $sid (use 2-16 even-length hex chars)"; return 1; }
    fi

    warn_if_port_used tcp "$port" "TCP port $port is in use (expected if reconfiguring VLESS)." || return 0

    ensure_singbox_ready
    listen_addr=$(detect_listen_addr)

    if [ -z "$uuid" ]; then
        uuid=$(sing-box generate uuid 2>/dev/null | tr -d '[:space:]')
        valid_uuid "$uuid" || die "Failed to generate UUID via sing-box."
        info "Generated UUID: $uuid"
    fi

    keypair=$(sing-box generate reality-keypair 2>/dev/null) || die "Failed to generate REALITY keypair."
    privkey=$(printf '%s\n' "$keypair" | awk -F':[[:space:]]*' '/^PrivateKey:/ {print $2; exit}')
    pubkey=$(printf '%s\n' "$keypair" | awk -F':[[:space:]]*' '/^PublicKey:/ {print $2; exit}')
    [ -n "$privkey" ] && [ -n "$pubkey" ] || die "Could not parse 'sing-box generate reality-keypair' output."

    [ -n "$sid" ] || sid=$(gen_short_id | tr -d '[:space:]')
    [ -n "$sid" ] || die "Failed to generate REALITY short_id."

    if [ -s "$VLESS_CONFIG" ]; then
        bak="${VLESS_CONFIG}.$(date +%Y%m%d-%H%M%S).bak"
        cp -a "$VLESS_CONFIG" "$bak" && info "Backed up previous VLESS config to $bak"
    fi

    install -m 640 -o root -g "$SVC_USER" /dev/null "$VLESS_CONFIG"
    cat > "$VLESS_CONFIG" <<EOF
{
  "inbounds": [
    {
      "type": "vless",
      "tag": "vless-in",
      "listen": $(json_quote "$listen_addr"),
      "listen_port": $port,
      "users": [{ "name": "default", "uuid": $(json_quote "$uuid"), "flow": "xtls-rprx-vision" }],
      "tls": {
        "enabled": true,
        "server_name": $(json_quote "$sni"),
        "reality": {
          "enabled": true,
          "handshake": { "server": $(json_quote "$sni"), "server_port": 443 },
          "private_key": $(json_quote "$privkey"),
          "short_id": [$(json_quote "$sid")],
          "max_time_difference": "1m"
        }
      }
    }
  ]
}
EOF
    validate_or_rollback "$VLESS_CONFIG" "$bak" || return 1

    install -m 600 -o root -g root /dev/null "$VLESS_META"
    printf 'HOST=%s\nPORT=%s\nUUID=%s\nSNI=%s\nPRIVATE_KEY=%s\nPUBLIC_KEY=%s\nSHORT_ID=%s\nREMARK=%s\n' \
        "$host" "$port" "$uuid" "$sni" "$privkey" "$pubkey" "$sid" "$remark" > "$VLESS_META"

    systemctl enable "$SERVICE" >/dev/null 2>&1
    info "Restarting $SERVICE ..."
    systemctl restart "$SERVICE"
    sleep 2

    echo
    if systemctl is-active --quiet "$SERVICE"; then
        info "VLESS REALITY installation complete. Service is active."
        print_vless_info
    else
        err "$SERVICE failed to start. Recent logs:"
        journalctl -u "$SERVICE" -n 30 --no-pager 2>/dev/null || true
        echo
        warn "Configuration saved to $VLESS_CONFIG."
    fi
    firewall_hint "VLESS REALITY uses ${port}/tcp." "${port}/tcp"
    echo
}

remove_protocol() {
    local label=$1 cfg=$2 meta=$3; shift 3
    if [ ! -f "$cfg" ] && [ ! -f "$meta" ]; then
        warn "$label is not configured."; return 0
    fi
    confirm "Remove $label configuration${1:+ and associated files}?" || { warn "Canceled"; return 0; }
    [ "$meta" = "$HY2_META" ] && hop_remove
    rm -f "$cfg" "$meta"
    [ $# -gt 0 ] && rm -rf "$@"

    if has_any_protocol; then
        if sing-box check -C "$CONFIG_DIR" && systemctl restart "$SERVICE"; then
            info "$label removed. Remaining protocols are still running."
        else
            err "$label removed, but restarting $SERVICE failed. Check: journalctl -u $SERVICE -n 30"
            return 1
        fi
    else
        systemctl stop "$SERVICE" 2>/dev/null || true
        info "$label removed. No protocols remain configured; $SERVICE stopped."
    fi
}

do_show_info() {
    echo
    local shown=0
    if [ -s "$HY2_META" ]; then print_hy2_info; echo; shown=1
    elif [ -s "$HY2_CONFIG" ]; then warn "Hysteria 2 config exists ($HY2_CONFIG) but metadata ($HY2_META) is missing."; shown=1; fi
    if [ -s "$VLESS_META" ]; then print_vless_info; echo; shown=1
    elif [ -s "$VLESS_CONFIG" ]; then warn "VLESS config exists ($VLESS_CONFIG) but metadata ($VLESS_META) is missing."; shown=1; fi
    [ "$shown" -eq 0 ] && warn "No protocols are currently configured."
}

do_show_config() {
    local f shown=0
    for f in "$BASE_CONFIG" "$HY2_CONFIG" "$VLESS_CONFIG"; do
        if [ -s "$f" ]; then
            printf '\n%s[%s]%s\n' "$CYAN" "$f" "$NC"
            cat "$f"
            shown=1
        fi
    done
    [ "$shown" -eq 1 ] || warn "No sing-box configuration files found under $CONFIG_DIR."
}

do_service_action() {
    local action=$1
    systemctl cat "$SERVICE" >/dev/null 2>&1 || { warn "$SERVICE is not installed."; return 1; }
    if [ "$action" != "stop" ] && ! has_any_protocol; then
        warn "No protocols are configured yet. Install Hysteria 2 or VLESS first."; return 1
    fi
    systemctl "$action" "$SERVICE" \
        && info "Service action succeeded: systemctl $action $SERVICE" \
        || { err "Service action failed: systemctl $action $SERVICE"; return 1; }
}

do_toggle_autostart() {
    systemctl cat "$SERVICE" >/dev/null 2>&1 || { warn "$SERVICE is not installed."; return 1; }
    if systemctl is-enabled --quiet "$SERVICE" 2>/dev/null; then
        systemctl disable "$SERVICE" && info "Disabled startup at boot for $SERVICE"
    else
        systemctl enable "$SERVICE" && info "Enabled startup at boot for $SERVICE"
    fi
}

do_upgrade() {
    info "Upgrading sing-box via the official installer ($INSTALLER_URL) ..."
    run_official_installer || { err "Upgrade failed."; return 1; }
    ensure_singbox_ready
    if has_any_protocol; then
        if sing-box check -C "$CONFIG_DIR"; then
            systemctl restart "$SERVICE"
            info "Upgraded to sing-box $(singbox_version) and restarted $SERVICE."
        else
            err "Configuration check failed after upgrade. Please inspect $CONFIG_DIR."
            return 1
        fi
    else
        info "Upgraded to sing-box $(singbox_version)."
    fi
}

do_uninstall_all() {
    confirm "Uninstall sing-box completely? This deletes the package, $CONFIG_DIR, $STATE_DIR, custom sysctl tuning (if any), and user $SVC_USER." \
        || { warn "Uninstall canceled"; return 0; }

    systemctl stop "$SERVICE" 2>/dev/null || true
    systemctl disable "$SERVICE" 2>/dev/null || true

    if has_cmd dpkg && dpkg -s sing-box >/dev/null 2>&1; then
        wait_for_dpkg_lock && apt-get purge -y sing-box || warn "apt-get purge returned nonzero; continuing cleanup."
    elif has_cmd rpm && rpm -q sing-box >/dev/null 2>&1; then
        if has_cmd dnf; then dnf remove -y sing-box || warn "dnf remove failed; continuing cleanup."
        elif has_cmd yum; then yum remove -y sing-box || warn "yum remove failed; continuing cleanup."; fi
    elif has_cmd pacman && pacman -Qi sing-box >/dev/null 2>&1; then
        pacman -Rns --noconfirm sing-box || warn "pacman remove failed; continuing cleanup."
    else
        rm -f /usr/bin/sing-box /usr/local/bin/sing-box \
              /etc/systemd/system/sing-box.service /etc/systemd/system/sing-box@.service
    fi

    hop_remove
    rm -rf "$CONFIG_DIR" "$STATE_DIR" "$DROPIN_DIR"
    rm -f "$SYSCTL_FILE" /etc/sysctl.d/99-singbox-quic.conf \
          "/etc/systemd/system/multi-user.target.wants/$SERVICE" \
          /etc/systemd/system/multi-user.target.wants/sing-box@*.service
    id "$SVC_USER" >/dev/null 2>&1 && userdel "$SVC_USER" 2>/dev/null || true
    systemctl daemon-reload
    info "Uninstall complete."
}

print_menu() {
    local svc_state="not installed" hy2_state="not configured" vless_state="not configured" ver p d s fbbr ob cc tw rmem wmem
    if has_cmd sing-box; then
        ver=$(singbox_version)
        systemctl is-active --quiet "$SERVICE" 2>/dev/null \
            && svc_state="${GREEN}active${NC} (${ver:-installed})" \
            || svc_state="${YELLOW}inactive${NC} (${ver:-installed})"
    fi
    if [ -s "$HY2_CONFIG" ]; then
        p=$(meta_get "$HY2_META" PORT 2>/dev/null || echo "?")
        d=$(meta_get "$HY2_META" DOMAIN 2>/dev/null || true)
        fbbr=$(detect_ignore_bw "$HY2_CONFIG")
        hy2_state="${GREEN}configured :${p}/udp${d:+ ($d)}${NC} | ForceBBR [${fbbr}]"
    fi
    if [ -s "$VLESS_CONFIG" ]; then
        p=$(meta_get "$VLESS_META" PORT 2>/dev/null || echo "?")
        s=$(meta_get "$VLESS_META" SNI 2>/dev/null || true)
        vless_state="${GREEN}configured :${p}/tcp${s:+ ($s)}${NC}"
    fi
    ob=$(detect_outbound_mode "$BASE_CONFIG")
    cc=$(cat /proc/sys/net/ipv4/tcp_congestion_control 2>/dev/null || echo "?")
    tw=$(fmt_bytes "$(awk '{print $3}' /proc/sys/net/ipv4/tcp_wmem 2>/dev/null || echo 0)")
    rmem=$(fmt_bytes "$(cat /proc/sys/net/core/rmem_max 2>/dev/null || echo 0)")
    wmem=$(fmt_bytes "$(cat /proc/sys/net/core/wmem_max 2>/dev/null || echo 0)")

    cat <<EOF
sing-box Proxy Installer (Hysteria 2 + VLESS REALITY)
=====================================================
Service  : $svc_state
Hysteria2: $hy2_state
VLESS    : $vless_state
Network  : TCP CC [$cc] | TCP wmem [$tw] | rmem/wmem [$rmem / $wmem] | Outbound [$ob]

--- Protocols & Configuration ---
1. Install / Reconfigure Hysteria 2
2. Install / Reconfigure VLESS (REALITY + Vision)
3. Remove Hysteria 2
4. Remove VLESS
5. Show connection info
6. Show server configs ($CONFIG_DIR/*.json)
7. Set outbound IP preference (auto / 46 / 4 / 64 / 6)
8. Toggle Hysteria 2 ignore_client_bandwidth (force bidirectional BBR)

--- Service ---
9. Start sing-box
10. Stop sing-box
11. Restart sing-box
12. Toggle startup at boot
13. Upgrade sing-box
14. Uninstall sing-box completely

--- System Tuning (Optional) ---
15. Enable 16 MB UDP buffers (QUIC / Hysteria 2)
16. Enable kernel TCP BBR + fq + 16 MB buffers + queue tuning
17. Remove custom sysctl tuning

--- Port Hopping ---
18. Set / change / disable Hysteria 2 UDP port hopping
0. Exit
EOF
}

main() {
    [ "$(id -u)" -eq 0 ] || die "Run as root: sudo bash singbox.sh"
    has_cmd curl      || die "curl is required. Install it first (e.g. apt -y install curl)."
    has_cmd systemctl || die "This script requires systemd. OpenWrt, Alpine, and NixOS are unsupported."
    [ -t 0 ] || warn "The interactive menu requires terminal input. Use bash <(curl ...) instead of curl | bash."

    local choice
    while true; do
        print_menu
        read -rp "Select an option [0-18]: " choice || exit 0
        case $choice in
            1)  do_install_hy2 ;;
            2)  do_install_vless ;;
            3)  remove_protocol "Hysteria 2" "$HY2_CONFIG" "$HY2_META" "$MASQ_DIR" "$ACME_DIR" ;;
            4)  remove_protocol "VLESS REALITY" "$VLESS_CONFIG" "$VLESS_META" ;;
            5)  do_show_info ;;
            6)  do_show_config ;;
            7)  do_outbound_mode ;;
            8)  do_toggle_ignore_bw ;;
            9)  do_service_action start ;;
            10) do_service_action stop ;;
            11) do_service_action restart ;;
            12) do_toggle_autostart ;;
            13) do_upgrade ;;
            14) do_uninstall_all ;;
            15) do_tune_udp ;;
            16) do_tune_tcp_bbr ;;
            17) do_remove_tuning ;;
            18) do_port_hop "$HY2_META" ;;
            0)  echo "Exiting"; exit 0 ;;
            *)  warn "Invalid option: $choice" ;;
        esac
        echo
    done
}

main
