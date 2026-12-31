#!/bin/bash
#
# VLESS REALITY + XTLS-Vision one-click installer (official XTLS/Xray-core, hardened)

# Bash-specific features such as [[ ]] and ${var,,} cause errors in sh or dash.
if [ -z "${BASH_VERSION:-}" ]; then
    echo "Run this script with Bash: bash vless.sh" >&2
    exit 1
fi

set -uo pipefail

CONFIG_DIR=/usr/local/etc/xray
CONFIG_FILE=$CONFIG_DIR/config.json
META_FILE=$CONFIG_DIR/meta.env

SERVICE=xray.service
SYSCTL_FILE=/etc/sysctl.d/99-xray-net.conf
INSTALLER_URL=https://github.com/XTLS/Xray-install/raw/main/install-release.sh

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
valid_host()     { valid_ipv4 "$1" || valid_ipv6 "$1" || valid_domain "$1"; }
valid_uuid()     { [[ $1 =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]]; }
valid_short_id() { [[ $1 =~ ^([0-9a-fA-F]{2}){1,8}$ ]]; }
valid_privkey()  { [[ $1 =~ ^[A-Za-z0-9_-]{42,44}={0,2}$ ]]; }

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

format_uri_host() { [[ $1 == *:* ]] && printf '[%s]' "$1" || printf '%s' "$1"; }

# Escape a string as a double-quoted literal valid in both JSON and YAML.
quote_str() {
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

# Read a KEY=VALUE entry from a metadata file without executing it.
meta_get() {
    [ -r "$1" ] || return 1
    awk -v k="$2" 'index($0, k "=") == 1 { print substr($0, length(k) + 2); f=1; exit } END { exit !f }' "$1"
}

gen_short_id() {
    if has_cmd openssl; then
        openssl rand -hex 8
    else
        (tr -dc '0-9a-f' </dev/urandom 2>/dev/null || true) | head -c 16
        printf '\n'
    fi
}

# Parse xray x25519 output across old ("Private key"/"Public key") and v25+/v26+ ("PrivateKey"/"Password (PublicKey)") formats.
parse_x25519() {
    awk '
        {
            sub(/\r$/, "")
            if ($0 ~ /^[[:space:]]*(PrivateKey|Private key):[[:space:]]*/) {
                sub(/^[[:space:]]*(PrivateKey|Private key):[[:space:]]*/, "")
                priv = $1
            } else if ($0 ~ /^[[:space:]]*(Password \(PublicKey\)|Password|PublicKey|Public key):[[:space:]]*/) {
                sub(/^[[:space:]]*(Password \(PublicKey\)|Password|PublicKey|Public key):[[:space:]]*/, "")
                pub = $1
            }
        }
        END { if (priv != "" && pub != "") printf "%s %s\n", priv, pub; else exit 1 }
    '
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

# Probe outbound IPv6 connectivity; optional $1 binds source IPv6.
probe_ipv6() {
    local extra=() url ip
    [ -n "${1:-}" ] && extra=(--interface "$1")
    for url in https://api64.ipify.org https://ipv6.icanhazip.com; do
        ip=$(curl -6 -fsSL --max-time 4 "${extra[@]}" "$url" 2>/dev/null | tr -d '[:space:]')
        valid_ipv6 "$ip" && { printf '%s' "$ip"; return 0; }
    done
    return 1
}

# Detect & fix broken SLAAC IPv6 coexisting with a working static IPv6 on the same interface.
check_ipv6_slaac() {
    has_cmd ip || return 0
    local dump iface line cidr ip good conf ans out
    local -a statics=() slaacs=() dead=()
    local -A seen=()
    dump=$(ip -6 -o addr show scope global 2>/dev/null) || return 0
    [ -n "$dump" ] || return 0
    for iface in $(awk '{sub(/@.*/,"",$2); print $2}' <<< "$dump"); do
        [ -n "${seen[$iface]:-}" ] && continue; seen[$iface]=1
        statics=(); slaacs=(); good=""; dead=()
        while IFS= read -r line; do
            [[ " $line " == *" deprecated "* || " $line " == *" tentative "* || " $line " == *" dadfailed "* ]] && continue
            cidr=$(awk '{print $4}' <<< "$line"); valid_ipv6 "${cidr%/*}" || continue
            [[ " $line " == *" dynamic "* || " $line " == *" mngtmpaddr "* ]] && slaacs+=("$cidr") || statics+=("${cidr%/*}")
        done < <(awk -v i="$iface" '$2==i || index($2, i "@")==1' <<< "$dump")
        [ "${#statics[@]}" -gt 0 ] && [ "${#slaacs[@]}" -gt 0 ] || continue
        probe_ipv6 >/dev/null && return 0
        for ip in "${statics[@]}"; do probe_ipv6 "$ip" >/dev/null && { good=$ip; break; }; done
        [ -n "$good" ] || continue
        for cidr in "${slaacs[@]}"; do probe_ipv6 "${cidr%/*}" >/dev/null || dead+=("$cidr"); done
        [ "${#dead[@]}" -gt 0 ] || continue
        warn "Broken SLAAC IPv6 on $iface: static $good works, SLAAC ${dead[*]} times out."
        read -rp "Disable SLAAC on $iface and remove dead address(es)? [Y/n]: " ans || return 0
        [[ $ans =~ ^[Nn]$ ]] && { warn "Skipped IPv6 SLAAC fix on $iface."; continue; }
        local has_static_gw=0 np_conf
        ip -6 route show default 2>/dev/null | awk -v d="$iface" '
            /^default/ { st = ($0 ~ /proto static/); if (st && $0 ~ "dev " d "([[:space:]]|$)") ok = 1; next }
            st && $0 ~ "dev " d "([[:space:]]|$)" { ok = 1 }
            END { exit !ok }
        ' && has_static_gw=1
        mkdir -p /etc/sysctl.d
        conf="/etc/sysctl.d/99-disable-ra-${iface//[^A-Za-z0-9_.-]/_}.conf"
        { [ "$has_static_gw" = 1 ] && printf 'net.ipv6.conf.%s.accept_ra = 0\n' "$iface"
          printf 'net.ipv6.conf.%s.autoconf = 0\n' "$iface"; } > "$conf" && chmod 644 "$conf"
        (has_cmd sysctl && sysctl -p "$conf" >/dev/null 2>&1) \
            && info "Saved $conf." || warn "Could not apply $conf (read-only /proc/sys)."
        if [ "$has_static_gw" = 1 ] && has_cmd netplan && systemctl is-active --quiet systemd-networkd 2>/dev/null && compgen -G '/etc/netplan/*.yaml' >/dev/null; then
            [ -d /etc/cloud/cloud.cfg.d ] && [ ! -f /etc/cloud/cloud.cfg.d/99-disable-network-config.cfg ] \
                && printf 'network: {config: disabled}\n' > /etc/cloud/cloud.cfg.d/99-disable-network-config.cfg
            np_conf="/etc/netplan/99-disable-ra-${iface//[^A-Za-z0-9_.-]/_}.yaml"
            printf 'network:\n  version: 2\n  ethernets:\n    %s:\n      accept-ra: false\n      dhcp6: false\n' "$iface" > "$np_conf" && chmod 600 "$np_conf"
            if netplan generate >/dev/null 2>&1 && netplan apply >/dev/null 2>&1; then
                info "Applied netplan IPv6AcceptRA=no ($np_conf)."
                ip -6 route show default 2>/dev/null | grep -qE "dev ${iface}([[:space:]]|$)" \
                    || { systemctl restart systemd-networkd >/dev/null 2>&1 && sleep 2 || true; }
            else
                rm -f "$np_conf"
                warn "netplan rejected $np_conf (reverted); set accept-ra: false manually in /etc/netplan/."
            fi
        elif grep -qs "$iface" /etc/network/interfaces 2>/dev/null; then
            warn "For reboot persistence, set accept_ra 0 for $iface in /etc/network/interfaces."
        fi
        for cidr in "${dead[@]}"; do
            ip -6 -o addr show dev "$iface" 2>/dev/null | grep -Fq " $cidr " || continue
            ip -6 addr del "$cidr" dev "$iface" 2>/dev/null \
                && info "Removed $cidr from $iface." || warn "Failed to remove $cidr."
        done
        out=$(probe_ipv6) && info "IPv6 outbound restored ($out)." \
            || warn "Default IPv6 still timed out; check: ip -6 route show default"
    done
    return 0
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

service_user() {
    local u
    u=$(sed -n 's/^User=//p' "/etc/systemd/system/$SERVICE" 2>/dev/null | tail -n1)
    printf '%s' "${u:-nobody}"
}

xray_version() {
    has_cmd xray && xray version 2>/dev/null | awk 'NR==1 {print "v"$2; exit}'
}

run_official_installer() {
    local tmpd rc
    tmpd=$(mktemp -d) || { err "Could not create a temporary directory"; return 1; }
    if ! curl -fsSL "$INSTALLER_URL" -o "$tmpd/install.sh"; then
        rm -rf "$tmpd"
        err "Could not download the official Xray-install script from $INSTALLER_URL."
        return 1
    fi
    (cd "$tmpd" && bash "$tmpd/install.sh" "$@"); rc=$?
    rm -rf "$tmpd"
    return $rc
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

    mkdir -p "$(dirname "$SYSCTL_FILE")"
    printf '%s' "$lines" > "$SYSCTL_FILE"
    chmod 644 "$SYSCTL_FILE"
    if has_cmd sysctl && sysctl -p "$SYSCTL_FILE" >/dev/null 2>&1; then
        info "Applied kernel TCP BBR/fq + 16 MB buffer + queue tuning ($SYSCTL_FILE)."
        if systemctl is-active --quiet "$SERVICE" 2>/dev/null; then
            systemctl restart "$SERVICE" && info "Restarted $SERVICE so new socket buffers take effect."
        fi
    else
        warn "Could not apply $SYSCTL_FILE (read-only /proc/sys or container environment)."
        return 1
    fi
}

do_remove_tuning() {
    if [ ! -f "$SYSCTL_FILE" ]; then
        warn "No custom Xray sysctl tuning file is installed ($SYSCTL_FILE)."
        return 0
    fi
    rm -f "$SYSCTL_FILE"
    has_cmd sysctl && sysctl --system >/dev/null 2>&1 || true
    info "Removed custom sysctl tuning file. Reboot to fully revert runtime kernel values to OS defaults."
}

YOUTUBE_DOMAINS=(youtube.com googlevideo.com ytimg.com youtu.be ggpht.com youtubei.googleapis.com youtube-nocookie.com youtubekids.com youtubeeducation.com yt.be)
GOOGLE_DOMAINS=(google.com googleapis.com googleusercontent.com gstatic.com google.dev google goog deepmind.com ai.studio withgoogle.com g.co 1e100.net)

write_xray_config() {
    local listen_addr=$1 port=$2 uuid=$3 sni=$4 privkey=$5 sid=$6 g=${7:-off} cfg=${8:-$CONFIG_FILE}
    local sniff="" extra_out="" routing="" d yt_list="" g_list=""
    if [[ $g =~ ^[46]$ ]]; then
        local strat=ForceIPv4
        [ "$g" = 6 ] && strat=UseIPv6
        for d in "${YOUTUBE_DOMAINS[@]}"; do yt_list+="${yt_list:+, }\"domain:$d\""; done
        for d in "${GOOGLE_DOMAINS[@]}"; do g_list+="${g_list:+, }\"domain:$d\""; done
        sniff=$',\n      "sniffing": { "enabled": true, "destOverride": ["http", "tls", "quic"], "routeOnly": true }'
        extra_out=$',\n    { "protocol": "freedom", "tag": "google-out", "streamSettings": { "sockopt": { "domainStrategy": "'"$strat"'" } } }'
        routing=$',\n  "routing": { "rules": [{ "type": "field", "domain": ['"$yt_list"$'], "outboundTag": "direct" }, { "type": "field", "domain": ['"$g_list"$'], "outboundTag": "google-out" }] }'
    fi
    install -m 600 /dev/null "$cfg"
    cat > "$cfg" <<EOF
{
  "log": { "access": "none", "loglevel": "warning" },
  "policy": { "levels": { "0": { "bufferSize": 512 } } },
  "inbounds": [
    {
      "tag": "vless-reality-in",
      "listen": $(quote_str "$listen_addr"),
      "port": $port,
      "protocol": "vless",
      "settings": { "clients": [{ "id": $(quote_str "$uuid"), "flow": "xtls-rprx-vision" }], "decryption": "none" },
      "streamSettings": {
        "network": "tcp",
        "security": "reality",
        "realitySettings": {
          "dest": $(quote_str "${sni}:443"),
          "xver": 0,
          "serverNames": [$(quote_str "$sni")],
          "privateKey": $(quote_str "$privkey"),
          "shortIds": [$(quote_str "$sid")]
        }
      }${sniff}
    }
  ],
  "outbounds": [
    { "protocol": "freedom", "tag": "direct" }${extra_out}
  ]${routing}
}
EOF
}

detect_google_mode() {
    local g
    g=$(meta_get "$META_FILE" GOOGLE_IP 2>/dev/null || echo off)
    [[ $g =~ ^[46]$ ]] && printf '%s' "$g" || printf 'off'
}

do_google_mode() {
    [ -s "$META_FILE" ] && [ -s "$CONFIG_FILE" ] || { warn "VLESS REALITY is not configured yet. Run option 1 first."; return 1; }
    local cur choice mode port uuid sni privkey sid listen_addr svcuser bak
    cur=$(detect_google_mode)
    echo
    info "Current Google AI / Gemini / Antigravity IP mode: $cur (excludes YouTube)"
    printf '  1. off (follow global)  2. 4 (IPv4-only)  3. 6 (IPv6-first, v4 fallback)  0. Cancel\n'
    read -rp "Select Google AI IP mode [0-3]: " choice || return 0
    case $choice in
        1) mode=off ;; 2) mode=4 ;; 3) mode=6 ;;
        0|"") return 0 ;; *) warn "Invalid option: $choice"; return 1 ;;
    esac
    [ "$cur" = "$mode" ] && { info "Google AI IP mode is already $mode."; return 0; }
    if [ "$mode" = "6" ]; then
        check_ipv6_slaac
        if ! probe_ipv6 >/dev/null; then
            warn "Default IPv6 outbound unavailable; Google AI IPv6-only will break Google/Gemini/Antigravity traffic."
            confirm "Continue anyway?" || return 0
        fi
    fi
    port=$(meta_get "$META_FILE" PORT) && uuid=$(meta_get "$META_FILE" UUID) && sni=$(meta_get "$META_FILE" SNI) \
        && sid=$(meta_get "$META_FILE" SHORT_ID) || { err "Incomplete metadata in $META_FILE."; return 1; }
    privkey=$(meta_get "$META_FILE" PRIVATE_KEY 2>/dev/null || sed -n 's/.*"privateKey":[[:space:]]*"\([^"]*\)".*/\1/p' "$CONFIG_FILE" | head -n1)
    [ -n "$privkey" ] || { err "Could not read privateKey from $META_FILE or $CONFIG_FILE."; return 1; }
    listen_addr=$(sed -n 's/.*"listen":[[:space:]]*"\([^"]*\)".*/\1/p' "$CONFIG_FILE" | head -n1)
    [ -n "$listen_addr" ] || listen_addr=$(detect_listen_addr)
    svcuser=$(service_user)
    bak=$(mktemp "${CONFIG_FILE}.bak.XXXXXX") && cp -a "$CONFIG_FILE" "$bak" || { rm -f "${bak:-}"; err "Backup failed."; return 1; }
    write_xray_config "$listen_addr" "$port" "$uuid" "$sni" "$privkey" "$sid" "$mode" "$CONFIG_FILE"
    chown "$svcuser" "$CONFIG_FILE" 2>/dev/null || chmod 644 "$CONFIG_FILE"
    if ! xray run -test -config "$CONFIG_FILE" >/dev/null 2>&1; then
        err "Xray rejected updated config; restoring backup."
        xray run -test -config "$CONFIG_FILE" || true
        mv -f "$bak" "$CONFIG_FILE"; return 1
    fi
    sed -i '/^GOOGLE_IP=/d' "$META_FILE"
    printf 'GOOGLE_IP=%s\n' "$mode" >> "$META_FILE"
    if systemctl is-active --quiet "$SERVICE" 2>/dev/null; then
        systemctl restart "$SERVICE" && sleep 1 && systemctl is-active --quiet "$SERVICE" 2>/dev/null \
            && info "Google AI IP mode set to $mode (restarted $SERVICE)." \
            || { mv -f "$bak" "$CONFIG_FILE"; sed -i '/^GOOGLE_IP=/d' "$META_FILE"; printf 'GOOGLE_IP=%s\n' "$cur" >> "$META_FILE"; systemctl restart "$SERVICE" 2>/dev/null || true; err "Restart failed; restored previous $CONFIG_FILE."; return 1; }
    else
        info "Google AI IP mode set to $mode."
    fi
    rm -f "$bak"
}

print_vless_info() {
    if [ ! -s "$META_FILE" ]; then
        if [ -s "$CONFIG_FILE" ]; then
            warn "Xray config exists ($CONFIG_FILE) but metadata ($META_FILE) is missing."
            warn "Inspect $CONFIG_FILE manually, or run option 1 to reconfigure."
        else
            warn "VLESS REALITY is not configured."
        fi
        return 1
    fi

    local host port uuid sni privkey pubkey sid remark
    host=$(meta_get "$META_FILE" HOST);         port=$(meta_get "$META_FILE" PORT)
    uuid=$(meta_get "$META_FILE" UUID);         sni=$(meta_get "$META_FILE" SNI)
    privkey=$(meta_get "$META_FILE" PRIVATE_KEY 2>/dev/null || sed -n 's/.*"privateKey":[[:space:]]*"\([^"]*\)".*/\1/p' "$CONFIG_FILE" 2>/dev/null | head -n1)
    pubkey=$(meta_get "$META_FILE" PUBLIC_KEY); sid=$(meta_get "$META_FILE" SHORT_ID)
    remark=$(meta_get "$META_FILE" REMARK)

    cat <<EOF
${CYAN}[VLESS REALITY + XTLS-Vision (Official Xray-core)]${NC}
  Address        : $host
  Port           : $port/tcp
  UUID           : $uuid
  Flow           : xtls-rprx-vision
  Security       : reality
  SNI / Target   : $sni (handshake $sni:443)
  Fingerprint    : chrome
  Private Key    : ${privkey:-<inspect $CONFIG_FILE>}
  Public Key     : $pubkey
  Short ID       : $sid
  Google AI IP   : $(detect_google_mode)
  Config         : $CONFIG_FILE
  Client URL     : vless://${uuid}@$(format_uri_host "$host"):${port}?encryption=none&flow=xtls-rprx-vision&security=reality&sni=$(url_encode "$sni")&fp=chrome&pbk=$(url_encode "$pubkey")&sid=${sid}&type=tcp#$(url_encode "$remark")
EOF
}

do_install() {
    local port sni host detected_ip remark uuid kp privkey pubkey sid listen_addr svcuser bak="" st pq

    echo
    info "VLESS REALITY + XTLS-Vision installation wizard (press Enter to accept defaults)"

    if systemctl is-active --quiet sing-box.service 2>/dev/null && [ -s /etc/sing-box/20-vless.json ]; then
        warn "sing-box.service currently has an active VLESS config (/etc/sing-box/20-vless.json)."
        warn "Running both on the same TCP port will conflict."
        confirm "Continue anyway?" || return 0
    fi

    read -rp "TCP port (default 443): " port || return 0
    port=$(trim_ws "${port:-443}")
    valid_port "$port" || { err "Invalid port: $port"; return 1; }
    port=$((10#$port))

    read -rp "REALITY target SNI (TLS 1.3 + H2 site, default www.nvidia.com): " sni || return 0
    sni=$(normalize_domain "${sni:-www.nvidia.com}")
    valid_domain "$sni" || { err "Invalid SNI domain: $sni"; return 1; }

    check_reality_target "$sni"; st=$?
    [ "$st" -eq 0 ] && info "Target ${sni}:443 supports TLS 1.3 and H2."
    [ "$st" -eq 1 ] && { warn "Could not verify TLS 1.3 + H2 on ${sni}:443."; confirm "Continue with $sni anyway?" || return 0; }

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

    read -rp "UUID (leave blank to generate random): " uuid || return 0
    uuid=$(trim_ws "$uuid"); uuid=${uuid,,}
    if [ -n "$uuid" ]; then
        valid_uuid "$uuid" || { err "Invalid UUID: $uuid (expected 8-4-4-4-12 hex)"; return 1; }
    fi

    read -rp "REALITY private key (leave blank to generate new; fixed private key yields fixed public key): " privkey || return 0
    privkey=$(trim_ws "$privkey")
    if [ -n "$privkey" ]; then
        valid_privkey "$privkey" || { err "Invalid REALITY private key format (expected base64url from xray x25519)"; return 1; }
    fi

    read -rp "REALITY short ID (2-16 even-length hex chars, leave blank to generate random): " sid || return 0
    sid=$(trim_ws "$sid"); sid=${sid,,}
    if [ -n "$sid" ]; then
        valid_short_id "$sid" || { err "Invalid short ID: $sid (use 2-16 even-length hex chars)"; return 1; }
    fi

    warn_if_port_used tcp "$port" "TCP port $port is in use (expected if reconfiguring Xray)." || return 0

    if [ -s "$CONFIG_FILE" ]; then
        bak="${CONFIG_FILE}.$(date +%Y%m%d-%H%M%S).bak"
        cp -a "$CONFIG_FILE" "$bak" && info "Backed up previous configuration to $bak"
    fi

    info "Running the official Xray-core installer ($INSTALLER_URL) ..."
    run_official_installer install --without-geodata || die "The official Xray-core installer failed."
    has_cmd xray || die "xray binary not found after installation."

    local ping_cmd=(xray tls ping "$sni")
    has_cmd timeout && ping_cmd=(timeout 5 "${ping_cmd[@]}")
    pq=$("${ping_cmd[@]}" 2>/dev/null | sed -n 's/.*TLS Post-Quantum key exchange:[[:space:]]*//p' | head -n1 || true)
    [[ -n $pq && $pq != true* && $pq != *X25519* ]] \
        && warn "Target ${sni} negotiated '$pq' (REALITY requires X25519 or X25519MLKEM768)."

    [ -n "$uuid" ] || uuid=$(xray uuid) || die "Failed to generate UUID."
    if [ -n "$privkey" ]; then
        kp=$(xray x25519 -i "$privkey") || die "Failed to derive public key from private key."
    else
        kp=$(xray x25519) || die "Failed to generate X25519 REALITY keypair."
    fi
    read -r privkey pubkey <<< "$(printf '%s\n' "$kp" | parse_x25519)"
    [ -n "${privkey:-}" ] && [ -n "${pubkey:-}" ] || { err "Invalid X25519 private key or unexpected xray x25519 output."; return 1; }
    [ -n "$sid" ] || sid=$(gen_short_id)

    local prev_google
    prev_google=$(meta_get "$META_FILE" GOOGLE_IP 2>/dev/null || echo off)
    [[ $prev_google =~ ^[46]$ ]] || prev_google=off

    listen_addr=$(detect_listen_addr)
    svcuser=$(service_user)
    mkdir -p "$CONFIG_DIR"
    chmod 755 "$CONFIG_DIR"

    write_xray_config "$listen_addr" "$port" "$uuid" "$sni" "$privkey" "$sid" "$prev_google" "$CONFIG_FILE"
    chown "$svcuser" "$CONFIG_FILE" 2>/dev/null \
        || { chmod 644 "$CONFIG_FILE"; warn "Could not set owner of $CONFIG_FILE to $svcuser; permissions set to 644."; }

    if ! xray run -test -config "$CONFIG_FILE" >/dev/null 2>&1; then
        err "Xray rejected the generated configuration:"
        xray run -test -config "$CONFIG_FILE" || true
        [ -n "$bak" ] && cp -a "$bak" "$CONFIG_FILE" && warn "Restored previous configuration from $bak"
        return 1
    fi
    [ "$prev_google" != "off" ] && info "Preserved Google AI IP mode: $prev_google."

    install -m 600 -o root -g root /dev/null "$META_FILE"
    printf 'HOST=%s\nPORT=%s\nUUID=%s\nSNI=%s\nPRIVATE_KEY=%s\nPUBLIC_KEY=%s\nSHORT_ID=%s\nREMARK=%s\nGOOGLE_IP=%s\n' \
        "$host" "$port" "$uuid" "$sni" "$privkey" "$pubkey" "$sid" "$remark" "$prev_google" > "$META_FILE"

    check_ipv6_slaac

    systemctl enable "$SERVICE" >/dev/null 2>&1
    systemctl restart "$SERVICE"
    sleep 1

    echo
    if systemctl is-active --quiet "$SERVICE"; then
        info "VLESS REALITY installation complete. Service is active."
        print_vless_info
    else
        err "Service failed to start. Recent logs:"
        journalctl -u "$SERVICE" -n 25 --no-pager 2>/dev/null || true
    fi
    firewall_hint "VLESS REALITY requires ${port}/tcp." "${port}/tcp"
    echo
}

do_show_config() {
    [ -s "$CONFIG_FILE" ] || { warn "VLESS REALITY is not configured yet ($CONFIG_FILE missing)."; return 1; }
    printf '\n%s[%s]%s\n' "$CYAN" "$CONFIG_FILE" "$NC"
    cat "$CONFIG_FILE"
}

do_service_action() {
    local action=$1
    systemctl cat "$SERVICE" >/dev/null 2>&1 || { warn "$SERVICE is not installed."; return 1; }
    if [ "$action" != "stop" ] && [ ! -s "$CONFIG_FILE" ]; then
        warn "VLESS REALITY is not configured yet. Run option 1 first."; return 1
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
    info "Upgrading Xray-core via the official installer ($INSTALLER_URL) ..."
    run_official_installer install --without-geodata || { err "Upgrade failed."; return 1; }
    if [ -s "$CONFIG_FILE" ]; then
        systemctl restart "$SERVICE" \
            && info "Upgraded to Xray $(xray_version) and restarted $SERVICE." \
            || { err "Upgraded, but restarting $SERVICE failed."; return 1; }
    else
        info "Upgraded to Xray $(xray_version)."
    fi
}

do_uninstall() {
    confirm "Uninstall Xray completely? This deletes the binary, $CONFIG_DIR, and custom sysctl tuning (if any)." \
        || { warn "Uninstall canceled"; return 0; }

    info "Running the official uninstaller ..."
    run_official_installer remove --purge || warn "The official uninstaller returned nonzero; continuing cleanup."

    rm -rf "$CONFIG_DIR"
    rm -f "$SYSCTL_FILE"
    systemctl daemon-reload
    info "Uninstall complete."
}

print_menu() {
    local svc_state="not installed" cfg_state="not configured" ver p s gip cc tw rmem wmem
    if has_cmd xray; then
        ver=$(xray_version)
        systemctl is-active --quiet "$SERVICE" 2>/dev/null \
            && svc_state="${GREEN}active${NC} (${ver:-installed})" \
            || svc_state="${YELLOW}inactive${NC} (${ver:-installed})"
    fi
    if [ -s "$CONFIG_FILE" ]; then
        p=$(meta_get "$META_FILE" PORT 2>/dev/null || sed -n 's/.*"port":[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$CONFIG_FILE" | head -n1)
        s=$(meta_get "$META_FILE" SNI 2>/dev/null || true)
        gip=$(detect_google_mode)
        cfg_state="${GREEN}configured :${p:-?}/tcp${s:+ ($s)}${NC} | GoogleAI [${gip}]"
    fi
    cc=$(cat /proc/sys/net/ipv4/tcp_congestion_control 2>/dev/null || echo "?")
    tw=$(fmt_bytes "$(awk '{print $3}' /proc/sys/net/ipv4/tcp_wmem 2>/dev/null || echo 0)")
    rmem=$(fmt_bytes "$(cat /proc/sys/net/core/rmem_max 2>/dev/null || echo 0)")
    wmem=$(fmt_bytes "$(cat /proc/sys/net/core/wmem_max 2>/dev/null || echo 0)")

    cat <<EOF
VLESS REALITY One-Click Installer (Official Xray-core, Hardened)
================================================================
Service : $svc_state
Config  : $cfg_state
Network : TCP CC [$cc] | TCP wmem [$tw] | rmem/wmem [$rmem / $wmem]

--- Configuration ---
1. Install / Reconfigure VLESS REALITY
2. Show connection info
3. Show server config ($CONFIG_FILE)

--- Service ---
4. Start Xray
5. Stop Xray
6. Restart Xray
7. Toggle startup at boot
8. Upgrade Xray-core
9. Uninstall Xray completely

--- System Tuning (Optional) ---
10. Enable kernel TCP BBR + fq + 16 MB buffers + queue tuning
11. Remove custom sysctl tuning

--- Google AI / Gemini ---
12. Set Google AI / Gemini / Antigravity IP mode (off / 4 / 6)
0. Exit
EOF
}

main() {
    [ "$(id -u)" -eq 0 ] || die "Run as root: sudo bash vless.sh"
    has_cmd curl      || die "curl is required. Install it first (e.g. apt -y install curl)."
    has_cmd systemctl || die "This script requires systemd. OpenWrt, Alpine, and NixOS are unsupported."
    [ -t 0 ] || warn "The interactive menu requires terminal input. Use bash <(curl ...) instead of curl | bash."

    local choice
    while true; do
        print_menu
        read -rp "Select an option [0-12]: " choice || exit 0
        case $choice in
            1)  do_install ;;
            2)  echo; print_vless_info ;;
            3)  do_show_config ;;
            4)  do_service_action start ;;
            5)  do_service_action stop ;;
            6)  do_service_action restart ;;
            7)  do_toggle_autostart ;;
            8)  do_upgrade ;;
            9)  do_uninstall ;;
            10) do_tune_tcp_bbr ;;
            11) do_remove_tuning ;;
            12) do_google_mode ;;
            0)  echo "Exiting"; exit 0 ;;
            *)  warn "Invalid option: $choice" ;;
        esac
        echo
    done
}

main
