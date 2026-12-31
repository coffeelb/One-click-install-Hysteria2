#!/bin/bash
#
# Hysteria 2 one-click installer (official apernet/hysteria core, hardened)

# Bash-specific features such as [[ ]] and ${var,,} cause errors in sh or dash.
if [ -z "${BASH_VERSION:-}" ]; then
    echo "Run this script with Bash: bash hysteria2.sh" >&2
    exit 1
fi

set -uo pipefail

CONFIG_DIR=/etc/hysteria
CONFIG_FILE=$CONFIG_DIR/config.yaml
ACME_DIR=$CONFIG_DIR/acme
MASQ_DIR=$CONFIG_DIR/masq
META_FILE=$CONFIG_DIR/meta.env

SERVICE=hysteria-server.service
SYSCTL_FILE=/etc/sysctl.d/99-hysteria2-net.conf
INSTALLER_URL=https://get.hy2.sh/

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

format_uri_host() { [[ $1 == *:* ]] && printf '[%s]' "$1" || printf '%s' "$1"; }
valid_port()   { [[ $1 =~ ^[0-9]+$ ]] && (( 10#$1 >= 1 && 10#$1 <= 65535 )); }
valid_domain() { [[ $1 =~ ^([A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,}$ ]]; }
valid_email()  { [[ $1 =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]]; }
valid_speed()  { [[ $1 =~ ^[0-9]+$ ]]; }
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

normalize_domain() {
    local d
    d=$(trim_ws "$1"); d=${d,,}
    d=${d#http://}; d=${d#https://}; d=${d%%/*}; d=${d%%:*}; d=${d%.}
    printf '%s' "$d"
}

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

gen_password() {
    if has_cmd openssl; then
        openssl rand -base64 32 | tr -d '/+=' | cut -c1-20
    else
        (tr -dc 'A-Za-z0-9' </dev/urandom 2>/dev/null || true) | head -c 20
        printf '\n'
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

# Read the service user from the systemd unit (official installer defaults to hysteria).
service_user() {
    local u
    u=$(sed -n 's/^User=//p' "/etc/systemd/system/$SERVICE" 2>/dev/null | tail -n1)
    printf '%s' "${u:-hysteria}"
}

hysteria_version() {
    has_cmd hysteria && hysteria version 2>/dev/null | awk '/^Version:/ {print $2; exit}'
}

# Download to a temp directory so failed downloads do not silently succeed.
run_official_installer() {
    local tmpd rc
    tmpd=$(mktemp -d) || { err "Could not create a temporary directory"; return 1; }
    if ! curl -fsSL "$INSTALLER_URL" -o "$tmpd/install.sh"; then
        rm -rf "$tmpd"
        err "Could not download the official Hysteria 2 installer from $INSTALLER_URL."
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

apply_sysctl_file() {
    local content=$1 desc=$2
    mkdir -p "$(dirname "$SYSCTL_FILE")"
    printf '%s' "$content" > "$SYSCTL_FILE"
    chmod 644 "$SYSCTL_FILE"
    rm -f /etc/sysctl.d/99-hysteria2-udp.conf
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
    if [ ! -f "$SYSCTL_FILE" ] && [ ! -f /etc/sysctl.d/99-hysteria2-udp.conf ]; then
        warn "No custom Hysteria 2 sysctl tuning file is installed."
        return 0
    fi
    rm -f "$SYSCTL_FILE" /etc/sysctl.d/99-hysteria2-udp.conf
    has_cmd sysctl && sysctl --system >/dev/null 2>&1 || true
    info "Removed custom sysctl tuning file. Reboot to fully revert runtime kernel values to OS defaults."
}

# Generate the YAML bandwidth block. Omit when both are 0 so clients choose BBR vs Brutal.
bandwidth_block() {
    local up=$1 down=$2
    [ "$up" = "0" ] && [ "$down" = "0" ] && return 0
    printf '\nbandwidth:\n'
    [ "$up" != "0" ]   && printf '  up: %s mbps\n' "$up"
    [ "$down" != "0" ] && printf '  down: %s mbps\n' "$down"
    return 0
}

YOUTUBE_DOMAINS=(youtube.com googlevideo.com ytimg.com youtu.be ggpht.com youtubei.googleapis.com youtube-nocookie.com youtubekids.com youtubeeducation.com yt.be)
GOOGLE_DOMAINS=(google.com googleapis.com googleusercontent.com gstatic.com google.dev google goog deepmind.com ai.studio withgoogle.com g.co 1e100.net)

outbound_block() {
    local ob=${1:-auto} g=${2:-off} d
    [[ $ob =~ ^(46|4|64|6)$ || $g =~ ^[46]$ ]] || return 0
    if [[ $g =~ ^[46]$ ]]; then
        cat <<'EOF'

sniff:
  enable: true
  timeout: 2s
  rewriteDomain: false
  tcpPorts: 80,443
  udpPorts: 443
EOF
    fi
    printf '\noutbounds:\n  - name: direct\n    type: direct\n'
    [[ $ob =~ ^(46|4|64|6)$ ]] && printf '    direct:\n      mode: %s\n' "$ob"
    if [[ $g =~ ^[46]$ ]]; then
        printf '  - name: google_v%s\n    type: direct\n    direct:\n      mode: %s\n\nacl:\n  inline:\n' "$g" "$([ "$g" = 6 ] && echo 64 || echo 4)"
        for d in "${YOUTUBE_DOMAINS[@]}"; do
            printf '    - direct(suffix:%s)\n' "$d"
        done
        for d in "${GOOGLE_DOMAINS[@]}"; do
            printf '    - google_v%s(suffix:%s)\n' "$g" "$d"
        done
        printf '    - direct(all)\n'
    fi
}

# Report active direct outbound IP mode from CONFIG_FILE (auto|46|4|64|6|custom).
detect_outbound_mode() {
    local cfg=${1:-$CONFIG_FILE}
    [ -r "$cfg" ] || { printf 'auto'; return 0; }
    awk '
        /^outbounds:[[:space:]]*(#.*)?$/ { in_ob = 1; found = 1; next }
        in_ob && /^[A-Za-z0-9_][A-Za-z0-9_-]*:/ { in_ob = 0 }
        !in_ob || /^[[:space:]]*(#|$)/ { next }
        {
            s = $0; sub(/[[:space:]]+#.*$/, "", s)
            if (s ~ /^[[:space:]]*-[[:space:]]/) { item++; skip_g = 0; sub(/^[[:space:]]*-[[:space:]]+/, "", s) }
            else sub(/^[[:space:]]+/, "", s)
            k = tolower(substr(s, 1, index(s, ":") - 1))
            v = tolower(substr(s, index(s, ":") + 1)); gsub(/^[[:space:]"\047]+|[[:space:]"\047]+$/, "", v)
            if (k == "name" && v ~ /^google_v[46]$/) { skip_g = 1; g_items++; next }
            if (skip_g) next
            if (k == "type") t = v
            else if (k == "mode") m = v
            else if (k != "name" && k != "direct") custom = 1
        }
        END {
            if (!found) { print "auto"; exit }
            if (custom || (item - g_items) != 1 || t != "direct") { print "custom"; exit }
            print (m ~ /^(46|4|64|6)$/ ? m : (m == "" || m == "auto" ? "auto" : "custom"))
        }
    ' "$cfg"
}

detect_google_mode() {
    [ -r "${1:-$CONFIG_FILE}" ] || { printf 'off'; return 0; }
    awk '/^[[:space:]]*-[[:space:]]*name:[[:space:]]*google_v4[[:space:]]*$/{v4=1}
         /^[[:space:]]*-[[:space:]]*name:[[:space:]]*google_v6[[:space:]]*$/{v6=1}
         END{print (v6 ? "6" : (v4 ? "4" : "off"))}' "${1:-$CONFIG_FILE}"
}

write_routing_blocks() {
    local ob=$1 g=$2 cfg=${3:-$CONFIG_FILE} tmp
    tmp=$(mktemp "${cfg}.XXXXXX") || return 1
    awk '
        /^(sniff|outbounds|acl):[[:space:]]*(#.*)?$/ { skip = 1; next }
        skip && /^[A-Za-z0-9_][A-Za-z0-9_-]*:/ { skip = 0 }
        !skip { lines[++n] = $0 }
        END { while (n > 0 && lines[n] ~ /^[[:space:]]*$/) n--; for (i = 1; i <= n; i++) print lines[i] }
    ' "$cfg" > "$tmp" && outbound_block "$ob" "$g" >> "$tmp" || { rm -f "$tmp"; return 1; }
    chmod --reference="$cfg" "$tmp" 2>/dev/null || chmod 600 "$tmp"
    chown --reference="$cfg" "$tmp" 2>/dev/null || true
    mv -f "$tmp" "$cfg"
}

# Report whether top-level ignoreClientBandwidth is enabled (on|off).
detect_ignore_bw() {
    [ -r "${1:-$CONFIG_FILE}" ] && grep -qiE '^ignoreClientBandwidth:[[:space:]]*true([[:space:]]*(#.*)?)?$' "${1:-$CONFIG_FILE}" \
        && printf 'on' || printf 'off'
}

write_ignore_bw() {
    local target=$1 cfg=${2:-$CONFIG_FILE} tmp
    tmp=$(mktemp "${cfg}.XXXXXX") || return 1
    awk '
        tolower($0) ~ /^ignoreclientbandwidth:/ { skip_blank = (n > 0 && lines[n] ~ /^[[:space:]]*$/); next }
        skip_blank && /^[[:space:]]*$/ { skip_blank = 0; next }
        { skip_blank = 0; lines[++n] = $0 }
        END { while (n > 0 && lines[n] ~ /^[[:space:]]*$/) n--; for (i = 1; i <= n; i++) print lines[i] }
    ' "$cfg" > "$tmp" || { rm -f "$tmp"; return 1; }
    [ "$target" = "on" ] && printf '\nignoreClientBandwidth: true\n' >> "$tmp"
    chmod --reference="$cfg" "$tmp" 2>/dev/null || chmod 600 "$tmp"
    chown --reference="$cfg" "$tmp" 2>/dev/null || true
    mv -f "$tmp" "$cfg"
}

apply_config_change() {
    local msg=$1; shift
    local bak
    bak=$(mktemp "${CONFIG_FILE}.bak.XXXXXX") && cp -a "$CONFIG_FILE" "$bak" || { rm -f "${bak:-}"; err "Backup failed."; return 1; }
    if ! "$@"; then
        mv -f "$bak" "$CONFIG_FILE"; err "Failed to update $CONFIG_FILE."; return 1
    fi
    if systemctl is-active --quiet "$SERVICE" 2>/dev/null; then
        if systemctl restart "$SERVICE" && sleep 1 && systemctl is-active --quiet "$SERVICE" 2>/dev/null; then
            info "$msg (restarted $SERVICE)."
        else
            mv -f "$bak" "$CONFIG_FILE"; systemctl restart "$SERVICE" 2>/dev/null || true
            err "Restart failed; restored previous $CONFIG_FILE."; return 1
        fi
    else
        info "$msg."
    fi
    rm -f "$bak"
}

do_outbound_mode() {
    [ -s "$CONFIG_FILE" ] || { warn "Hysteria 2 is not configured yet. Run option 1 first."; return 1; }
    local cur gcur choice mode
    cur=$(detect_outbound_mode "$CONFIG_FILE")
    gcur=$(detect_google_mode "$CONFIG_FILE")
    echo
    info "Current outbound IP mode: $cur"
    printf '  1. auto (default)  2. 46 (IPv4-first)  3. 4 (IPv4-only)  4. 64 (IPv6-first)  5. 6 (IPv6-only)  0. Cancel\n'
    read -rp "Select outbound IP mode [0-5]: " choice || return 0
    case $choice in
        1) mode=auto ;; 2) mode=46 ;; 3) mode=4 ;; 4) mode=64 ;; 5) mode=6 ;;
        0|"") return 0 ;; *) warn "Invalid option: $choice"; return 1 ;;
    esac
    [ "$cur" = "$mode" ] && { info "Outbound IP mode is already $mode."; return 0; }
    [ "$cur" = "custom" ] && { warn "Custom outbounds detected in $CONFIG_FILE."; confirm "Overwrite it?" || return 0; }
    if [[ $mode == 6 || $mode == 64 ]]; then
        check_ipv6_slaac
        if ! probe_ipv6 >/dev/null; then
            warn "Default IPv6 outbound unavailable; mode $mode $([ "$mode" = 6 ] && echo 'will break proxy traffic' || echo 'will fall back to IPv4')."
            confirm "Continue anyway?" || return 0
        fi
    fi
    apply_config_change "Outbound IP mode set to $mode" write_routing_blocks "$mode" "$gcur" "$CONFIG_FILE"
}

do_google_mode() {
    [ -s "$CONFIG_FILE" ] || { warn "Hysteria 2 is not configured yet. Run option 1 first."; return 1; }
    local ob cur choice mode
    ob=$(detect_outbound_mode "$CONFIG_FILE")
    [ "$ob" = "custom" ] && { warn "Custom outbounds detected in $CONFIG_FILE; refusing to overwrite."; return 1; }
    cur=$(detect_google_mode "$CONFIG_FILE")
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
    apply_config_change "Google AI IP mode set to $mode" write_routing_blocks "$ob" "$mode" "$CONFIG_FILE"
}

do_toggle_ignore_bw() {
    [ -s "$CONFIG_FILE" ] || { warn "Hysteria 2 is not configured yet. Run option 1 first."; return 1; }
    local cur next
    cur=$(detect_ignore_bw "$CONFIG_FILE")
    [ "$cur" = "on" ] && next=off || next=on
    apply_config_change "ignoreClientBandwidth set to $next" write_ignore_bw "$next" "$CONFIG_FILE"
}

write_masq_page() {
    local domain=$1 svcuser=$2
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
    chown -R "$svcuser" "$MASQ_DIR" 2>/dev/null || true
    chmod 755 "$MASQ_DIR" && chmod 644 "$MASQ_DIR/index.html"
}

print_hy2_info() {
    if [ ! -s "$META_FILE" ]; then
        if [ -s "$CONFIG_FILE" ]; then
            warn "Hysteria 2 config exists ($CONFIG_FILE) but metadata ($META_FILE) is missing."
            warn "Inspect $CONFIG_FILE manually, or run option 1 to reconfigure."
        else
            warn "Hysteria 2 is not configured."
        fi
        return 1
    fi

    local domain port password email bw_up bw_down server_ip bw_line hop hop_line="" hop_q=""
    domain=$(meta_get "$META_FILE" DOMAIN);     port=$(meta_get "$META_FILE" PORT)
    password=$(meta_get "$META_FILE" PASSWORD); email=$(meta_get "$META_FILE" EMAIL)
    bw_up=$(meta_get "$META_FILE" BW_UP);       bw_down=$(meta_get "$META_FILE" BW_DOWN)
    hop=$(meta_get "$META_FILE" HOP 2>/dev/null || true)
    server_ip=$(meta_get "$META_FILE" SERVER_IP 2>/dev/null || true)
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
${CYAN}[Hysteria 2 (Official Core)]${NC}
  Server IP      : $server_ip
  Domain / SNI   : $domain
  Port           : $port/udp
${hop_line}  Password       : $password
  ACME email     : $email
  Config         : $CONFIG_FILE
  Masquerade page: $MASQ_DIR/index.html
  Bandwidth      : $bw_line
  Outbound IP    : $(detect_outbound_mode "$CONFIG_FILE")
  Google AI IP   : $(detect_google_mode "$CONFIG_FILE")
  Force BBR      : $(detect_ignore_bw "$CONFIG_FILE")
  Client URL     : hysteria2://$(url_encode "$password")@$(format_uri_host "$server_ip"):${port}/?sni=${domain}${hop_q}#$(url_encode "$domain")
EOF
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

do_install() {
    local hop_prev hop_ok=1 port domain email password bw_up bw_down bak="" svcuser server_ip prev_outbound=auto prev_google=off prev_ignore_bw=off ok=0

    echo
    info "Hysteria 2 installation wizard (press Enter to accept defaults)"

    if systemctl is-active --quiet sing-box.service 2>/dev/null && [ -s /etc/sing-box/10-hysteria2.json ]; then
        warn "sing-box.service currently has an active Hysteria 2 config (/etc/sing-box/10-hysteria2.json)."
        warn "Running both on the same UDP port or port 80 (ACME) will conflict."
        confirm "Continue anyway?" || return 0
    fi

    read -rp "UDP port (default 8443): " port || return 0
    port=$(trim_ws "${port:-8443}")
    valid_port "$port" || { err "Invalid port: $port"; return 1; }
    port=$((10#$port))

    hop_prev=$(meta_get "$META_FILE" HOP 2>/dev/null || true)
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

    if [ -s "$CONFIG_FILE" ]; then
        prev_outbound=$(detect_outbound_mode "$CONFIG_FILE")
        prev_google=$(detect_google_mode "$CONFIG_FILE")
        prev_ignore_bw=$(detect_ignore_bw "$CONFIG_FILE")
        bak="${CONFIG_FILE}.$(date +%Y%m%d-%H%M%S).bak"
        cp -a "$CONFIG_FILE" "$bak" && info "Backed up previous configuration to $bak"
    fi

    info "Running the official Hysteria 2 installer ($INSTALLER_URL) ..."
    run_official_installer || die "The official Hysteria 2 installer failed."

    svcuser=$(service_user)
    mkdir -p "$CONFIG_DIR" "$ACME_DIR"
    chown -R "$svcuser" "$ACME_DIR" 2>/dev/null \
        || warn "Could not set owner of $ACME_DIR to $svcuser. ACME may fail."
    chmod 700 "$ACME_DIR"
    chmod 755 "$CONFIG_DIR"

    install -m 600 /dev/null "$CONFIG_FILE"
    cat > "$CONFIG_FILE" <<EOF
listen: :$port
$(bandwidth_block "$bw_up" "$bw_down")

acme:
  domains:
    - $domain
  email: $email
  dir: $ACME_DIR
  type: http

auth:
  type: password
  password: $(quote_str "$password")

masquerade:
  type: file
  file:
    dir: $MASQ_DIR
EOF
    if [ "$prev_ignore_bw" = "on" ]; then
        printf '\nignoreClientBandwidth: true\n' >> "$CONFIG_FILE"
        info "Preserved ignoreClientBandwidth: true."
    fi
    outbound_block "$prev_outbound" "${prev_google:-off}" >> "$CONFIG_FILE"
    [[ $prev_outbound =~ ^(46|4|64|6)$ ]] && info "Preserved outbound IP mode: $prev_outbound."
    [[ ${prev_google:-off} =~ ^[46]$ ]] && info "Preserved Google AI IP mode: $prev_google."

    chown "$svcuser" "$CONFIG_FILE" 2>/dev/null \
        || { chmod 644 "$CONFIG_FILE"; warn "Could not set owner of $CONFIG_FILE to $svcuser; permissions set to 644."; }
    write_masq_page "$domain" "$svcuser"

    server_ip=$(detect_public_ip || true)
    install -m 600 -o root -g root /dev/null "$META_FILE"
    printf 'SERVER_IP=%s\nDOMAIN=%s\nPORT=%s\nPASSWORD=%s\nEMAIL=%s\nBW_UP=%s\nBW_DOWN=%s\n' \
        "$server_ip" "$domain" "$port" "$password" "$email" "$bw_up" "$bw_down" > "$META_FILE"
    if [ -n "$HOP_RANGE" ]; then
        hop_apply "$HOP_RANGE" "$port" && meta_set_hop "$META_FILE" "$HOP_RANGE" \
            || warn "Port hopping was not enabled; use the menu option later to retry."
    else
        hop_remove
    fi

    check_ipv6_slaac

    systemctl enable "$SERVICE" >/dev/null 2>&1
    info "Restarting $SERVICE and waiting up to 60 seconds for ACME certificate issuance ..."
    if wait_acme_cert "$domain"; then
        ok=1
    else
        err "Failed to obtain an ACME certificate via Let's Encrypt. Recent logs:"
        journalctl -u "$SERVICE" -n 20 --no-pager 2>/dev/null || true
        echo
        if confirm "Retry ACME certificate issuance using ZeroSSL instead?"; then
            sed -i '/^  type: http$/a\  ca: zerossl' "$CONFIG_FILE"
            info "Switched ACME CA to ZeroSSL; waiting up to 60 seconds for certificate issuance ..."
            if wait_acme_cert "$domain"; then
                ok=1
            else
                err "ZeroSSL certificate issuance also failed. Recent logs:"
                journalctl -u "$SERVICE" -n 20 --no-pager 2>/dev/null || true
                echo
            fi
        fi
    fi

    echo
    if [ "$ok" = 1 ]; then
        info "Hysteria 2 installation complete. Service is active and certificate issued."
        print_hy2_info
    else
        warn "Check DNS, TCP port 80 reachability, Cloudflare CDN (must be off), and firewall rules."
        warn "Configuration saved to $CONFIG_FILE. After fixing, run: systemctl restart $SERVICE"
    fi
    firewall_hint "Hysteria 2 uses ${port}/udp${HOP_RANGE:+ (+ hopping ${HOP_RANGE}/udp)}; ACME HTTP-01 requires 80/tcp." "80/tcp" "${port}/udp" ${HOP_RANGE:+"${HOP_RANGE/-/:}/udp"}
    echo
}

do_service_action() {
    local action=$1
    systemctl cat "$SERVICE" >/dev/null 2>&1 || { warn "$SERVICE is not installed."; return 1; }
    if [ "$action" != "stop" ] && [ ! -s "$CONFIG_FILE" ]; then
        warn "Hysteria 2 is not configured yet. Run option 1 first."; return 1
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
    info "Upgrading Hysteria 2 via the official installer ($INSTALLER_URL) ..."
    run_official_installer || { err "Upgrade failed."; return 1; }
    if [ -s "$CONFIG_FILE" ]; then
        systemctl restart "$SERVICE" \
            && info "Upgraded to Hysteria 2 $(hysteria_version) and restarted $SERVICE." \
            || { err "Upgraded, but restarting $SERVICE failed."; return 1; }
    else
        info "Upgraded to Hysteria 2 $(hysteria_version)."
    fi
}

do_uninstall() {
    local svcuser
    svcuser=$(service_user)
    confirm "Uninstall Hysteria 2 completely? This deletes the binary, $CONFIG_DIR, custom sysctl tuning (if any), and user $svcuser." \
        || { warn "Uninstall canceled"; return 0; }

    info "Running the official uninstaller ..."
    run_official_installer --remove || warn "The official uninstaller returned nonzero; continuing cleanup."

    hop_remove
    rm -rf "$CONFIG_DIR"
    rm -f "$SYSCTL_FILE" /etc/sysctl.d/99-hysteria2-udp.conf \
          "/etc/systemd/system/multi-user.target.wants/$SERVICE" \
          /etc/systemd/system/multi-user.target.wants/hysteria-server@*.service
    id "$svcuser" >/dev/null 2>&1 && userdel -r "$svcuser" 2>/dev/null || true
    systemctl daemon-reload
    info "Uninstall complete."
}

do_show_config() {
    [ -s "$CONFIG_FILE" ] || { warn "Hysteria 2 is not configured yet ($CONFIG_FILE missing)."; return 1; }
    printf '\n%s[%s]%s\n' "$CYAN" "$CONFIG_FILE" "$NC"
    cat "$CONFIG_FILE"
}

print_menu() {
    local svc_state="not installed" cfg_state="not configured" ver p d ob gip fbbr cc rmem wmem
    if has_cmd hysteria; then
        ver=$(hysteria_version)
        systemctl is-active --quiet "$SERVICE" 2>/dev/null \
            && svc_state="${GREEN}active${NC} (${ver:-installed})" \
            || svc_state="${YELLOW}inactive${NC} (${ver:-installed})"
    fi
    if [ -s "$CONFIG_FILE" ]; then
        p=$(meta_get "$META_FILE" PORT 2>/dev/null || sed -n 's/^listen:[[:space:]]*.*:\([0-9][0-9]*\).*/\1/p' "$CONFIG_FILE" | head -n1)
        d=$(meta_get "$META_FILE" DOMAIN 2>/dev/null || true)
        ob=$(detect_outbound_mode "$CONFIG_FILE")
        gip=$(detect_google_mode "$CONFIG_FILE")
        fbbr=$(detect_ignore_bw "$CONFIG_FILE")
        cfg_state="${GREEN}configured :${p:-?}/udp${d:+ ($d)}${NC} | Outbound [${ob}] | GoogleAI [${gip}] | ForceBBR [${fbbr}]"
    fi
    cc=$(cat /proc/sys/net/ipv4/tcp_congestion_control 2>/dev/null || echo "?")
    rmem=$(fmt_bytes "$(cat /proc/sys/net/core/rmem_max 2>/dev/null || echo 0)")
    wmem=$(fmt_bytes "$(cat /proc/sys/net/core/wmem_max 2>/dev/null || echo 0)")

    cat <<EOF
Hysteria 2 One-Click Installer (Official Core, Hardened)
========================================================
Service : $svc_state
Config  : $cfg_state
Network : TCP CC [$cc] | UDP rmem/wmem [$rmem / $wmem]

--- Configuration ---
1. Install / Reconfigure Hysteria 2
2. Show connection info
3. Show server config ($CONFIG_FILE)
4. Set outbound IP preference (auto / 46 / 4 / 64 / 6)
5. Toggle ignoreClientBandwidth (force bidirectional BBR)

--- Service ---
6. Start Hysteria 2
7. Stop Hysteria 2
8. Restart Hysteria 2
9. Toggle startup at boot
10. Upgrade Hysteria 2
11. Uninstall Hysteria 2 completely

--- System Tuning (Optional) ---
12. Enable 16 MB UDP buffers (QUIC / Hysteria 2)
13. Enable kernel TCP BBR + fq + 16 MB buffers + queue tuning
14. Remove custom sysctl tuning

--- Port Hopping & Google AI ---
15. Set / change / disable UDP port hopping
16. Set Google AI / Gemini / Antigravity IP mode (off / 4 / 6)
0. Exit
EOF
}

main() {
    [ "$(id -u)" -eq 0 ] || die "Run as root: sudo bash hysteria2.sh"
    has_cmd curl      || die "curl is required. Install it first (e.g. apt -y install curl)."
    has_cmd systemctl || die "This script requires systemd. OpenWrt, Alpine, and NixOS are unsupported."
    [ -t 0 ] || warn "The interactive menu requires terminal input. Use bash <(curl ...) instead of curl | bash."

    local choice
    while true; do
        print_menu
        read -rp "Select an option [0-16]: " choice || exit 0
        case $choice in
            1)  do_install ;;
            2)  echo; print_hy2_info ;;
            3)  do_show_config ;;
            4)  do_outbound_mode ;;
            5)  do_toggle_ignore_bw ;;
            6)  do_service_action start ;;
            7)  do_service_action stop ;;
            8)  do_service_action restart ;;
            9)  do_toggle_autostart ;;
            10) do_upgrade ;;
            11) do_uninstall ;;
            12) do_tune_udp ;;
            13) do_tune_tcp_bbr ;;
            14) do_remove_tuning ;;
            15) do_port_hop "$META_FILE" ;;
            16) do_google_mode ;;
            0)  echo "Exiting"; exit 0 ;;
            *)  warn "Invalid option: $choice" ;;
        esac
        echo
    done
}

main
