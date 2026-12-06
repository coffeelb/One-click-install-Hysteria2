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
STATE_DIR=/var/lib/sing-box
SVC_USER=sing-box
INSTALLER_URL=https://sing-box.app/install.sh

GREEN=$'\033[32m'; YELLOW=$'\033[33m'; RED=$'\033[31m'; CYAN=$'\033[36m'; NC=$'\033[0m'
info() { printf '%s[+]%s %s\n' "$GREEN" "$NC" "$*"; }
warn() { printf '%s[!]%s %s\n' "$YELLOW" "$NC" "$*"; }
err()  { printf '%s[x]%s %s\n' "$RED" "$NC" "$*" >&2; }
die()  { err "$*"; exit 1; }

has_cmd() { command -v "$1" >/dev/null 2>&1; }

need_root() {
    [ "$(id -u)" -eq 0 ] || die "Run as root: sudo bash singbox.sh"
}

need_deps() {
    has_cmd curl || die "curl is required. Install it first (e.g. apt -y install curl)."
    has_cmd systemctl || die "This script requires systemd. OpenWrt, Alpine, and NixOS are unsupported."
}

confirm() {
    local ans
    read -rp "$1 [y/N]: " ans || return 1
    [[ $ans =~ ^[Yy]$ ]]
}

# Return 0 if the protocol/port is in use, 1 if free, or 2 if no check tool is available.
# Usage: port_in_use <tcp|udp> <port>
port_in_use() {
    local proto=$1 port=$2 pat="[:.]$2[[:space:]]" flag
    case $proto in
        tcp) flag=t ;;
        udp) flag=u ;;
        *) return 2 ;;
    esac
    if has_cmd ss; then
        ss -H -"${flag}"ln 2>/dev/null | grep -qE "$pat" && return 0
        return 1
    fi
    if has_cmd netstat; then
        netstat -"${flag}"ln 2>/dev/null | grep -qE "$pat" && return 0
        return 1
    fi
    return 2
}

gen_password() {
    local pw=""
    if has_cmd openssl; then
        pw=$(openssl rand -base64 32 | tr -d '/+=' | cut -c1-20)
    else
        pw=$( (tr -dc 'A-Za-z0-9' </dev/urandom 2>/dev/null || true) | head -c 20 )
    fi
    printf '%s\n' "$pw"
}

gen_short_id() {
    if has_cmd sing-box; then
        sing-box generate rand --hex 8 2>/dev/null && return 0
    fi
    if has_cmd openssl; then
        openssl rand -hex 8
    else
        od -An -tx1 -N8 /dev/urandom 2>/dev/null | tr -d ' \n'
        printf '\n'
    fi
}

trim_ws() {
    local s=$1
    s=${s#"${s%%[![:space:]]*}"}
    s=${s%"${s##*[![:space:]]}"}
    printf '%s' "$s"
}

valid_port()   { [[ $1 =~ ^[0-9]+$ ]] && (( 10#$1 >= 1 && 10#$1 <= 65535 )); }
valid_domain() { [[ $1 =~ ^([A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,}$ ]]; }
valid_email()  { [[ $1 =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]]; }
valid_speed()  { [[ $1 =~ ^[0-9]+$ ]]; }
valid_uuid()   { [[ $1 =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]]; }
valid_ipv4()   {
    local IFS=. a b c d
    [[ $1 =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
    read -r a b c d <<< "$1"
    (( 10#$a <= 255 && 10#$b <= 255 && 10#$c <= 255 && 10#$d <= 255 ))
}
valid_ipv6()   {
    local s=$1
    [[ $s == *:* && $s =~ ^[0-9a-fA-F:]+$ ]] || return 1
    [[ $s =~ [0-9a-fA-F] ]] || return 1
    [[ $s != *:::* ]] || return 1
    # At most one "::" compression is valid in an IPv6 address.
    local rest=${s#*::}
    if [ "$rest" != "$s" ] && [[ $rest == *::* ]]; then
        return 1
    fi
    return 0
}
valid_host()   { valid_ipv4 "$1" || valid_ipv6 "$1" || valid_domain "$1"; }

# Strip scheme, path, port, trailing dot, and lowercase a domain input.
normalize_domain() {
    local d
    d=$(trim_ws "$1")
    d=${d,,}
    d=${d#http://}; d=${d#https://}; d=${d%%/*}
    d=${d%%:*}; d=${d%.}
    printf '%s' "$d"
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

# Escape a string as a JSON double-quoted literal.
json_quote() {
    local s=$1
    s=${s//\\/\\\\}
    s=${s//\"/\\\"}
    s=${s//$'\t'/\\t}
    s=${s//$'\r'/\\r}
    s=${s//$'\n'/\\n}
    printf '"%s"' "$s"
}

# RFC 3986 percent-encoding for URI components.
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

format_uri_host() {
    if [[ $1 == *:* ]]; then
        printf '[%s]' "$1"
    else
        printf '%s' "$1"
    fi
}

# Read a KEY=VALUE entry from a metadata file without executing it.
meta_get() {
    local file=$1 key=$2
    [ -r "$file" ] || return 1
    awk -v k="$key" '
        index($0, k "=") == 1 {
            print substr($0, length(k) + 2)
            found = 1
            exit
        }
        END { exit !found }
    ' "$file"
}

detect_public_ip() {
    local ip=""
    ip=$(curl -4fsSL --max-time 4 https://api.ipify.org 2>/dev/null | tr -d '[:space:]')
    if valid_ipv4 "$ip"; then
        printf '%s' "$ip"
        return 0
    fi
    ip=$(curl -4fsSL --max-time 4 https://ifconfig.me/ip 2>/dev/null | tr -d '[:space:]')
    if valid_ipv4 "$ip"; then
        printf '%s' "$ip"
        return 0
    fi
    ip=$(curl -6fsSL --max-time 4 https://api64.ipify.org 2>/dev/null | tr -d '[:space:]')
    if valid_ipv6 "$ip"; then
        printf '%s' "$ip"
        return 0
    fi
    return 1
}

# Probe a candidate REALITY target domain for TLS 1.3 and HTTP/2 support.
check_reality_target() {
    local domain=$1 out rc
    has_cmd openssl || return 2
    if has_cmd timeout; then
        out=$(timeout 5 openssl s_client -connect "${domain}:443" -servername "$domain" -tls1_3 -alpn h2 </dev/null 2>&1)
        rc=$?
    else
        out=$(openssl s_client -connect "${domain}:443" -servername "$domain" -tls1_3 -alpn h2 </dev/null 2>&1)
        rc=$?
    fi
    if [ $rc -ne 0 ]; then
        return 1
    fi
    if printf '%s\n' "$out" | grep -qiE 'Protocol[[:space:]]*:[[:space:]]*TLSv1\.3|New, TLSv1\.3' \
        && printf '%s\n' "$out" | grep -qiE 'ALPN protocol:[[:space:]]*h2'; then
        return 0
    fi
    return 1
}

firewall_hint_hy2() {
    local port=$1
    warn "Hysteria 2 uses QUIC on ${port}/udp. ACME HTTP-01 certificate issuance also requires 80/tcp."
    if has_cmd ufw && ufw status 2>/dev/null | grep -q '^Status: active'; then
        warn "ufw is active. Allow the required ports: ufw allow 80/tcp && ufw allow ${port}/udp"
    elif has_cmd firewall-cmd && systemctl is-active --quiet firewalld; then
        warn "firewalld is active. Allow the required ports:"
        warn "  firewall-cmd --permanent --add-port=80/tcp --add-port=${port}/udp && firewall-cmd --reload"
    elif has_cmd iptables && iptables -S INPUT 2>/dev/null | grep -qE -- '-j (DROP|REJECT)'; then
        warn "iptables has drop or reject rules. Allow 80/tcp and ${port}/udp."
    fi
}

firewall_hint_vless() {
    local port=$1
    warn "VLESS REALITY uses TCP on ${port}/tcp."
    if has_cmd ufw && ufw status 2>/dev/null | grep -q '^Status: active'; then
        warn "ufw is active. Allow the required port: ufw allow ${port}/tcp"
    elif has_cmd firewall-cmd && systemctl is-active --quiet firewalld; then
        warn "firewalld is active. Allow the required port:"
        warn "  firewall-cmd --permanent --add-port=${port}/tcp && firewall-cmd --reload"
    elif has_cmd iptables && iptables -S INPUT 2>/dev/null | grep -qE -- '-j (DROP|REJECT)'; then
        warn "iptables has drop or reject rules. Allow ${port}/tcp."
    fi
}

singbox_version() {
    if has_cmd sing-box; then
        sing-box version 2>/dev/null | awk 'NR==1 {print $3}'
    fi
}

has_any_protocol() {
    [ -s "$HY2_CONFIG" ] || [ -s "$VLESS_CONFIG" ]
}

# Download and run the official sing-box installer.
# Downloading to a temporary file prevents silent failure when curl fails.
run_official_installer() {
    local tmp rc
    tmp=$(mktemp) || { err "Could not create a temporary file"; return 1; }
    if ! curl -fsSL "$INSTALLER_URL" -o "$tmp"; then
        rm -f "$tmp"
        err "Could not download the official sing-box installer from $INSTALLER_URL. Check your network or DNS."
        return 1
    fi
    sh "$tmp" "$@"
    rc=$?
    rm -f "$tmp"
    return $rc
}

ensure_service_user() {
    if id "$SVC_USER" >/dev/null 2>&1; then
        return 0
    fi
    local nologin=/usr/sbin/nologin
    [ -x "$nologin" ] || nologin=/sbin/nologin
    [ -x "$nologin" ] || nologin=/bin/false
    if has_cmd useradd; then
        useradd --system --no-create-home --shell "$nologin" "$SVC_USER" \
            || die "Could not create system user $SVC_USER"
    elif has_cmd adduser; then
        adduser --system --no-create-home --group --shell "$nologin" "$SVC_USER" \
            || die "Could not create system user $SVC_USER"
    else
        die "Neither useradd nor adduser is available to create $SVC_USER."
    fi
    info "Created dedicated system user: $SVC_USER"
}

setup_hardening_dropin() {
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
}

# The official deb/rpm package installs a sample /etc/sing-box/config.json with
# an open Shadowsocks inbound on port 8080. Move it aside so -C /etc/sing-box
# never loads it. Note: backups must NOT end in .json.
sanitize_default_config() {
    if [ -f "$PKG_DEFAULT_CONFIG" ]; then
        local bak="${PKG_DEFAULT_CONFIG}.pkg-default.$(date +%Y%m%d-%H%M%S).bak"
        mv "$PKG_DEFAULT_CONFIG" "$bak"
        chmod 600 "$bak"
        info "Moved package-default config.json aside to $bak"
    fi
}

ensure_directories_and_base() {
    mkdir -p "$CONFIG_DIR" "$ACME_DIR" "$MASQ_DIR" "$META_DIR" "$STATE_DIR"

    chown "root:$SVC_USER" "$CONFIG_DIR" "$MASQ_DIR"
    chmod 750 "$CONFIG_DIR" "$MASQ_DIR"

    chown -R "$SVC_USER:$SVC_USER" "$ACME_DIR" "$STATE_DIR"
    chmod 700 "$ACME_DIR"

    chown root:root "$META_DIR"
    chmod 700 "$META_DIR"

    if [ ! -s "$BASE_CONFIG" ]; then
        cat > "$BASE_CONFIG" <<'EOF'
{
  "log": {
    "level": "info",
    "timestamp": true
  },
  "outbounds": [
    {
      "type": "direct",
      "tag": "direct"
    }
  ]
}
EOF
    fi
    chown "root:$SVC_USER" "$BASE_CONFIG"
    chmod 640 "$BASE_CONFIG"
}

ensure_singbox_ready() {
    if ! has_cmd sing-box; then
        info "Installing sing-box via the official installer ($INSTALLER_URL) ..."
        run_official_installer || die "The official sing-box installer failed. Installation aborted."
        has_cmd sing-box || die "sing-box binary not found after installation."
    fi
    ensure_service_user
    setup_hardening_dropin
    sanitize_default_config
    ensure_directories_and_base
}

# Validate the merged /etc/sing-box directory; roll back the edited file on error.
validate_or_rollback() {
    local target=$1 backup=$2 check_out
    if check_out=$(sing-box check -C "$CONFIG_DIR" 2>&1); then
        return 0
    fi
    err "sing-box configuration check failed:"
    printf '%s\n' "$check_out" >&2
    if [ -n "$backup" ] && [ -f "$backup" ]; then
        cp -a "$backup" "$target"
        chown "root:$SVC_USER" "$target"
        chmod 640 "$target"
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
    chmod 750 "$MASQ_DIR"
    chmod 640 "$MASQ_DIR/index.html"
}

print_hy2_info() {
    if [ ! -s "$HY2_META" ]; then
        warn "Hysteria 2 is not configured."
        return 1
    fi
    local domain port password email bw_up bw_down enc_pass
    domain=$(meta_get "$HY2_META" DOMAIN)
    port=$(meta_get "$HY2_META" PORT)
    password=$(meta_get "$HY2_META" PASSWORD)
    email=$(meta_get "$HY2_META" EMAIL)
    bw_up=$(meta_get "$HY2_META" BW_UP)
    bw_down=$(meta_get "$HY2_META" BW_DOWN)
    enc_pass=$(url_encode "$password")

    printf '%s[Hysteria 2]%s\n' "$CYAN" "$NC"
    printf '  Domain         : %s\n' "$domain"
    printf '  Port           : %s/udp\n' "$port"
    printf '  Password       : %s\n' "$password"
    printf '  ACME email     : %s\n' "$email"
    printf '  Config         : %s\n' "$HY2_CONFIG"
    printf '  Masquerade page: %s\n' "$MASQ_DIR/index.html"
    if [ "${bw_up:-0}" = "0" ] && [ "${bw_down:-0}" = "0" ]; then
        printf '  Bandwidth      : Unlimited (BBR enforced, Brutal disabled)\n'
    else
        printf '  Bandwidth      : %s Mbps server upload (client download) / %s Mbps server download (client upload)\n' \
            "${bw_up:-0}" "${bw_down:-0}"
    fi
    printf '  Client URL     : hysteria2://%s@%s:%s/?sni=%s#%s\n' \
        "$enc_pass" "$domain" "$port" "$domain" "$(url_encode "$domain")"

    echo
    printf '  %sSingGate / sing-box outbound (JSON):%s\n' "$YELLOW" "$NC"
    printf '{\n'
    printf '  "type": "hysteria2",\n'
    printf '  "tag": "main-out",\n'
    printf '  "server": %s,\n' "$(json_quote "$domain")"
    printf '  "server_port": %s,\n' "$port"
    printf '  "password": %s,\n' "$(json_quote "$password")"
    [ "${bw_down:-0}" != "0" ] && printf '  "up_mbps": %s,\n' "$bw_down"
    [ "${bw_up:-0}" != "0" ]   && printf '  "down_mbps": %s,\n' "$bw_up"
    printf '  "tls": {\n'
    printf '    "enabled": true,\n'
    printf '    "server_name": %s\n' "$(json_quote "$domain")"
    printf '  }\n'
    printf '}\n'

    echo
    printf '  %sMimoGate / Mihomo proxy (YAML):%s\n' "$YELLOW" "$NC"
    printf '  - name: main-out\n'
    printf '    type: hysteria2\n'
    printf '    server: %s\n' "$domain"
    printf '    port: %s\n' "$port"
    printf '    password: %s\n' "$(json_quote "$password")"
    [ "${bw_down:-0}" != "0" ] && printf '    up: "%s Mbps"\n' "$bw_down"
    [ "${bw_up:-0}" != "0" ]   && printf '    down: "%s Mbps"\n' "$bw_up"
    printf '    sni: %s\n' "$domain"
    printf '    skip-cert-verify: false\n'
}

print_vless_info() {
    if [ ! -s "$VLESS_META" ]; then
        warn "VLESS REALITY is not configured."
        return 1
    fi
    local host port uuid sni pubkey sid remark uri_host yaml_host
    host=$(meta_get "$VLESS_META" HOST)
    port=$(meta_get "$VLESS_META" PORT)
    uuid=$(meta_get "$VLESS_META" UUID)
    sni=$(meta_get "$VLESS_META" SNI)
    pubkey=$(meta_get "$VLESS_META" PUBLIC_KEY)
    sid=$(meta_get "$VLESS_META" SHORT_ID)
    remark=$(meta_get "$VLESS_META" REMARK)
    uri_host=$(format_uri_host "$host")
    if [[ $host == *:* ]]; then
        yaml_host=$(json_quote "$host")
    else
        yaml_host=$host
    fi

    printf '%s[VLESS REALITY + XTLS-Vision]%s\n' "$CYAN" "$NC"
    printf '  Address        : %s\n' "$host"
    printf '  Port           : %s/tcp\n' "$port"
    printf '  UUID           : %s\n' "$uuid"
    printf '  Flow           : xtls-rprx-vision\n'
    printf '  Security       : reality\n'
    printf '  SNI / Target   : %s (handshake %s:443)\n' "$sni" "$sni"
    printf '  Fingerprint    : chrome\n'
    printf '  Public Key     : %s\n' "$pubkey"
    printf '  Short ID       : %s\n' "$sid"
    printf '  Config         : %s\n' "$VLESS_CONFIG"
    printf '  Client URL     : vless://%s@%s:%s?encryption=none&flow=xtls-rprx-vision&security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&type=tcp#%s\n' \
        "$uuid" "$uri_host" "$port" "$(url_encode "$sni")" "$(url_encode "$pubkey")" "$sid" "$(url_encode "$remark")"

    echo
    printf '  %sSingGate / sing-box outbound (JSON):%s\n' "$YELLOW" "$NC"
    cat <<EOF
{
  "type": "vless",
  "tag": "main-out",
  "server": $(json_quote "$host"),
  "server_port": $port,
  "uuid": $(json_quote "$uuid"),
  "flow": "xtls-rprx-vision",
  "packet_encoding": "xudp",
  "tls": {
    "enabled": true,
    "server_name": $(json_quote "$sni"),
    "utls": {
      "enabled": true,
      "fingerprint": "chrome"
    },
    "reality": {
      "enabled": true,
      "public_key": $(json_quote "$pubkey"),
      "short_id": $(json_quote "$sid")
    }
  }
}
EOF

    echo
    printf '  %sMimoGate / Mihomo proxy (YAML):%s\n' "$YELLOW" "$NC"
    cat <<EOF
  - name: main-out
    type: vless
    server: $yaml_host
    port: $port
    uuid: $uuid
    network: tcp
    tls: true
    udp: true
    flow: xtls-rprx-vision
    packet-encoding: xudp
    servername: $sni
    client-fingerprint: chrome
    reality-opts:
      public-key: $pubkey
      short-id: "$sid"
EOF
}

do_install_hy2() {
    local port domain email password bw_up bw_down listen_addr bak="" st i ok=0 bw_json=""

    echo
    info "Hysteria 2 installation wizard (press Enter to accept defaults)"

    if systemctl is-active --quiet hysteria-server.service 2>/dev/null; then
        warn "Legacy hysteria-server.service is currently active."
        warn "Running both on the same UDP port or port 80 (ACME) will conflict."
        confirm "Continue anyway?" || return 0
    fi

    read -rp "UDP port (default 8443): " port || return 0
    port=$(trim_ws "${port:-8443}")
    valid_port "$port" || { err "Invalid port: $port"; return 1; }
    port=$((10#$port))

    read -rp "Domain name (must resolve to this server's IP with CDN disabled): " domain || return 0
    domain=$(normalize_domain "$domain")
    valid_domain "$domain" \
        || { err "Invalid domain: $domain. Enter a hostname such as us.example.com."; return 1; }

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
    valid_speed "$bw_up" || { err "Invalid bandwidth: $bw_up. Enter a non-negative integer such as 100 or 0."; return 1; }
    bw_up=$((10#$bw_up))

    read -rp "Server download / client upload (integer Mbps, default 0 for unlimited): " bw_down || return 0
    bw_down=$(trim_ws "${bw_down:-0}")
    valid_speed "$bw_down" || { err "Invalid bandwidth: $bw_down. Enter a non-negative integer such as 100 or 0."; return 1; }
    bw_down=$((10#$bw_down))

    port_in_use tcp 80; st=$?
    case $st in
        0) warn "TCP port 80 is already in use. The ACME HTTP-01 challenge may fail."
           confirm "Continue anyway?" || return 0 ;;
        2) warn "Neither ss nor netstat is available. Skipping the port check." ;;
    esac

    port_in_use udp "$port"; st=$?
    if [ $st -eq 0 ]; then
        warn "UDP port $port is already in use. This is expected if reconfiguring an active Hysteria 2 inbound."
        confirm "Continue anyway?" || return 0
    fi

    ensure_singbox_ready
    listen_addr=$(detect_listen_addr)

    if [ -s "$HY2_CONFIG" ]; then
        bak="${HY2_CONFIG}.$(date +%Y%m%d-%H%M%S).bak"
        cp -a "$HY2_CONFIG" "$bak" && info "Backed up previous Hysteria 2 config to $bak"
    fi

    write_masq_page "$domain"

    if [ "$bw_up" = "0" ] && [ "$bw_down" = "0" ]; then
        bw_json='      "ignore_client_bandwidth": true,'
    else
        [ "$bw_up" != "0" ]   && bw_json+="      \"up_mbps\": $bw_up,"$'\n'
        [ "$bw_down" != "0" ] && bw_json+="      \"down_mbps\": $bw_down,"$'\n'
        bw_json=${bw_json%$'\n'}
    fi

    install -m 640 -o root -g "$SVC_USER" /dev/null "$HY2_CONFIG"
    cat > "$HY2_CONFIG" <<EOF
{
  "inbounds": [
    {
      "type": "hysteria2",
      "tag": "hy2-in",
      "listen": $(json_quote "$listen_addr"),
      "listen_port": $port,
$bw_json
      "users": [
        {
          "name": "default",
          "password": $(json_quote "$password")
        }
      ],
      "masquerade": {
        "type": "file",
        "directory": $(json_quote "$MASQ_DIR")
      },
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

    install -m 600 -o root -g root /dev/null "$HY2_META"
    cat > "$HY2_META" <<EOF
DOMAIN=$domain
PORT=$port
PASSWORD=$password
EMAIL=$email
BW_UP=$bw_up
BW_DOWN=$bw_down
EOF

    systemctl enable "$SERVICE" >/dev/null 2>&1
    info "Restarting $SERVICE and waiting up to 60 seconds for ACME certificate issuance ..."
    systemctl restart "$SERVICE"

    for i in $(seq 1 30); do
        if systemctl is-active --quiet "$SERVICE" \
            && [ -n "$(find "$ACME_DIR" -name "${domain}.crt" -size +0c 2>/dev/null | head -n1)" ]; then
            ok=1
            break
        fi
        systemctl is-failed --quiet "$SERVICE" && break
        sleep 2
    done

    echo
    if [ "$ok" = 1 ]; then
        info "Hysteria 2 installation complete. Service is active and certificate has been issued."
        print_hy2_info
    else
        err "Service failed to start or obtain an ACME certificate within 60 seconds. Recent logs:"
        journalctl -u "$SERVICE" -n 30 --no-pager 2>/dev/null || true
        echo
        warn "Check DNS resolution, TCP port 80 reachability, Cloudflare CDN (must be off), and firewall rules."
        warn "Configuration saved to $HY2_CONFIG. After fixing the issue, run: systemctl restart $SERVICE"
    fi
    firewall_hint_hy2 "$port"
    echo
}

do_install_vless() {
    local port sni uuid host remark detected_ip listen_addr bak="" st
    local keypair privkey pubkey sid

    echo
    info "VLESS (REALITY + XTLS-Vision) installation wizard (press Enter to accept defaults)"

    read -rp "TCP port (default 443): " port || return 0
    port=$(trim_ws "${port:-443}")
    valid_port "$port" || { err "Invalid port: $port"; return 1; }
    port=$((10#$port))

    read -rp "REALITY target / SNI domain (default www.microsoft.com): " sni || return 0
    sni=${sni:-www.microsoft.com}
    sni=$(normalize_domain "$sni")
    valid_domain "$sni" \
        || { err "Invalid target domain: $sni. Enter a TLS 1.3 + H2 domain such as www.microsoft.com."; return 1; }

    info "Checking TLS 1.3 and HTTP/2 support on ${sni}:443 ..."
    check_reality_target "$sni"; st=$?
    case $st in
        0) info "Target ${sni}:443 supports TLS 1.3 and H2." ;;
        1) warn "Could not verify TLS 1.3 + H2 on ${sni}:443 (unreachable or unsupported)."
           confirm "Continue with $sni anyway?" || return 0 ;;
        2) warn "openssl is not installed; skipping TLS 1.3 + H2 probe for $sni." ;;
    esac

    read -rp "UUID (leave blank to auto-generate): " uuid || return 0
    uuid=$(trim_ws "$uuid")
    if [ -n "$uuid" ]; then
        valid_uuid "$uuid" || { err "Invalid UUID: $uuid"; return 1; }
    fi

    detected_ip=$(detect_public_ip || true)
    if [ -n "$detected_ip" ]; then
        read -rp "Server IP or domain for client URL (default $detected_ip): " host || return 0
        host=${host:-$detected_ip}
    else
        read -rp "Server IP or domain for client URL (auto-detect failed): " host || return 0
    fi
    host=$(trim_ws "$host")
    host=${host#[}; host=${host%]}
    if ! valid_ipv4 "$host" && ! valid_ipv6 "$host"; then
        host=$(normalize_domain "$host")
    fi
    if ! valid_host "$host"; then
        err "Invalid server IP or domain: $host"
        return 1
    fi

    read -rp "Node remark / name (default VLESS-REALITY): " remark || return 0
    remark=$(trim_ws "${remark:-VLESS-REALITY}")
    remark=${remark:-VLESS-REALITY}

    port_in_use tcp "$port"; st=$?
    case $st in
        0) warn "TCP port $port is already in use. This is expected if reconfiguring an active VLESS inbound."
           confirm "Continue anyway?" || return 0 ;;
        2) warn "Neither ss nor netstat is available. Skipping the port check." ;;
    esac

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
    [ -n "$privkey" ] && [ -n "$pubkey" ] || die "Could not parse output from 'sing-box generate reality-keypair'."

    sid=$(gen_short_id | tr -d '[:space:]')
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
      "users": [
        {
          "name": "default",
          "uuid": $(json_quote "$uuid"),
          "flow": "xtls-rprx-vision"
        }
      ],
      "tls": {
        "enabled": true,
        "server_name": $(json_quote "$sni"),
        "reality": {
          "enabled": true,
          "handshake": {
            "server": $(json_quote "$sni"),
            "server_port": 443
          },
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
    cat > "$VLESS_META" <<EOF
HOST=$host
PORT=$port
UUID=$uuid
SNI=$sni
PUBLIC_KEY=$pubkey
SHORT_ID=$sid
REMARK=$remark
EOF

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
    firewall_hint_vless "$port"
    echo
}

do_remove_hy2() {
    if [ ! -f "$HY2_CONFIG" ] && [ ! -f "$HY2_META" ]; then
        warn "Hysteria 2 is not configured."
        return 0
    fi
    confirm "Remove Hysteria 2 configuration, masquerade page, and ACME certificates?" \
        || { warn "Canceled"; return 0; }

    rm -f "$HY2_CONFIG" "$HY2_META"
    rm -rf "$MASQ_DIR" "$ACME_DIR"

    if has_any_protocol; then
        if sing-box check -C "$CONFIG_DIR" && systemctl restart "$SERVICE"; then
            info "Hysteria 2 removed. Remaining protocols are still running."
        else
            err "Hysteria 2 removed, but restarting $SERVICE failed. Check: journalctl -u $SERVICE -n 30"
            return 1
        fi
    else
        systemctl stop "$SERVICE" 2>/dev/null || true
        info "Hysteria 2 removed. No protocols remain configured; $SERVICE stopped."
    fi
}

do_remove_vless() {
    if [ ! -f "$VLESS_CONFIG" ] && [ ! -f "$VLESS_META" ]; then
        warn "VLESS REALITY is not configured."
        return 0
    fi
    confirm "Remove VLESS REALITY configuration?" \
        || { warn "Canceled"; return 0; }

    rm -f "$VLESS_CONFIG" "$VLESS_META"

    if has_any_protocol; then
        if sing-box check -C "$CONFIG_DIR" && systemctl restart "$SERVICE"; then
            info "VLESS REALITY removed. Remaining protocols are still running."
        else
            err "VLESS REALITY removed, but restarting $SERVICE failed. Check: journalctl -u $SERVICE -n 30"
            return 1
        fi
    else
        systemctl stop "$SERVICE" 2>/dev/null || true
        info "VLESS REALITY removed. No protocols remain configured; $SERVICE stopped."
    fi
}

do_show_info() {
    echo
    local shown=0
    if [ -s "$HY2_META" ]; then
        print_hy2_info
        echo
        shown=1
    elif [ -s "$HY2_CONFIG" ]; then
        warn "Hysteria 2 config exists ($HY2_CONFIG) but metadata ($HY2_META) is missing."
        shown=1
    fi
    if [ -s "$VLESS_META" ]; then
        print_vless_info
        echo
        shown=1
    elif [ -s "$VLESS_CONFIG" ]; then
        warn "VLESS config exists ($VLESS_CONFIG) but metadata ($VLESS_META) is missing."
        shown=1
    fi
    if [ "$shown" -eq 0 ]; then
        warn "No protocols are currently configured."
    fi
}

do_service_action() {
    local action=$1
    if ! systemctl cat "$SERVICE" >/dev/null 2>&1; then
        warn "$SERVICE is not installed."
        return 1
    fi
    if [ "$action" != "stop" ] && ! has_any_protocol; then
        warn "No protocols are configured yet. Install Hysteria 2 or VLESS first."
        return 1
    fi
    if systemctl "$action" "$SERVICE"; then
        info "Service action succeeded: systemctl $action $SERVICE"
    else
        err "Service action failed: systemctl $action $SERVICE"
        return 1
    fi
}

do_toggle_autostart() {
    if ! systemctl cat "$SERVICE" >/dev/null 2>&1; then
        warn "$SERVICE is not installed."
        return 1
    fi
    if systemctl is-enabled --quiet "$SERVICE" 2>/dev/null; then
        systemctl disable "$SERVICE" && info "Disabled startup at boot for $SERVICE"
    else
        systemctl enable "$SERVICE" && info "Enabled startup at boot for $SERVICE"
    fi
}

do_upgrade() {
    info "Upgrading sing-box via the official installer ($INSTALLER_URL) ..."
    run_official_installer || { err "Upgrade failed."; return 1; }
    ensure_service_user
    setup_hardening_dropin
    sanitize_default_config
    ensure_directories_and_base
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
    confirm "Uninstall sing-box completely? This deletes the package, $CONFIG_DIR, $STATE_DIR, and user $SVC_USER." \
        || { warn "Uninstall canceled"; return 0; }

    systemctl stop "$SERVICE" 2>/dev/null || true
    systemctl disable "$SERVICE" 2>/dev/null || true

    if has_cmd dpkg && dpkg -s sing-box >/dev/null 2>&1; then
        apt-get purge -y sing-box || warn "apt-get purge returned nonzero; continuing cleanup."
    elif has_cmd rpm && rpm -q sing-box >/dev/null 2>&1; then
        if has_cmd dnf; then
            dnf remove -y sing-box || warn "dnf remove returned nonzero; continuing cleanup."
        elif has_cmd yum; then
            yum remove -y sing-box || warn "yum remove returned nonzero; continuing cleanup."
        fi
    elif has_cmd pacman && pacman -Qi sing-box >/dev/null 2>&1; then
        pacman -Rns --noconfirm sing-box || warn "pacman remove returned nonzero; continuing cleanup."
    else
        rm -f /usr/bin/sing-box /usr/local/bin/sing-box \
              /etc/systemd/system/sing-box.service /etc/systemd/system/sing-box@.service
    fi

    rm -rf "$CONFIG_DIR" "$STATE_DIR" "$DROPIN_DIR"
    rm -f "/etc/systemd/system/multi-user.target.wants/$SERVICE" \
          /etc/systemd/system/multi-user.target.wants/sing-box@*.service
    if id "$SVC_USER" >/dev/null 2>&1; then
        userdel "$SVC_USER" 2>/dev/null || true
    fi
    systemctl daemon-reload
    info "Uninstall complete."
}

status_summary() {
    local svc_state ver hy2_state vless_state p

    if ! has_cmd sing-box; then
        svc_state="not installed"
    else
        ver=$(singbox_version)
        if systemctl is-active --quiet "$SERVICE" 2>/dev/null; then
            svc_state="${GREEN}active${NC} (${ver:-installed})"
        else
            svc_state="${YELLOW}inactive${NC} (${ver:-installed})"
        fi
    fi

    if [ -s "$HY2_CONFIG" ]; then
        p=$(meta_get "$HY2_META" PORT 2>/dev/null || echo "?")
        hy2_state="${GREEN}configured :${p}/udp${NC}"
    else
        hy2_state="not configured"
    fi

    if [ -s "$VLESS_CONFIG" ]; then
        p=$(meta_get "$VLESS_META" PORT 2>/dev/null || echo "?")
        vless_state="${GREEN}configured :${p}/tcp${NC}"
    else
        vless_state="not configured"
    fi

    printf 'Service  : %s\n' "$svc_state"
    printf 'Protocols: Hysteria 2 [%s] | VLESS REALITY [%s]\n' "$hy2_state" "$vless_state"
}

print_menu() {
    echo "sing-box Proxy Installer (Hysteria 2 + VLESS REALITY)"
    echo "====================================================="
    status_summary
    echo
    echo "--- Protocols ---"
    echo "1. Install / Reconfigure Hysteria 2"
    echo "2. Install / Reconfigure VLESS (REALITY + Vision)"
    echo "3. Remove Hysteria 2"
    echo "4. Remove VLESS"
    echo "5. Show connection info & share URIs"
    echo
    echo "--- Service ---"
    echo "6. Start sing-box"
    echo "7. Stop sing-box"
    echo "8. Restart sing-box"
    echo "9. Toggle startup at boot"
    echo "10. Upgrade sing-box"
    echo "11. Uninstall sing-box completely"
    echo "0. Exit"
}

main() {
    need_root
    need_deps
    [ -t 0 ] || warn "The interactive menu requires terminal input. If using curl | bash, use bash <(curl ...) instead."

    local choice
    while true; do
        print_menu
        read -rp "Select an option [0-11]: " choice || exit 0
        case $choice in
            1)  do_install_hy2 ;;
            2)  do_install_vless ;;
            3)  do_remove_hy2 ;;
            4)  do_remove_vless ;;
            5)  do_show_info ;;
            6)  do_service_action start ;;
            7)  do_service_action stop ;;
            8)  do_service_action restart ;;
            9)  do_toggle_autostart ;;
            10) do_upgrade ;;
            11) do_uninstall_all ;;
            0)  echo "Exiting"; exit 0 ;;
            *)  warn "Invalid option: $choice" ;;
        esac
        echo
    done
}

main
