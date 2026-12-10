# One-click install Hysteria2

Hardened Bash one-click installers for **Hysteria 2** (official `apernet/hysteria` core), **VLESS REALITY + XTLS-Vision** (official `XTLS/Xray-core`), and unified **`sing-box`**.

## Scripts

| Script | Core | Purpose |
| :--- | :--- | :--- |
| **`hysteria2.sh` (Recommended for Hysteria 2)** | Official `apernet/hysteria` (`get.hy2.sh`) | Hysteria 2 with ACME HTTP-01 (`type: http`, leaves `443/tcp` free, optional ZeroSSL fallback), static masquerade page, live status menu, optional outbound IP preference (`auto` / `46` / `4` / `64` / `6`), optional `ignoreClientBandwidth` toggle (forces bidirectional BBR), optional menu-driven sysctl tuning (16 MB UDP buffers / TCP BBR + 16 MB TCP/UDP buffers), and ready-to-paste URI / **SingGate JSON** / **MimoGate YAML** snippets. |
| **`vless.sh` (Recommended for VLESS REALITY)** | Official `XTLS/Xray-core` (`XTLS/Xray-install`) | Native **VLESS + TCP + REALITY + XTLS-Vision** on `443/tcp` (no domain or certificate needed, `--without-geodata`), pre-flight `xray run -test` validation, live status menu, optional kernel TCP BBR + 16 MB buffer tuning, and ready-to-paste URI / **SingGate JSON** / **MimoGate YAML** snippets. |
| **`singbox.sh`** | Official `sing-box` (`sing-box.app/install.sh`) | Unified `sing-box` installer for **VLESS (REALITY + XTLS-Vision)** and/or **Hysteria 2**, with ACME HTTP-01 + optional ZeroSSL fallback, optional outbound IP preference (`auto` / `46` / `4` / `64` / `6`), optional `ignore_client_bandwidth` toggle, optional menu-driven sysctl tuning, modular `/etc/sing-box/*.json` configs, and URI / SingGate / MimoGate snippets. |

> **Recommended dual-protocol setup:** Use **`hysteria2.sh`** for Hysteria 2 (official `apernet/hysteria` core on UDP) and **`vless.sh`** for VLESS REALITY on `443/tcp` (official `XTLS/Xray-core`). Because `hysteria2.sh` uses `acme.type: http` (`80/tcp` only), both run side-by-side on the same server without port conflicts.

## Usage

### Hysteria 2 (`hysteria2.sh`)

```bash
bash <(curl -Ls https://raw.githubusercontent.com/coffeelb/One-click-install-Hysteria2/main/hysteria2.sh)
```

### VLESS REALITY (`vless.sh`, official Xray-core)

```bash
bash <(curl -Ls https://raw.githubusercontent.com/coffeelb/One-click-install-Hysteria2/main/vless.sh)
```

### Unified sing-box (`singbox.sh`)

```bash
bash <(curl -Ls https://raw.githubusercontent.com/coffeelb/One-click-install-Hysteria2/main/singbox.sh)
```

systemd is required, so OpenWrt / Alpine / NixOS are not supported. Run with `bash`, not `sh` (on Debian `sh` is `dash` and will fail).

## Recover connection details

- With **`hysteria2.sh`** or **`vless.sh`**: run the script and choose option **`2` (`Show connection info & client snippets`)** to print parameters, share URI, SingGate JSON, and MimoGate YAML at any time (or option **`3`** to view the raw server config).
- With **`singbox.sh`**: run the script and choose option **`5` (`Show connection info & client snippets`)** (or option **`6`** to view the raw server configs).
- Or inspect the raw server config manually:

```bash
sudo cat /etc/hysteria/config.yaml
```

- **Server domain / SNI:** Use the hostname under `acme.domains`.
- **UDP port:** Use the number in `listen` (for example, `listen: :8443` means UDP port `8443`).
- **Password:** Use the value under `auth.password`.

The configuration contains your credentials. Redact it before sharing the output.

## Requirements

- root, on a systemd-based distribution (Debian 11+, Ubuntu 22.04 LTS+, Rocky Linux 8+, CentOS Stream 8+, ...)
- **For Hysteria 2:**
  - a domain that resolves to this server (**do not enable the Cloudflare CDN**)
  - `80/tcp` free and reachable from the internet (ACME HTTP-01 challenge)
  - firewall allows the **UDP** port you pick (default `8443/udp`), since Hysteria 2 speaks QUIC over UDP
- **For VLESS REALITY (`vless.sh` / `singbox.sh`):**
  - no domain or certificate required
  - firewall allows the **TCP** port you pick (default `443/tcp`)

## Bandwidth & Congestion Control (BBR vs Brutal)

Both `hysteria2.sh` and `singbox.sh` follow the same Hysteria 2 bandwidth negotiation rules — the **client** decides whether to enable Brutal, and the **server** sets the upper cap:

| Server (`hysteria2.sh` / `singbox.sh`) | Client (e.g. SingGate / MimoGate) | Effective behavior |
| :--- | :--- | :--- |
| `0 / 0` (bandwidth omitted) | Not set | Bidirectional **BBR** (no Brutal) |
| `0 / 0` (bandwidth omitted) | Set (e.g. `80 / 80` Mbps) | Bidirectional **Brutal** at the client's rate (no server cap) |
| Set (e.g. `100 / 100` Mbps) | Not set | Bidirectional **BBR** (client did not declare bandwidth) |
| Set (e.g. `100 / 100` Mbps) | Set (e.g. `80 / 80` Mbps) | Bidirectional **Brutal** capped at `min(server, client)` per direction |

Each direction is negotiated independently: if the client only sets download bandwidth (`down_mbps`) and omits upload (`up_mbps`), download uses Brutal while upload uses BBR. With `hysteria2.sh`, option **`5` (`Toggle ignoreClientBandwidth`)** adds top-level `ignoreClientBandwidth: true` (and `singbox.sh` option **`8`** adds `"ignore_client_bandwidth": true`) to force bidirectional pure **BBR** (`tx: 0`) regardless of client bandwidth settings.

## Notes

- **Client-side QUIC blocking (`443/udp`):**
  - When using **Hysteria 2**, you can **disable** QUIC blocking on the client/router (e.g. SingGate / MimoGate), since Hysteria 2 forwards UDP natively.
  - When using **VLESS + REALITY + XTLS-Vision**, **enable** QUIC blocking (`reject 443/udp`) so browsers and YouTube fall back to TCP HTTPS and benefit from XTLS-Vision instead of tunneling QUIC/UDP over TCP.
- `index.html` is a copy of the masquerade page generated at install time, kept here for previewing and customizing; a real install regenerates it using the domain you enter.

## License

This project is licensed under the [GNU General Public License v3.0](LICENSE) (`GPL-3.0-only`).
