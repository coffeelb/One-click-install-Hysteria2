# One-click install Hysteria2

A one-click install script for Hysteria 2. It gives you a 9-item menu: install / uninstall / stop / start / restart / enable autostart / disable autostart / upgrade / exit.

Installing calls the official Hysteria installer (`get.hy2.sh`) to install the binary and the systemd service, then writes a config with ACME certificates, password authentication and a static masquerade page.

## Usage

```bash
bash <(curl -Ls https://raw.githubusercontent.com/coffeelb/One-click-install-Hysteria2/main/hy2.sh)
```

Or download and run it:

```bash
curl -LO https://raw.githubusercontent.com/coffeelb/One-click-install-Hysteria2/main/hy2.sh
sudo bash hy2.sh
```

systemd is required, so OpenWrt / Alpine / NixOS are not supported. Run it with `bash`, not `sh` (on Debian `sh` is dash and will fail).

## Recover connection details

On the server where Hysteria 2 is installed, run:

```bash
sudo cat /etc/hysteria/config.yaml
```

- **Server domain:** Use the hostname under `acme.domains`. If your client asks for SNI, use the same hostname.
- **UDP port:** Use the number in `listen`. For example, `listen: :8443` means UDP port `8443`.
- **Password:** Use the value under `auth.password`. The installer stores generated passwords here too.

The configuration contains your password. Redact it before sharing the output.

## Requirements

- root, on a systemd-based distribution (Debian 11+, Ubuntu 22.04 LTS+, Rocky Linux 8+, CentOS Stream 8+, ...)
- a domain that resolves to this server. **Do not enable the Cloudflare CDN.**
- port 80 free and reachable from the internet (ACME uses it for the HTTP challenge)
- the firewall must allow the **UDP** port you pick, since Hysteria clients speak QUIC over UDP, not TCP

## Bandwidth & Congestion Control (BBR vs Brutal)

Both `hy2.sh` and `singbox.sh` follow the same Hysteria 2 bandwidth negotiation rules — the **client** decides whether to enable Brutal, and the **server** sets the upper cap:

| Server (`hy2.sh` / `singbox.sh`) | Client (e.g. SingGate / MimoGate) | Effective behavior |
| :--- | :--- | :--- |
| `0 / 0` (bandwidth omitted) | Not set | Bidirectional **BBR** (no Brutal) |
| `0 / 0` (bandwidth omitted) | Set (e.g. `80 / 80` Mbps) | Bidirectional **Brutal** at the client's rate (no server cap) |
| Set (e.g. `100 / 100` Mbps) | Not set | Bidirectional **BBR** (client did not declare bandwidth) |
| Set (e.g. `100 / 100` Mbps) | Set (e.g. `80 / 80` Mbps) | Bidirectional **Brutal** capped at `min(server, client)` per direction |

Each direction is negotiated independently: if the client only sets download bandwidth (`down_mbps`) and omits upload (`up_mbps`), download uses Brutal while upload uses BBR.

## Notes

`index.html` is a copy of the masquerade page the script generates at install time, kept here for previewing and customizing; a real install regenerates it using the domain you enter.
