# ksd — Killswitch daemon for OpenWrt
<p align="left">
  <a href="./README.md"><img src="https://img.shields.io/badge/lang-Русский-blue.svg" alt="Русский"></a>
  <a href="./README.en.md"><img src="https://img.shields.io/badge/lang-English-brightgreen.svg" alt="English"></a>
  <a href="./README.zh.md"><img src="https://img.shields.io/badge/lang-中文-blue.svg" alt="中文"></a>
</p>
<p align="center">
  <img src="Project.png" alt="KSD" width="350">
</p>
<p align="center">
  <img src="https://img.shields.io/badge/Go-1.27.1-00ADD8?logo=go&logoColor=white" alt="Go">
  <img src="https://img.shields.io/badge/Platform-OpenWrt-orange" alt="OpenWrt">
  <img src="https://img.shields.io/badge/Status-v1.7.x-blue" alt="Status">
</p>
A Go daemon that implements a fail-close killswitch for OpenWrt on top of nftables.
Works with a routing proxy (Passwall2 or Tachyon): all unmarked traffic is
blocked — nothing escapes outside the tunnel.

## Features

- Atomic application of nftables rules (nft transaction)
- Automatic rollback to baseline on errors
- Proxy firewall-mark autodetection (survives Passwall2 and Tachyon updates)
- Blocking of DNS / DoT / DoQ / DoH leaks
- Optional QUIC (UDP/443) blocking
- LAN client protection via the forward hook
- ARP spoofing protection
- MSS clamp and optional TTL set
- Periodic verification of the rules in the kernel
- Zero external dependencies (CGO_ENABLED=0, static build)

### Works with

- **Passwall2** — reads `inet passwall2 psw2_vps` (tested).
- **Tachyon** — `provider tachyon`, `source_set none`: trusts Tachyon's mark
  contract (router-traffic tproxy, legacy tproxy, core egress). If Tachyon's
  "route the router's own traffic" option is off, the router's own egress
  (`apk`, NTP) is unmarked and will be dropped — `ksd status` warns about it.
- **Mihomo / OpenClash** — `source_set none` + `allowed_mark '<routing-mark>'`
  (decimal marks accepted: `6666`).
- **mwan3** — `source_set none` + `allowed_mark '<value>/<mask>'`
  (e.g. `0xff/0xff`).
- **Nikki**, **sing-box**, **custom scripts** — `source_set none` + `allowed_mark`.

## Building

    go build -o ksd ./...

Cross-compiling for OpenWrt (ARM64 example):

    GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o ksd-arm64 ./...

## Installation

> ⚠️ **Keep UART or a second SSH session open.** If ksd blocks access, you will be able to recover from there.

1. Download the binary for your router architecture (`uname -m`):

       wget https://github.com/Artronah1/KSD/releases/latest/download/ksd-arm64
       sha256sum ksd-arm64

   The hash must match the `sha256` value on the release page.

2. Copy the files to the router:

       scp ksd-arm64 root@192.168.1.1:/tmp/ksd
       scp openwrt/killswitch.config root@192.168.1.1:/etc/config/killswitch
       scp openwrt/ksd-boot root@192.168.1.1:/etc/init.d/ksd-boot

3. Install on the router:

       ssh root@192.168.1.1

       cp /tmp/ksd /usr/sbin/ksd
       chmod +x /usr/sbin/ksd /etc/init.d/ksd-boot
       /etc/init.d/ksd-boot enable

4. Check the config `/etc/config/killswitch`:

       nano /etc/config/killswitch

   Make sure these are correct: `source_set`, `wan_interface` / `wan_device`,
   `allowed_iface`, `arp_protection` and `arp_gateway_mac`.

5. First run:

       /usr/sbin/ksd install -config /etc/config/killswitch

6. Enable autostart and start:

       /etc/init.d/ksd enable
       /etc/init.d/ksd start

7. Verify:

       /usr/sbin/ksd status -config /etc/config/killswitch
       /usr/sbin/ksd self-test -config /etc/config/killswitch

   Both should show `[OK]` and `Result: PASS`.

## Automatic installation

Universal installer: detects architecture, WAN, LAN bridges, gateway+MAC,
VPS source set; generates `/etc/config/killswitch`; downloads the matching
binary; installs the service.

**On the router:**

    wget -O /tmp/install.sh https://raw.githubusercontent.com/Artronah1/KSD/main/scripts/install.sh
    sh /tmp/install.sh

**Options:**

    sh /tmp/install.sh -v v1.1.4           # pin a version
    sh /tmp/install.sh -f /tmp/ksd-arm64   # local binary

**If `/etc/config/killswitch` already exists** — the installer keeps it
and does not touch it. Review `source_set`, `wan_device`, `arp_gateway`
**manually**.

**After install** — restart:

    /etc/init.d/ksd restart

## Configurator

Interactive TUI configurator for UCI:

    scripts/ksdc

Lets you manage all options in `/etc/config/killswitch` without running `uci set` by hand.
After making changes, use the "Apply and restart" menu item.

## Documentation

- [CONFIG.md](CONFIG.md) — description of all UCI options
- [BUILD.md](BUILD.md) — build details
- [docs/OPERATOR.en.md](docs/OPERATOR.en.md) — operator guide
- [docs/DESCRIPTION.en.md](docs/DESCRIPTION.en.md) — project description

## License

Mulan Public License, Version 2 (Mulan PubL v2) — see [LICENSE](LICENSE) for details.

**Copyleft** with a network clause: derivative works, including providing
services over a network, must be distributed under the same license with
source code available.

## Status

- v3.5 (shell) — reference implementation, frozen 2026-08-30
- v1.7.x (Go) — current stable release
