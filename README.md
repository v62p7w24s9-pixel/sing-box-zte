# sing-box-zte — Triple-Engine Hardware-Accelerated Universal Proxy Core

<p align="left">
  <a href="README.md"><strong>English</strong></a> · <a href="README_zh-CN.md"><strong>简体中文</strong></a> · <a href="https://github.com/huah6571/zwrt-fpga-crypto-feed"><strong>⚡ ZWRT Artix-7 FPGA Feed & Firmware</strong></a>
</p>

<p align="left">
  <img src="https://img.shields.io/badge/Core-sing--box%20v1.14.8-111827?style=flat-square" alt="sing-box">
  <img src="https://img.shields.io/badge/FPGA-Xilinx%20Artix--7%20XC7A100T%20(125MHz)-0084c7?style=flat-square" alt="FPGA">
  <img src="https://img.shields.io/badge/SoC-ZTE%20ZX279132%20%2F%20ZX279133-10b981?style=flat-square" alt="SoC">
  <img src="https://img.shields.io/badge/Offload-FPGA%20%2B%20BTTL%20SEC%20%2B%20NPU-6366f1?style=flat-square" alt="Offload">
</p>

`sing-box-zte` is a hardware-accelerated fork of [SagerNet/sing-box](https://github.com/SagerNet/sing-box) built for **ZTE ZX279132 / ZX279133** ARM64 10G PON gateways running [ZWRT](https://github.com/fxfall/ZWRT) (**ZTE ZXHN G100, G7615 v1, G7615A, G301, HX5-FM1Pro, and CMDC HX5-FM1Pro**).

Powered by the **`go-zx279133-sec`** Triple-Engine Hardware Acceleration SDK, it offloads Shadowsocks / Shadowsocks-2022 / VMess / TLS 1.3 AEAD cryptography and TUN forwarding across three onboard silicon blocks simultaneously:

1. **Xilinx Artix-7 `XC7A100T` FPGA (`Mode B 0x88B5`, `/dev/zte-fpga-crypto`)**:
   - 125 MHz hardware AEAD pipeline over the internal 2500BASE-X (`fpga0`) SerDes link.
   - Zero-copy `1 MiB` cached `mmap` DMA Arena, 500 hardware BRAM key slots, 16-job asynchronous frame coalescing, and up to `64 KiB` multi-fragment continuation.
   - Hardware offload for **`ChaCha20-Poly1305`**, **`AES-128-GCM`**, and **`AES-256-GCM`**, achieving **1,040 ~ 1,210+ Mbps** end-to-end proxy throughput on 2.5GbE LAN with hitless software AEAD fallback during live FPGA bitstream hot-reloads.
2. **ZTE BTTL SEC Crypto Engine (`/dev/zx279133-sec`)**:
   - Dedicated multi-PD hardware queue pool (`PD1` / `PD2`), 1024 persistent session slots, fragmentation-safe DMA arena sizing (`512 KiB` order-7 on 512 MB RAM routers, `2 MiB` on 1 GB RAM routers), kernel `kTLS TX/RX` offload, and dynamic **3:1 dual-engine load sharing** alongside the Artix-7 FPGA.
3. **ZTE NPU Network Processor (`/dev/nnp`)**:
   - Hardware L3/NAT flowtable synchronization, Prism v3.0 NPU TUN v2 integration, and `utun` fast-path packet forwarding.

---

## Environment Variables & Tuning

| Variable | Default | Description |
|---|---|---|
| `PRISM_FPGA_OFFLOAD` / `ZXSEC_FPGA_OFFLOAD` | `auto` | `auto`: ChaCha20-Poly1305 on FPGA + 3:1 SEC/FPGA load-sharing for AES-GCM; `1` / `force`: prefer FPGA for all AEAD; `0` / `off`: disable FPGA and use BTTL SEC only |
| `ZXSEC_OFFLOAD` | `1` | Enable (`1`) or disable (`0`) `/dev/zx279133-sec` BTTL SEC hardware engine |
| `ZXSEC_KTLS` | `1` | Enable (`1`) or disable (`0`) kernel TLS 1.3 `kTLS` socket offload |
| `ZXSEC_ARENA_KIB` | Auto (`512` / `2048`) | Override per-queue DMA Arena size in KiB (`512` on 512 MB routers, `2048` on 1 GB G100) |

> **Read-Only CLI Safety**: Invoking `sing-box version`, `sing-box check`, `sing-box format`, `sing-box generate`, or `sing-box help` automatically skips opening `/dev/zx279133-sec` and `/dev/zte-fpga-crypto` so validation commands never interfere with a running daemon.

---

## Cross-Compiling for ZWRT (`linux/arm64`)

Requires **Go 1.26+**:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
  go build -trimpath \
  -tags "with_gvisor,with_quic,with_wireguard,with_utls,with_clash_api" \
  -ldflags "-s -w -checklinkname=0 \
    -X 'github.com/sagernet/sing-box/constant.Version=1.14.8-zxsec-fpga'" \
  ./cmd/sing-box
```

## Companion Repositories & Firmware

- **[`huah6571/zwrt-fpga-crypto-feed`](https://github.com/huah6571/zwrt-fpga-crypto-feed)** — Complete FPGA SystemVerilog RTL, `kmod-zte-fpga-accel` driver, `luci-app-openclash-fpga`, `luci-app-zte-fpga`, `prism-core-singbox-fpga`, and **[6-Board Prebuilt ZWRT Firmware Releases](https://github.com/huah6571/zwrt-fpga-crypto-feed/releases/latest)**.
- **[`huah6571/mihomo-zte`](https://github.com/huah6571/mihomo-zte)** — Companion Triple-Engine hardware-accelerated `Mihomo` (Clash.Meta) core.

## License

Released under **GPL-3.0-or-later**, consistent with upstream [SagerNet/sing-box](https://github.com/SagerNet/sing-box).