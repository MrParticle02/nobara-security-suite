# Nobara Security Suite // Master Hub

A unified local Linux security command center combining real-time packet inspection, encrypted credential storage, protocol labs, multi-port honeypots, LAN device auditing, and authentication log monitoring.


![Nobara Security Suite Master Hub](assets/master-hub.png)

## Included Modules
* **Master Hub (`:8080`)** — Unified control plane with live system health metrics, systemd service controls, desktop threat notifications, and threat-aware memory management.
* **NetSniffer (`:8000`)** — Real-time Scapy & Redis packet sniffer, protocol analyzer, and local Ollama AI threat summarizer.
* **VaultGen (`:8001`)** — Master-password encrypted credential manager and TOTP 2FA generator.
* **NetLab (`:8002`)** — Interactive DNS, TCP/UDP socket, TLS, and router TTL hop lab.
* **DecoyNet (`:8003`)** — Multi-port TCP honeypot trapping SSH (`:2222`), Telnet (`:2323`), and HTTP (`:8088`).
* **PortRecon (`:8004`)** — Local LAN & IoT device auditor with ARP mapping and port checks.
* **LogPulse (`:8005`)** — Real-time Linux `journalctl`, `sudo`, and authentication security sentinel.

## Supported Distributions
* **Fedora / Nobara** (`dnf`)
* **Ubuntu / Debian** (`apt`)
* **Arch / EndeavourOS** (`pacman`)

## Quick Install
```bash
tar -xzf nobara-security-suite-v1.0.0.tar.gz
cd nobara-security-suite
./install.sh
```
Once installed, launch **Nobara Security Suite** directly from your desktop application menu or visit `http://127.0.0.1:8080`.

## Uninstall
```bash
./uninstall.sh
```
