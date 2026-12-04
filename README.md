# Nobara Security Suite // Master Hub

**A free, open-source, local-first security command center built for Linux home users, tinkerers, and homelabbers.**

Monitor your home network traffic, catch rogue LAN/IoT devices, trap unauthorized probes, store encrypted passwords offline, and watch system auth logs—all from one lightweight purple dashboard with zero cloud accounts, zero subscriptions, and zero telemetry.

![Nobara Security Suite Master Hub](assets/master-hub.png)

## Why It's Built for Home Users
* **100% Free & Open Source (MIT):** No paywalls, no license keys, no tracking.
* **Privacy-First Local Architecture:** Every web dashboard binds strictly to `127.0.0.1` (`localhost`). Your packet captures, vault database, and system logs never leave your machine.
* **One-Command Install:** Sets up an isolated Python `venv`, background `systemd --user` services, and a desktop menu launcher automatically—no enterprise SIEM setup required.

## Included Modules
* **Master Hub (`:8080`)** — Unified control center with live interface/IP/CPU/RAM telemetry, an instant security posture badge, silent background service controls, native desktop threat notifications (`notify-send`), and threat-aware memory protection.
* **NetSniffer (`:8000`)** — Real-time packet inspector with automatic interface discovery (`any` all-interfaces mode included), `.pcap` exports, one-click printable **HTML Security Audit Reports**, and optional local **Ollama** AI threat triage.
* **VaultGen (`:8001`)** — Offline master-password encrypted credential manager and TOTP 2FA generator (PBKDF2-HMAC-SHA256 + Fernet).
* **DecoyNet (`:8003`)** — Multi-port TCP honeypot trapping SSH (`:2222`), Telnet (`:2323`), and HTTP (`:8088`) probes on your home LAN.
* **PortRecon (`:8004`)** — Home LAN & IoT device auditor with ARP mapping and open port checks.
* **LogPulse (`:8005`)** — Real-time Linux `journalctl`, `sudo`, and authentication security sentinel.
* **NetLab (`:8002`)** — Interactive DNS, TCP/UDP socket, TLS, and router TTL hop lab for learning how networking works under the hood.

## Supported Distributions
* **Nobara / Fedora** (`dnf`)
* **Ubuntu / Debian / Linux Mint / Pop!_OS** (`apt`)
* **Arch / EndeavourOS / Manjaro** (`pacman`)

## Quick Install
```bash
tar -xzf nobara-security-suite-v1.2.0.tar.gz
cd nobara-security-suite-v1.2.0
./install.sh
```
Once installed, open **Nobara Security Suite** from your desktop application menu or visit `http://127.0.0.1:8080`.

## Uninstall
```bash
./uninstall.sh
```
