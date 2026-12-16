# NetWatch

A small network monitoring tool for a home lab: it discovers devices on the local
network, scans their TCP ports and detects **port scans** and **ARP spoofing**
in real time. Results are shown in a web dashboard and alerts are stored in SQLite.

Built in Python with Scapy and NiceGUI, and tested in a UTM virtual-machine lab
against real attacks (Nmap, arpspoof).

![Alerts tab](docs/alerts.png)

## Features

- **Device discovery**: ARP scan of the local subnet, with vendor lookup from the MAC address (OUI).
- **Port scanner**: multithreaded TCP connect scan with live progress.
- **Live detection**: a packet sniffer feeds a detection engine that raises alerts for
  - port scans (many different ports from one host in a short time),
  - ARP spoofing (a different MAC claiming a known IP, `high` severity for the gateway).
- **Dashboard**: three tabs (Devices, Ports, Alerts) with a live-monitoring switch.
- **Alert history**: alerts are saved to SQLite and reloaded on startup.
- **Unit tests** for the detection rules and the storage layer (pytest).

| Devices | Ports |
|---|---|
| ![Devices tab](docs/devices.png) | ![Ports tab](docs/ports.png) |

## Architecture

```
network (bridge100)
      │ packets
      ▼
 detector/sniffer.py      Scapy AsyncSniffer + BPF filter (ARP, TCP SYN without ACK)
      │ events: (time, source IP, port) / (time, IP, MAC)
      ▼
 detector/engine.py       detection rules - pure Python, no network access
      │ Alert
      ▼
 queue.Queue ──▶ gui/dashboard.py (NiceGUI)  ──▶ storage/db.py (SQLite)
```

Design decisions:

- **The detection engine never touches the network.** It receives simple events and returns
  alerts, and the event carries its own timestamp. Every rule can therefore be unit-tested by
  feeding hand-made events, including "waiting" 60 seconds by simply passing a larger timestamp.
- **Background work never updates the UI directly.** Scans and the sniffer run in background
  threads. They only write to plain state (scan progress) or a thread-safe `queue.Queue` (alerts),
  and `ui.timer` callbacks copy that into the UI.
- **Callbacks decouple modules.** The scanner reports progress through `on_progress`, and the sniffer
  reports alerts through `on_alert`. The same code works in the console and in the dashboard.

### Project structure

```
netwatch/
├── main.py              # entry point: starts the dashboard
├── benchmark.py         # scanner performance measurements
├── scanner/
│   ├── discovery.py     # ARP device discovery
│   └── ports.py         # multithreaded TCP port scanner
├── detector/
│   ├── engine.py        # detection rules
│   └── sniffer.py       # live packet capture -> engine
├── storage/
│   └── db.py            # SQLite alert storage
├── gui/
│   └── dashboard.py     # NiceGUI web dashboard
├── tests/               # pytest unit tests
└── docs/                # screenshots
```

## Getting started

### Requirements

- macOS (tested on Apple Silicon) with Python 3.11+
- Permission to capture packets: either membership in the `access_bpf` group
  (installed by Wireshark's ChmodBPF) or running with `sudo`

### Installation

```bash
git clone https://github.com/zzapala/netwatch.git
cd netwatch
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### Run

```bash
python main.py
```

Then open http://localhost:8080.

The lab settings (interface `bridge100`, network `192.168.64.0/24`, gateway `192.168.64.1`)
are constants at the top of `gui/dashboard.py`.

### Tests

```bash
python -m pytest -v
```

## Lab setup

- **Host:** MacBook running NetWatch, listening on `bridge100` (UTM "Shared Network"),
  address `192.168.64.1`.
- **Attacker VM:** Ubuntu (ARM64) in UTM, address `192.168.64.4`, with `nmap` and `dsniff`
  (`arpspoof`), plus SSH (port 22) and a Python HTTP server (port 8080) as scan targets.

## Detection rules

### Port scan
An alert is raised when a single source IP sends TCP SYN packets to
**at least 15 different ports within a 5-second sliding window**.

- Repeated connections to the *same* port (e.g. a browser opening several HTTPS connections)
  do not count, because only **distinct** ports are counted.
- Each source IP is tracked separately.
- SYN packets sent by this host itself are ignored, so NetWatch's own port scanner does not
  trigger alerts.
- A **30-second cooldown** per (alert type, source IP) prevents a single scan from producing
  thousands of alerts. Cooldowns are kept per alert type, so one rule never suppresses another
  (e.g. an ARP alert does not hide a port-scan alert from the same host).

All three values are configurable in `DetectionEngine(...)`.

### ARP spoofing
The engine remembers the **first MAC address seen** for each IP and treats it as trusted.
If a different MAC later claims the same IP, an alert is raised:

- `high` severity if the IP is the gateway,
- `medium` for any other host.

The trusted MAC is intentionally **not** replaced after an alert. Replacing it would make the
engine accept the attacker's MAC after the first alert, stay silent during the rest of the attack,
and then flag the legitimate device when it reappears.

## Lab results

All attacks were run from the attacker VM (`192.168.64.4`) against the host (`192.168.64.1`)
with live monitoring enabled, waiting at least 30 s (cooldown) between tests.

| # | Test | Command | Expected | Result |
|---|---|---|---|---|
| 1 | TCP connect scan | `nmap -sT 192.168.64.1` | alert | `port_scan` alert |
| 2 | SYN (half-open) scan | `sudo nmap -sS 192.168.64.1` | alert | `port_scan` alert |
| 3 | Probe of 3 ports | `nmap -p 22,80,443 192.168.64.1` | no alert | no alert |
| 4 | Slow scan | `nmap -T1 -p 1-30 192.168.64.1` | no alert (known limitation) | no alert |
| 5 | NetWatch's own port scan | Ports tab, ports 1-1024 | no alert | no alert |
| 6 | ARP spoofing of the gateway | `sudo arpspoof -i enp0s1 192.168.64.1` | `high` alert | `arp_spoof` alert, `high` |
| 7 | Ongoing ARP spoofing (> 30 s) | same as 6 | repeated alert after cooldown | alert every ~30 s |

The half-open SYN scan (test 2) never completes the TCP handshake, so it leaves no entries in
application logs. NetWatch still detects it, because detection works on packets, not connections.

## Findings: slow scans on macOS caused by ECN fallback

### Symptom
A TCP connect scan of ports 1–10000 against the lab VM (100 workers, 0.5 s timeout)
took **50.2 s**. That is almost exactly the worst case
(10 000 ports / 100 workers × 0.5 s), which meant that *every* closed port
was ending in a timeout instead of an immediate refusal.

### Investigation
1. **Firewall?** UFW on the target VM was inactive, so ports were not being filtered.
2. **Single-port test.** A connection to closed port 23 returned
   `ECONNREFUSED` (61), so the port was closed, not filtered. However, the refusal
   arrived after **1.00 s** instead of milliseconds.
3. **Packet capture (Wireshark, `bridge100`, `tcp.port == 23`):**

   | Time (s) | Direction | Packet |
   |---|---|---|
   | 0.0000 | Mac → VM | `SYN` with `ECE, CWR` flags |
   | 0.0004 | VM → Mac | `RST, ACK` |
   | 1.0016 | Mac → VM | `SYN` (retransmitted **without** ECN flags) |
   | 1.0020 | VM → Mac | `RST, ACK` |

   The VM answered immediately both times. The delay came from the Mac:
   after receiving a RST in response to an ECN-enabled SYN, macOS waits ~1 s
   and retries without ECN. Only the second RST is treated as final.

### Explanation
ECN (Explicit Congestion Notification) is negotiated through the `ECE` and `CWR`
flags in the SYN. Some old middleboxes drop or reset ECN-marked packets, so macOS
treats a RST to an ECN SYN as possibly caused by ECN and retries once without it.
With a 0.5 s scanner timeout, this retry never happens in time, so every
closed port costs the full timeout.

### Verification
After temporarily disabling outbound ECN negotiation
(`sudo sysctl -w net.inet.tcp.ecn_initiate_out=0`), the same single-port test
returned `ECONNREFUSED` in **0.34 ms** instead of 1.00 s (~3000× faster).
ECN was restored to the default afterwards.

### Impact on the scanner
Scan **results are correct** either way: closed ports are never reported as open.
Only scan duration is affected. The scanner does not modify system settings.

![Wireshark capture](docs/wireshark_ecn.png)

## Known issues

- **Repeated large scans in quick succession** (e.g. ports 1–10000 every few seconds) became
  slower in the lab and occasionally missed open ports, even with few worker threads. The root
  cause is not confirmed yet. The dashboard therefore defaults to a list of 24 common ports, and the
  scanner defaults to 100 workers with a 1 s timeout.
- The browser page may reload if its connection to the server is interrupted (e.g. under heavy
  packet load during a scan). The monitoring switch always reflects the real sniffer state after a reload.

## Limitations

- **Slow scans are not detected.** With a 5-second window, a scan that probes one port
  every few seconds (e.g. `nmap -T1`) never reaches the threshold. This is a deliberate
  trade-off between detection coverage and false positives, documented by
  `test_slow_scan_not_detected`. A possible improvement is a second, long-window rule
  (e.g. 50 ports in 10 minutes) with lower severity.
- **First-seen MAC is trusted, and it is kept in memory only.** If NetWatch starts while an ARP
  spoofing attack is already in progress, the attacker's MAC is learned as trusted.
  *Observed in the lab:* after restarting NetWatch during an ongoing attack, the attacker's MAC was
  learned for the gateway and the real gateway was flagged instead. A persistent, manually approved
  list of trusted devices would address this.
- **Only traffic visible to this host is analysed.** On a switched network, the host does not
  see traffic between other devices. NetWatch detects attacks aimed at the machine it runs on,
  plus broadcast traffic such as ARP.
- **IPv4 only.**
- The port scanner is a TCP connect scan: it does not distinguish *closed* from *filtered*
  ports, and the service name is only guessed from the port number.

## Possible improvements

- Second, long-window rule for slow scans
- Trusted-device list stored in the database (with the host's own MAC always trusted)
- Banner grabbing to identify services instead of guessing from the port number
- Distributed sensors: a headless sniffer on other machines sending alerts to this dashboard
- Detection of UDP scans and ping sweeps

## Ethics

NetWatch and the attack commands in this README are meant **only for networks you own or are
explicitly allowed to test**. All tests described here were run in an isolated virtual-machine lab.