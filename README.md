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
The full 1–10000 scan took **<X.XX> s** instead of 50.2 s.

### Impact on the scanner
Scan **results are correct** either way: closed ports are never reported as open.
Only scan duration is affected. The scanner does not modify system settings.
ECN was disabled only for this experiment and then restored.

![Wireshark capture](docs/wireshark_ecn.png)


## Detection rules

The detection engine (`detector/engine.py`) is pure Python with no network access.
It receives simple events (time, source IP, port / MAC) and returns alerts, which makes
every rule unit-testable without a live network (see `tests/test_engine.py`).

### Port scan
An alert is raised when a single source IP sends TCP SYN packets to
**at least 15 different ports within a 5-second sliding window**.

- Repeated connections to the *same* port (e.g. a browser opening several
  HTTPS connections) do not count, because only **distinct** ports are counted.
- Each source IP is tracked separately.
- A **30-second cooldown** per (alert type, source IP) prevents a single scan
  from producing thousands of alerts. Cooldowns are kept per alert type, so one rule
  never suppresses another (e.g. an ARP alert does not hide a port-scan alert from the same host).

All three values are configurable in `DetectionEngine(...)`.

### ARP spoofing
The engine remembers the **first MAC address seen** for each IP and treats it as trusted.
If a different MAC later claims the same IP, an alert is raised:

- `high` severity if the IP is the gateway,
- `medium` for any other host.

The trusted MAC is intentionally **not** replaced after an alert. Replacing it would make
the engine accept the attacker's MAC after the first alert, stay silent during the
rest of the attack, and then flag the legitimate device when it reappears.

## Limitations

- **Slow scans are not detected.** With a 5-second window, a scan that probes one port
  every few seconds (e.g. `nmap -T1`) never reaches the threshold. This is a deliberate
  trade-off between detection coverage and false positives, documented by
  `test_slow_scan_not_detected`. A possible improvement is a second, long-window rule
  (e.g. 50 ports in 10 minutes) with lower severity.
- **First-seen MAC is trusted.** If NetWatch starts while an ARP spoofing attack is
  already in progress, the attacker's MAC is learned as trusted. A legitimate MAC change
  (e.g. a replaced router) keeps raising alerts. A manually approved list of trusted
  devices would address both cases.
- **Only traffic visible to this host is analysed.** On a switched network, the host does not
  see traffic between other devices. NetWatch detects attacks aimed at the machine it runs on,
  plus broadcast traffic such as ARP requests.
- **IPv4 only.**