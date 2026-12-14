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