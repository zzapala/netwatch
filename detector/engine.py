from collections import defaultdict, deque
from dataclasses import dataclass


@dataclass
class Alert:
    time: float
    severity: str        # "low" / "medium" / "high"
    type: str            # "port_scan" / "arp_spoof"
    source_ip: str
    details: str


class DetectionEngine:
    def __init__(self, scan_threshold: int = 15, scan_window: float = 5.0,
                 cooldown: float = 30.0, gateway_ip: str | None = None):
        self.scan_threshold = scan_threshold
        self.scan_window = scan_window
        self.cooldown = cooldown
        self.gateway_ip = gateway_ip
        self.syn_history = defaultdict(deque) # ostatnie SYN-y (czas, port)
        self.known_macs = {} # IP -> MAC
        self.last_alert_time = {}
        

    def process_syn(self, time: float, src_ip: str, dst_port: int) -> Alert | None:
        history = self.syn_history[src_ip]
        history.append((time, dst_port))

        # drop SYNs that fell out of the sliding time window
        while history and history[0][0] < time - self.scan_window:
           history.popleft()

        unique_ports = {port for _, port in history}
        if len(unique_ports) < self.scan_threshold:
            return None

        # cooldown is tracked per (alert type, IP), so other rules don't block this one
        key = ("port_scan", src_ip)
        last_alert = self.last_alert_time.get(key)
        if last_alert is not None and time - last_alert < self.cooldown:
            return None

        self.last_alert_time[key] = time
        return Alert(
            time=time,
            severity="high",
            type="port_scan",
            source_ip=src_ip,
            details=f"SYNs to {len(unique_ports)} different ports within {self.scan_window:.0f}s",
        )

    def process_arp(self, time: float, ip: str, mac: str) -> Alert | None:
        # TODO:
        # 1. jeśli IP nieznane -> zapamiętaj MAC, brak alarmu
        # 2. jeśli MAC taki sam jak zapamiętany -> brak alarmu
        # 3. jeśli inny -> Alert ("high" jeśli to gateway_ip, inaczej "medium")
        ...
        if ip not in self.known_macs:
            self.known_macs[ip] = mac
            return None

        if self.known_macs[ip] == mac:
            return None

        key = ("arp_spoof", ip)
        last_alert = self.last_alert_time.get(key)
        if last_alert is not None and time - last_alert < self.cooldown:
            return None
        
        self.last_alert_time[key] = time
        severity = "high" if ip == self.gateway_ip else "medium"
        trusted_mac = self.known_macs[ip]
        # Keep the first-seen MAC as the trusted one. Overwriting it would make the engine
        # accept the attacker's MAC after the first alert and then flag the real device instead.
        return Alert(
            time=time,
            severity=severity,
            type="arp_spoof",
            source_ip=ip,
            details=f"{ip} claimed by {mac}, expected {trusted_mac}",
        )