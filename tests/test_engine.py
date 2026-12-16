"""Unit tests for the detection engine.

The engine never touches the network: every test feeds it hand-made events
with chosen timestamps, so "waiting" is just picking a larger time value.
"""

from detector.engine import DetectionEngine

ATTACKER = "10.0.0.5"
OTHER_HOST = "10.0.0.6"
GATEWAY = "192.168.64.1"
REAL_MAC = "aa:aa:aa:aa:aa:aa"
ATTACKER_MAC = "bb:bb:bb:bb:bb:bb"


def send_scan(engine, src_ip, ports, start, interval):
    """Feed SYNs to `ports` from `src_ip`, one every `interval` seconds.

    Returns the list of alerts the engine raised during this scan.
    """
    alerts = []
    for i, port in enumerate(ports):
        alert = engine.process_syn(time=start + i * interval, src_ip=src_ip, dst_port=port)
        if alert:
            alerts.append(alert)
    return alerts


# ---------- port scan ----------

def test_fast_scan_triggers_alert():
    engine = DetectionEngine(scan_threshold=15, scan_window=5.0)

    # 20 different ports within 2 seconds
    alerts = send_scan(engine, ATTACKER, range(1, 21), start=100.0, interval=0.1)

    assert len(alerts) == 1  # one alert, the rest are suppressed by the cooldown
    assert alerts[0].type == "port_scan"
    assert alerts[0].source_ip == ATTACKER


def test_few_ports_no_alert():
    engine = DetectionEngine(scan_threshold=15, scan_window=5.0)

    # only 5 different ports - normal traffic, not a scan
    alerts = send_scan(engine, ATTACKER, range(1, 6), start=100.0, interval=0.1)

    assert alerts == []


def test_same_port_repeated_no_alert():
    engine = DetectionEngine(scan_threshold=15, scan_window=5.0)

    # 50 SYNs, all to port 443 - like a browser, only 1 distinct port
    alerts = send_scan(engine, ATTACKER, [443] * 50, start=100.0, interval=0.05)

    assert alerts == []


def test_slow_scan_not_detected():
    engine = DetectionEngine(scan_threshold=15, scan_window=5.0)

    # 30 ports, one every 2 s: at most 3 ports fit into the 5 s window.
    # Documents a known limitation (e.g. nmap -T1 evades this rule).
    alerts = send_scan(engine, ATTACKER, range(1, 31), start=100.0, interval=2.0)

    assert alerts == []


def test_cooldown_blocks_second_scan_too_soon():
    engine = DetectionEngine(scan_threshold=15, scan_window=5.0, cooldown=10.0)

    first = send_scan(engine, ATTACKER, range(1, 21), start=100.0, interval=0.1)
    # second scan starts at 105 s - cooldown (10 s) has not passed yet
    second = send_scan(engine, ATTACKER, range(100, 120), start=105.0, interval=0.1)

    assert len(first) == 1
    assert second == []


def test_cooldown_allows_alert_again():
    engine = DetectionEngine(scan_threshold=15, scan_window=5.0, cooldown=10.0)

    first = send_scan(engine, ATTACKER, range(1, 21), start=100.0, interval=0.1)
    # second scan starts at 200 s - well after the cooldown
    second = send_scan(engine, ATTACKER, range(1, 21), start=200.0, interval=0.1)

    assert len(first) == 1
    assert len(second) == 1


def test_different_ips_tracked_separately():
    engine = DetectionEngine(scan_threshold=15, scan_window=5.0)

    alerts = []
    # two hosts, 10 ports each, at the same time: 20 ports in total,
    # but each host alone stays below the threshold of 15
    for i, port in enumerate(range(1, 11)):
        t = 100.0 + i * 0.1
        for ip in (ATTACKER, OTHER_HOST):
            alert = engine.process_syn(time=t, src_ip=ip, dst_port=port)
            if alert:
                alerts.append(alert)

    assert alerts == []


# ---------- ARP spoofing ----------

def test_first_arp_no_alert():
    engine = DetectionEngine()

    assert engine.process_arp(time=100.0, ip=GATEWAY, mac=REAL_MAC) is None


def test_same_mac_no_alert():
    engine = DetectionEngine()

    for t in range(100, 110):
        assert engine.process_arp(time=float(t), ip=GATEWAY, mac=REAL_MAC) is None


def test_mac_change_alerts():
    engine = DetectionEngine()
    host = "192.168.64.20"

    engine.process_arp(time=100.0, ip=host, mac=REAL_MAC)
    alert = engine.process_arp(time=101.0, ip=host, mac=ATTACKER_MAC)

    assert alert is not None
    assert alert.type == "arp_spoof"
    assert alert.severity == "medium"  # not the gateway
    assert ATTACKER_MAC in alert.details


def test_gateway_spoof_is_high():
    engine = DetectionEngine(gateway_ip=GATEWAY)

    engine.process_arp(time=100.0, ip=GATEWAY, mac=REAL_MAC)
    alert = engine.process_arp(time=101.0, ip=GATEWAY, mac=ATTACKER_MAC)

    assert alert is not None
    assert alert.severity == "high"


def test_trusted_mac_kept():
    engine = DetectionEngine(gateway_ip=GATEWAY, cooldown=10.0)

    engine.process_arp(time=100.0, ip=GATEWAY, mac=REAL_MAC)
    first = engine.process_arp(time=101.0, ip=GATEWAY, mac=ATTACKER_MAC)
    # attacker keeps spoofing after the cooldown - the engine must not have
    # accepted the attacker's MAC as the new normal
    second = engine.process_arp(time=120.0, ip=GATEWAY, mac=ATTACKER_MAC)

    assert first is not None
    assert second is not None


def test_scan_and_arp_cooldowns_are_independent():
    engine = DetectionEngine(gateway_ip=GATEWAY, cooldown=30.0)

    # ARP alert for ATTACKER's IP first...
    engine.process_arp(time=100.0, ip=ATTACKER, mac=REAL_MAC)
    arp_alert = engine.process_arp(time=101.0, ip=ATTACKER, mac=ATTACKER_MAC)
    # ...then a port scan from the same IP a few seconds later
    scan_alerts = send_scan(engine, ATTACKER, range(1, 21), start=105.0, interval=0.1)

    assert arp_alert is not None
    assert len(scan_alerts) == 1  # not hidden by the ARP alert's cooldown