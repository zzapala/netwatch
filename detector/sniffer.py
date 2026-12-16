import time
from datetime import datetime


from scapy.all import ARP, IP, TCP, AsyncSniffer, get_if_addr

from detector.engine import DetectionEngine

BPF_FILTER = "arp or (tcp[tcpflags] & tcp-syn != 0 and tcp[tcpflags] & tcp-ack == 0)"


class Sniffer:
    def __init__(self, iface: str, engine: DetectionEngine, on_alert):
        self.iface = iface
        self.engine = engine
        self.on_alert = on_alert                  # callback: what to do with an Alert
        self.own_ip = None                        # read in start(): the interface may not exist yet        self._sniffer = None
        self._sniffer = None 

    def start(self):
        if self._sniffer is not None:
            self.own_ip = get_if_addr(self.iface)     # raises ValueError if the interface is missing
            return
        self.own_ip = get_if_addr(self.iface)
        self._sniffer = AsyncSniffer(iface=self.iface, filter=BPF_FILTER, prn=self._handle_packet, store=False)
        self._sniffer.start()

    def stop(self):
        if self._sniffer is None:
            return
        self._sniffer.stop()
        self._sniffer = None

    @property
    def running(self) -> bool:
        return self._sniffer is not None

    def _handle_packet(self, pkt):
        if pkt.haslayer(TCP):
            if pkt[IP].src == self.own_ip:
                return
            alert = self.engine.process_syn(time=float(pkt.time), src_ip=pkt[IP].src, dst_port=pkt[TCP].dport)
        elif pkt.haslayer(ARP):
            if pkt[ARP].psrc == "0.0.0.0":
                return
            alert = self.engine.process_arp(time=float(pkt.time), ip=pkt[ARP].psrc, mac=pkt[ARP].hwsrc)
        if alert is not None:
            self.on_alert(alert)
    


if __name__ == "__main__":
    engine = DetectionEngine(gateway_ip="192.168.64.1")

    def print_alert(alert):
        alert_time = datetime.fromtimestamp(alert.time).strftime("%H:%M:%S")
        print(f"ALERT: {alert.type} from {alert.source_ip} at {alert_time} - {alert.details}")

    sniffer = Sniffer(iface="bridge100", engine=engine, on_alert=print_alert)
    sniffer.start()
    print("Sniffer started. Press Ctrl+C to stop.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        sniffer.stop()
