from dataclasses import dataclass
import ipaddress
import scapy.all as scapy

@dataclass
class Device:
    """
    Represents a discovered device on the network.

    Attributes:
        ip (str): The IP address of the device.
        mac (str): The MAC address of the device.
        vendor (str): The vendor of the device (if available).
    """
    ip: str
    mac: str
    vendor: str = ""
    

def discover(network:str, iface:str) -> list[Device]:
    """
    Discover devices on the specified network using the given interface.

    Args:
        network (str): The network address to scan (e.g., '192.168.1.0/24')
        iface (str): The network interface to use for scanning

    Returns:
        list[Device]: A list of discovered devices.
    """
    devices = []
    arp_request = scapy.ARP(pdst=network)
    broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
    arp_request_broadcast = broadcast/arp_request
    answered_list = scapy.srp(arp_request_broadcast, timeout=1, verbose=False, iface=iface)[0]

    for _, received in answered_list:
        manuf = scapy.conf.manufdb._get_manuf(received.hwsrc)
        vendor = "Unknown" if manuf == received.hwsrc else manuf
        device = Device(
            ip=received.psrc,
            mac=received.hwsrc,
            vendor=vendor
        )
        devices.append(device)

    devices = sorted(devices, key=lambda d: ipaddress.IPv4Address(d.ip))
    return devices


if __name__ == "__main__":
    network = "192.168.64.0/24"
    iface = "bridge100"
    devices = discover(network, iface)
    if not devices:
        print("No devices found.")
    else:
        for device in devices:
            print(f"IP: {device.ip}, MAC: {device.mac}, Vendor: {device.vendor}")
    