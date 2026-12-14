import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
import time

@dataclass
class OpenPort:
    """
    Represents an open port on a device.

    Attributes:
        port (int): The port number.
        service (str): The service running on the port (if available).
    """
    port: int
    service: str = ""

def _check_port(ip: str, port: int, timeout: float) -> bool:
    """
    Check if a specific port is open on a given IP address.

    Args:
        ip (str): The IP address to check.
        port (int): The port number to check.
        timeout (float): The timeout for the socket connection.

    Returns:
        bool: True if the port is open, False otherwise.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        result = sock.connect_ex((ip, port))
        return result == 0

def _service_name(port: int) -> str:
    """
    Get the service name for a given port number.

    Args:
        port (int): The port number.
    """

    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "Unknown"

def scan_ports(ip: str, ports: list[int], timeout: float = 0.5, workers: int = 100, on_progress=None) -> list[OpenPort]:
    """
    Scan a list of ports on a given IP address.

    Args:
        ip (str): The IP address to scan.
        ports (list[int]): A list of port numbers to scan.
        timeout (float): The timeout for each port check.
        workers (int): The number of concurrent threads to use for scanning.
        on_progress (callable, optional): A callback function that takes the current progress as an argument.

    Returns:
        list[OpenPort]: A list of open ports found on the device.
    """
    open_ports = []
    total_ports = len(ports)

    with ThreadPoolExecutor(max_workers=workers) as executor:
        future_to_port = {executor.submit(_check_port, ip, port, timeout): port for port in ports} # rozłożenie zadań na wątki, jeszcze w tej linijce nieprzetworzone

        for i, future in enumerate(as_completed(future_to_port), 1): # yields futures only once they are done
            port = future_to_port[future]
            try:
                is_open = future.result()
            except OSError as e:
                print(f"Error checking port {port}: {e}")
                is_open = False

            if is_open:
                service = _service_name(port)
                open_ports.append(OpenPort(port=port, service=service))

            if on_progress:
                on_progress(i / total_ports)

    return sorted(open_ports, key=lambda p: p.port)

if __name__ == "__main__":


    def print_progress(p):
        print(f"\rProgress: {p:.0%}", end="", flush=True)

    ip = "192.168.64.4"
    ports = list(range(1, 10001))  # ports 1-10000

    start = time.perf_counter()
    open_ports = scan_ports(ip, ports, on_progress=print_progress)
    elapsed = time.perf_counter() - start
    print()
    if not open_ports:
        print(f"No open ports found on {ip}.")
    else:
        for open_port in open_ports:
            print(f"Port: {open_port.port}, Service: {open_port.service}")
    print(f"Scan completed in {elapsed:.2f} seconds.")