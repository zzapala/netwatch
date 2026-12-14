"""
Benchmark the port scanner with different worker / timeout settings.

Each configuration is run several times, because results in the lab
vary between runs. For every run we record the scan time and whether
all expected open ports were found (missed ports = false negatives).

Usage (from the project root, with the target VM running):
    python benchmark.py
"""

import statistics
import time

from scanner.ports import scan_ports

TARGET_IP = "192.168.64.4"
PORTS = list(range(1, 10001))          # ports 1-10000
EXPECTED_OPEN = {22, 8080}             # ports we know are open on the VM

# (workers, timeout in seconds)
CONFIGS = [
    (100, 1),
]
REPEATS = 3
PAUSE_BETWEEN_RUNS = 60  # seconds; lets the network settle between scans


def run_once(workers: int, timeout: float) -> tuple[float, set[int]]:
    """Run a single scan and return (elapsed seconds, set of open ports found)."""
    start = time.perf_counter()
    open_ports = scan_ports(TARGET_IP, PORTS, timeout=timeout, workers=workers)
    elapsed = time.perf_counter() - start
    return elapsed, {p.port for p in open_ports}


def main() -> None:
    print(f"Target: {TARGET_IP}, ports: {PORTS[0]}-{PORTS[-1]}, "
          f"expected open: {sorted(EXPECTED_OPEN)}, repeats: {REPEATS}\n")

    header = f"{'workers':>7} | {'timeout':>7} | {'runs (s)':<22} | {'median':>7} | missed ports"
    print(header)
    print("-" * len(header))

    for workers, timeout in CONFIGS:
        times = []
        missed_total = set()

        for _ in range(REPEATS):
            elapsed, found = run_once(workers, timeout)
            times.append(elapsed)
            missed_total |= EXPECTED_OPEN - found   # expected ports this run did not find
            time.sleep(PAUSE_BETWEEN_RUNS)

        runs = ", ".join(f"{t:.1f}" for t in times)
        missed = ", ".join(map(str, sorted(missed_total))) or "none"
        print(f"{workers:>7} | {timeout:>7} | {runs:<22} | "
              f"{statistics.median(times):>6.2f}s | {missed}")


if __name__ == "__main__":
    main()