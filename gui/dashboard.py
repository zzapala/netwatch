from dataclasses import asdict
from datetime import datetime

from nicegui import run, ui

from scanner.discovery import discover

IFACE = "bridge100"
NETWORK = "192.168.64.0/24"

DEVICE_COLUMNS = [
    {"name": "ip", "label": "IP address", "field": "ip", "sortable": True, "align": "left"},
    {"name": "mac", "label": "MAC address", "field": "mac", "align": "left"},
    {"name": "vendor", "label": "Vendor", "field": "vendor", "align": "left"},
]


def build_ui():
    with ui.header().classes("items-center bg-slate-800"):
        ui.label("NetWatch").classes("text-xl font-bold")

    with ui.tabs().classes("w-full") as tabs:
        devices_tab = ui.tab("Devices", icon="lan")
        ports_tab = ui.tab("Ports", icon="radar")
        alerts_tab = ui.tab("Alerts", icon="warning")

    with ui.tab_panels(tabs, value=devices_tab).classes("w-full"):
        with ui.tab_panel(devices_tab):
            _build_devices_panel()
        with ui.tab_panel(ports_tab):
            ui.label("Coming soon")
        with ui.tab_panel(alerts_tab):
            ui.label("Coming soon")


def _build_devices_panel():
    with ui.row().classes("items-center gap-4"):
        scan_button = ui.button("Scan network", icon="search")
        status = ui.label(f"Network {NETWORK} on {IFACE}").classes("text-gray-500")

    table = ui.table(columns=DEVICE_COLUMNS, rows=[], row_key="mac").classes("w-full")

    async def on_scan_click():
        scan_button.disable()
        status.text = "Scanning..."
        try:
            devices = await run.io_bound(discover, NETWORK, IFACE)
        except Exception as exc:  # UI boundary: e.g. interface missing because the VM is off
            status.text = f"Scan failed: {exc}"
            scan_button.enable()
            return
        table.rows = [asdict(d) for d in devices]
        status.text = f"Found {len(devices)} device(s) at {datetime.now():%H:%M:%S}"
        scan_button.enable()

    scan_button.on_click(on_scan_click)