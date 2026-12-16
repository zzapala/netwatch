"""NetWatch web dashboard (NiceGUI)."""

import queue
import time                                   
from dataclasses import asdict
from datetime import datetime

from nicegui import run, ui
from nicegui import app

from scanner.discovery import discover
from scanner.ports import scan_ports          
from detector.engine import DetectionEngine
from detector.sniffer import Sniffer
from storage.db import init_db, load_alerts, save_alert

# ---------- lab configuration ----------
IFACE = "bridge100"
NETWORK = "192.168.64.0/24"
GATEWAY_IP = "192.168.64.1"

# port presets for the Ports tab
COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 993, 995,
                1433, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 9200, 27017]
PORT_PRESETS = {
    "Common ports (24)": COMMON_PORTS,
    "Ports 1-1024": list(range(1, 1025)),
    "Ports 1-10000": list(range(1, 10001)),
}

DEVICE_COLUMNS = [
    {"name": "ip", "label": "IP address", "field": "ip", "sortable": True, "align": "left"},
    {"name": "mac", "label": "MAC address", "field": "mac", "align": "left"},
    {"name": "vendor", "label": "Vendor", "field": "vendor", "align": "left"},
]
PORT_COLUMNS = [                                                              
    {"name": "port", "label": "Port", "field": "port", "sortable": True, "align": "left"},
    {"name": "service", "label": "Service (guessed from port number)", "field": "service", "align": "left"},
]
ALERT_COLUMNS = [
    {"name": "time", "label": "Time", "field": "time", "align": "left"},
    {"name": "severity", "label": "Severity", "field": "severity", "align": "left"},
    {"name": "type", "label": "Type", "field": "type", "align": "left"},
    {"name": "source_ip", "label": "Source", "field": "source_ip", "align": "left"},
    {"name": "details", "label": "Details", "field": "details", "align": "left"},
]

# colored badge for the severity column (Quasar template used by NiceGUI tables)
SEVERITY_BADGE = """
<q-td :props="props">
  <q-badge :color="props.value === 'high' ? 'red' : (props.value === 'medium' ? 'orange' : 'grey')">
    {{ props.value }}
  </q-badge>
</q-td>
"""

scan_state = {"progress": 0.0}

# live monitoring: the sniffer thread puts alerts into a thread-safe queue,
# a ui.timer in the Alerts tab takes them out and updates the table
engine = DetectionEngine(gateway_ip=GATEWAY_IP)
alert_queue = queue.Queue()
sniffer = Sniffer(iface=IFACE, engine=engine, on_alert=alert_queue.put)

# stop the background sniffer cleanly when the server shuts down (Ctrl+C)
app.on_shutdown(sniffer.stop)

init_db()   # create netwatch.db / the alerts table on first run


def build_ui():
    with ui.header().classes("items-center bg-slate-800"):
        ui.label("NetWatch").classes("text-xl font-bold")
        ui.space()
        # value=sniffer.running: after a page reload the switch shows the real state
        monitor_switch = ui.switch("Live monitoring", value=sniffer.running).props("color=green dark")
    with ui.tabs().classes("w-full") as tabs:
        devices_tab = ui.tab("Devices", icon="lan")
        ports_tab = ui.tab("Ports", icon="radar")
        alerts_tab = ui.tab("Alerts", icon="warning")

    with ui.tab_panels(tabs, value=devices_tab).classes("w-full"):
        with ui.tab_panel(ports_tab):                                         
            ip_input = _build_ports_panel()                                   
        with ui.tab_panel(devices_tab):
            _build_devices_panel(on_device_selected=lambda ip: _open_ports_for(ip, ip_input, tabs, ports_tab))
        with ui.tab_panel(alerts_tab):
            alert_counter = _build_alerts_panel()

    # Alerts tab label shows the number of new alerts
    def refresh_alert_tab_label():
        count = alert_counter["count"]
        alerts_tab.props(f'label="Alerts ({count})"' if count else 'label="Alerts"')

    ui.timer(1.0, refresh_alert_tab_label)

    def toggle_monitoring(e):
        if e.value:
            try:
                sniffer.start()
                ui.notify(f"Monitoring {IFACE}", type="positive")
            except Exception as exc:  # UI boundary: e.g. interface missing because the VM is off
                monitor_switch.value = False
                ui.notify(f"Could not start sniffer: {exc}", type="negative", multi_line=True)
        else:
            sniffer.stop()
            ui.notify("Monitoring stopped")

    monitor_switch.on_value_change(toggle_monitoring)


def _open_ports_for(ip, ip_input, tabs, ports_tab):                           
    ip_input.value = ip
    tabs.value = ports_tab


# ---------- Devices ----------
def _build_devices_panel(on_device_selected):                                 
    with ui.row().classes("items-center gap-4"):
        scan_button = ui.button("Scan network", icon="search")
        status = ui.label(f"Network {NETWORK} on {IFACE}").classes("text-gray-500")

    table = ui.table(columns=DEVICE_COLUMNS, rows=[], row_key="mac").classes("w-full")
    ui.label("Click a device to scan its ports.").classes("text-sm text-gray-500")   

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
    table.on("rowClick", lambda e: on_device_selected(e.args[1]["ip"]))       


# ---------- Ports ----------                                                 
def _build_ports_panel():
    with ui.row().classes("items-end gap-4"):
        ip_input = ui.input("Target IP", value="192.168.64.4").classes("w-48")
        preset = ui.select(list(PORT_PRESETS), value="Common ports (24)", label="Ports").classes("w-48")
        start_button = ui.button("Start scan", icon="play_arrow")

    progress = ui.linear_progress(value=0, show_value=False).classes("w-full")
    status = ui.label("").classes("text-gray-500")
    table = ui.table(columns=PORT_COLUMNS, rows=[], row_key="port").classes("w-full")

    def on_progress(fraction):
        # called from the scanner's worker thread: only store the value
        scan_state["progress"] = fraction

    def refresh_progress():
        # runs in the UI loop: safe to update the progress bar here
        progress.value = scan_state["progress"]

    ui.timer(0.1, refresh_progress)

    async def on_start_click():
        ip = ip_input.value.strip()
        ports = PORT_PRESETS[preset.value]
        start_button.disable()
        scan_state["progress"] = 0.0
        table.rows = []
        status.text = f"Scanning {len(ports)} ports on {ip}..."
        started = time.perf_counter()
        try:
            open_ports = await run.io_bound(scan_ports, ip, ports, on_progress=on_progress)
        except Exception as exc:  # UI boundary: e.g. invalid IP address
            status.text = f"Scan failed: {exc}"
            start_button.enable()
            return
        elapsed = time.perf_counter() - started
        table.rows = [asdict(p) for p in open_ports]
        status.text = f"{len(open_ports)} open port(s) on {ip} - {len(ports)} ports scanned in {elapsed:.1f} s"
        start_button.enable()

    start_button.on_click(on_start_click)
    return ip_input


# ---------- Alerts ----------
def _alert_to_row(alert, row_id):
    row = asdict(alert)
    row["id"] = row_id
    row["time"] = datetime.fromtimestamp(alert.time).strftime("%Y-%m-%d %H:%M:%S")
    return row


def _build_alerts_panel():
    counter = {"count": 0}

    with ui.row().classes("items-center gap-4"):
        info = ui.label("Turn on live monitoring (top right) to see alerts.").classes("text-gray-500")
        clear_button = ui.button("Clear view", icon="visibility_off", color="grey")

    table = ui.table(columns=ALERT_COLUMNS, rows=[], row_key="id").classes("w-full")
    table.add_slot("body-cell-severity", SEVERITY_BADGE)

    # show alert history from previous runs (newest first)
    history = load_alerts(limit=100)
    table.rows = [_alert_to_row(a, -i) for i, a in enumerate(history, 1)]  # negative ids: never clash with new ones
    if history:
        info.text = f"{len(history)} alert(s) loaded from history"

    def drain_alert_queue():
        # runs in the UI loop: takes alerts put into the queue by the sniffer thread
        new_rows = []
        while True:
            try:
                alert = alert_queue.get_nowait()
            except queue.Empty:
                break
            save_alert(alert)
            counter["count"] += 1
            new_rows.append(_alert_to_row(alert, counter["count"]))
            ui.notify(f"{alert.type} from {alert.source_ip}",
                      type="negative" if alert.severity == "high" else "warning")
        if new_rows:
            table.rows = list(reversed(new_rows)) + table.rows   # newest on top
            info.text = f"{counter['count']} new alert(s) this session"

    ui.timer(0.5, drain_alert_queue)

    def clear_view():
        # only clears the table on screen; alerts stay in netwatch.db
        table.rows = []
        counter["count"] = 0
        info.text = "View cleared (alerts are still stored in netwatch.db)."

    clear_button.on_click(clear_view)

    return counter