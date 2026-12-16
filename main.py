from nicegui import ui

from gui.dashboard import build_ui

build_ui()

if __name__ in {"__main__", "__mp_main__"}:
    # reload=False: auto-reload would restart the app on every file save
    ui.run(title="NetWatch", reload=False, reconnect_timeout=30)