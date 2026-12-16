"""Tests for alert storage. tmp_path is a pytest fixture: a fresh temporary
folder for each test, deleted afterwards, so tests never touch netwatch.db."""

from detector.engine import Alert
from storage.db import init_db, load_alerts, save_alert


def make_alert(t, source_ip="10.0.0.5"):
    return Alert(time=t, severity="high", type="port_scan", source_ip=source_ip, details="test")


def test_saved_alert_can_be_loaded(tmp_path):
    db = str(tmp_path / "test.db")
    init_db(db)

    alert = make_alert(100.0)
    save_alert(alert, db)

    assert load_alerts(path=db) == [alert]


def test_alerts_survive_reopening(tmp_path):
    db = str(tmp_path / "test.db")
    init_db(db)
    save_alert(make_alert(100.0), db)

    init_db(db)   # simulates restarting the app: must not wipe existing data

    assert len(load_alerts(path=db)) == 1


def test_newest_first_and_limit(tmp_path):
    db = str(tmp_path / "test.db")
    init_db(db)
    for t in (100.0, 300.0, 200.0):
        save_alert(make_alert(t), db)

    alerts = load_alerts(limit=2, path=db)

    assert [a.time for a in alerts] == [300.0, 200.0]


def test_malicious_text_is_stored_as_plain_data(tmp_path):
    db = str(tmp_path / "test.db")
    init_db(db)
    nasty = "x'); DROP TABLE alerts; --"

    save_alert(make_alert(100.0, source_ip=nasty), db)

    # the table still exists and the text came back unchanged
    assert load_alerts(path=db)[0].source_ip == nasty
