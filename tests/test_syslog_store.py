"""Exercise file-backed history across independent database connections."""

from collections import deque
from unittest.mock import patch

import pytest
from sqlalchemy import select

from src import security_feed as feed
from src.database import get_session, init_database
from src.events.catalogue import SECURITY
from src.events.store import save_event
from src.models import SyslogEntry
from src.syslog_store import History


def test_retention_and_restart(tmp_path, monkeypatch):
    monkeypatch.setattr(feed, "_preview", deque(maxlen=200))
    monkeypatch.setattr(feed, "_records", deque())
    monkeypatch.setattr(feed, "_settings", ("10.0.0.2", "10.0.0.1", ""))
    monkeypatch.setattr(feed, "_status", {})
    url = "sqlite:///" + str(tmp_path / "history.sqlite")
    engine = init_database(url)
    with get_session(engine) as session:
        save_event(session, SECURITY, True, {"syslog_rows": 3}, None, None)
    history = History(engine)
    history.restore()
    for port in range(5):
        feed.ingest("10.0.0.1", f"DROP SRC=192.0.2.1 DST=192.0.2.2 DPT={port} private-name")
        history.flush()
    expected = feed.preview()
    feed.snapshot()
    feed.restore([], 200)
    engine.dispose()
    engine = init_database(url)
    history = History(engine)
    history.restore()
    assert feed.preview() == expected and len(expected) == 3
    assert feed.snapshot()[0] == []
    assert "private-name" not in str(expected)
    feed.resize_preview(1)
    history.flush()
    history.flush()
    with get_session(engine) as session:
        assert list(session.scalars(select(SyslogEntry.data))) == expected[:1]
    engine.dispose()


@pytest.mark.parametrize("host", ["", "0.0.0.0", "localhost", "::", "203.0.113.1", "127.0.0.1"])
def test_syslog_rejects_non_lan_bind_before_opening_socket(host):
    with patch.object(feed.socket, "socket") as create, pytest.raises(ValueError, match="private LAN address"):
        feed.configure((host, "10.0.0.1", ""))
    create.assert_not_called()


def test_syslog_binds_only_selected_lan_address(monkeypatch):
    for name, value in (("_settings", None), ("_listener", None), ("_status", {}), ("_records", deque())):
        monkeypatch.setattr(feed, name, value)
    with patch.object(feed.socket, "socket") as create, patch.object(feed.threading, "Thread"):
        feed.configure(("10.0.0.2", "10.0.0.1", ""))
        create.return_value.bind.assert_called_once_with(("10.0.0.2", feed.PORT))
        with pytest.raises(ValueError, match="private LAN address"):
            feed.configure(("", "10.0.0.1", ""))
        create.return_value.close.assert_not_called()
        feed.configure(None)
