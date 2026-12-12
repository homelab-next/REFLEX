"""tools/measure_reaction.py: refuses without both flags, measures from a fake sender and a fake clock, and never opens a connection."""
import importlib.util
import io
import socket
from pathlib import Path

import pytest

SPEC = importlib.util.spec_from_file_location("measure_reaction", Path(__file__).resolve().parent.parent / "tools" / "measure_reaction.py")
mr = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mr)


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("the tests must never open a connection")
    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(mr, "default_send", refuse)


class World:
    """A fake site: the probe page answers 200 until `block_after` seconds after the decoy request, then 403."""

    def __init__(self, block_after=None, decoy=404, start_blocked=False):
        self.t, self.block_after, self.decoy, self.sent, self.hit_at, self.start_blocked = 0.0, block_after, decoy, [], None, start_blocked

    def clock(self):
        return self.t

    def sleep(self, s):
        self.t += s

    def send(self, url):
        self.sent.append(url)
        if url.endswith("/.env"):
            self.hit_at = self.t
            return self.decoy
        if self.start_blocked or (self.block_after is not None and self.hit_at is not None and self.t - self.hit_at >= self.block_after):
            return 403
        return 200


def test_it_refuses_without_both_flags_and_sends_nothing():
    for argv in ([], ["--url", "https://www.example.com/.env"], ["--i-own-this-target"]):
        err = io.StringIO()
        out = mr.main(argv, send=lambda u: (_ for _ in ()).throw(AssertionError("sent")), out=err)
        assert out == 2


@pytest.mark.parametrize("url", ["ftp://www.example.com/.env", "https://user:pw@www.example.com/.env", "https:///x", "www.example.com/.env"])
def test_it_refuses_odd_urls(url):
    assert mr.main(["--url", url, "--i-own-this-target"], send=lambda u: 200) == 2


def test_the_probe_must_be_on_the_same_host():
    assert mr.main(["--url", "https://www.example.com/.env", "--probe-url", "https://other.example.net/", "--i-own-this-target"], send=lambda u: 200) == 2


def test_it_measures_the_seconds_to_the_first_blocked_answer_and_sends_one_decoy_request():
    w = World(block_after=7.0)
    out = io.StringIO()
    code = mr.main(["--url", "https://www.example.com/.env", "--i-own-this-target", "--interval", "1"], send=w.send, clock=w.clock, sleep=w.sleep, out=out)
    assert code == 0 and "Blocked 7.0 seconds after the decoy request" in out.getvalue()
    assert w.sent.count("https://www.example.com/.env") == 1                      # one decoy request, ever
    assert set(w.sent) == {"https://www.example.com/.env", "https://www.example.com/"}


def test_it_says_so_when_nothing_changes_and_when_it_is_already_blocked():
    w = World(block_after=None)
    out = io.StringIO()
    assert mr.main(["--url", "https://www.example.com/.env", "--i-own-this-target", "--timeout", "5"], send=w.send, clock=w.clock, sleep=w.sleep, out=out) == 1
    assert "Not blocked within the timeout" in out.getvalue()
    w2, out2 = World(start_blocked=True), io.StringIO()
    assert mr.main(["--url", "https://www.example.com/.env", "--i-own-this-target"], send=w2.send, clock=w2.clock, sleep=w2.sleep, out=out2) == 3
    assert "already answers as blocked" in out2.getvalue() and "https://www.example.com/.env" not in w2.sent


def test_the_polling_rate_and_the_timeout_are_bounded():
    w = World(block_after=None)
    r = mr.measure("https://www.example.com/.env", "https://www.example.com/", w.send, w.clock, w.sleep, timeout=10 ** 9, interval=0.0)
    assert r["outcome"] == "not_blocked" and r["polls"] == int(mr.MAX_TIMEOUT / mr.MIN_INTERVAL)


def test_a_custom_blocked_status_is_honoured():
    w = World(block_after=3.0)
    w.send_orig = w.send
    sends = lambda u: 429 if w.send_orig(u) == 403 else w.send_orig(u)            # noqa: E731
    assert mr.main(["--url", "https://www.example.com/.env", "--i-own-this-target", "--blocked-status", "429"], send=sends, clock=w.clock, sleep=w.sleep, out=io.StringIO()) == 0


def test_the_tool_imports_only_the_standard_library_and_nothing_of_reflex():
    text = (Path(mr.__file__)).read_text()
    for bad in ("import boto3", "from reflex", "import reflex", "requests"):
        assert bad not in text
