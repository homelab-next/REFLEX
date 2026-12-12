"""tools/normal_traffic.py: a gentle, polite browsing script. None of these tests touches the network: the
fetch function and the clock are injected, and urllib is made to fail the test if anything reaches it."""
import importlib.util
import sys
import urllib.request

import pytest

import cfn

spec = importlib.util.spec_from_file_location("normal_traffic", cfn.ROOT / "tools" / "normal_traffic.py")
nt = importlib.util.module_from_spec(spec)
sys.modules["normal_traffic"] = nt
spec.loader.exec_module(nt)


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("the test reached the network")
    monkeypatch.setattr(urllib.request.OpenerDirector, "open", boom)
    monkeypatch.setattr("socket.socket.connect", boom)


class Clock:
    """A fake clock: sleeping advances it, nothing really waits."""
    def __init__(self):
        self.t, self.slept = 0.0, []

    def sleep(self, s):
        self.slept.append(s)
        self.t += s

    def now(self):
        return self.t


def drive(tmp_path, n=20, **kw):
    c, seen = Clock(), []
    stop = tmp_path / "stop"

    def fetch(url, ref):
        seen.append((c.t, url, ref))
        return 200
    sent, why = nt.run("https://test.example.com", fetch=fetch, sleep=c.sleep, clock=c.now, out=lambda s: None,
                       stop_file=str(stop), max_requests=n, seed=1, **kw)
    return sent, why, seen, c


def test_it_refuses_without_an_explicit_url_and_the_ownership_flag(capsys):
    for argv in ([], ["--i-own-this-target"], ["--url", "https://test.example.com"], ["--url", "", "--i-own-this-target"]):
        with pytest.raises(SystemExit) as e:
            nt.main(argv)
        assert e.value.code not in (0, None) and "refused" in str(e.value.code)
    with pytest.raises(SystemExit):
        nt.main(["--bogus"])


@pytest.mark.parametrize("url", ["ftp://x.example.com", "file:///etc/passwd", "https://", "https://u:p@x.example.com", "https://x.example.com/admin",
                                 "https://x.example.com/?a=1", "https://x.example.com/#f", "x.example.com", "javascript:alert(1)"])
def test_it_refuses_a_url_that_is_not_a_bare_site(url):
    with pytest.raises(SystemExit):
        nt.check_url(url)


def test_a_bare_site_is_accepted_and_nothing_else_is_ever_requested(tmp_path):
    assert nt.check_url("https://test.example.com/") == "https://test.example.com"
    assert nt.check_url("http://test.example.com:8080") == "http://test.example.com:8080"
    sent, why, seen, _ = drive(tmp_path, n=40)
    assert sent == 40 and why == "request limit"
    allowed = {"https://test.example.com" + p for p in nt.PATHS}
    assert {u for _, u, _ in seen} <= allowed
    assert all(r == "" or r in allowed for _, _, r in seen[1:]) and seen[0][2] == ""


def test_it_never_goes_faster_than_the_interval_and_the_default_is_one_request_in_five_seconds(tmp_path):
    assert nt.DEFAULT_INTERVAL == 5.0
    sent, _, seen, c = drive(tmp_path, n=30)
    gaps = [b[0] - a[0] for a, b in zip(seen, seen[1:])]
    assert len(gaps) == 29 and min(gaps) >= 5.0 and max(gaps) <= 7.5 + 1e-9
    assert seen[-1][0] / (sent - 1) >= 5.0
    _, _, seen2, _ = drive(tmp_path, n=10, interval=12)
    assert min(b[0] - a[0] for a, b in zip(seen2, seen2[1:])) >= 12


def test_the_interval_has_a_floor():
    with pytest.raises(SystemExit):
        nt.run("https://test.example.com", interval=0.2, fetch=lambda *a: 200, out=lambda s: None)
    with pytest.raises(SystemExit):
        nt.main(["--url", "https://test.example.com", "--i-own-this-target", "--interval", "0"])


def test_the_stop_file_stops_it_at_once_even_in_the_middle_of_a_pause(tmp_path):
    c, seen, slept_at_stop = Clock(), [], []
    stop = tmp_path / "stop"

    def fetch(url, ref):
        seen.append(url)
        if len(seen) == 3:
            stop.write_text("")          # someone touches the stop file during the third request
            slept_at_stop.append(sum(c.slept))
        return 200
    sent, why = nt.run("https://test.example.com", fetch=fetch, sleep=c.sleep, clock=c.now, out=lambda s: None, stop_file=str(stop), max_requests=100)
    assert (sent, why) == (3, "stop file") and len(seen) == 3
    assert sum(c.slept) == slept_at_stop[0]                      # it did not sit out even one tick of the pause after the third request
    # a stop file that exists at the start means nothing is sent at all
    assert nt.run("https://test.example.com", fetch=lambda *a: pytest.fail("sent"), sleep=c.sleep, clock=c.now, out=lambda s: None, stop_file=str(stop)) == (0, "stop file present at start")


def test_it_stops_at_its_limits_and_after_repeated_failures(tmp_path):
    sent, why, _, _ = drive(tmp_path, n=1000, minutes=1)
    assert why == "time limit" and sent <= 60 // 5 + 1
    c = Clock()

    def dead(url, ref):
        raise OSError("ConnectionRefusedError")
    sent, why = nt.run("https://test.example.com", fetch=dead, sleep=c.sleep, clock=c.now, out=lambda s: None, stop_file=str(tmp_path / "s"), max_requests=100)
    assert why == "too many failures in a row" and sent == nt.MAX_FAILURES_IN_A_ROW


def test_main_runs_with_both_flags_and_reports(tmp_path, capsys):
    c = Clock()
    assert nt.main(["--url", "https://test.example.com", "--i-own-this-target", "--max-requests", "3", "--stop-file", str(tmp_path / "s"), "--seed", "2"],
                   fetch=lambda u, r: 200, sleep=c.sleep, clock=c.now) == 0
    out = capsys.readouterr().out
    assert out.count("GET") == 3 and "done: 3 request(s); stopped by request limit" in out


def test_the_real_fetch_sends_one_get_with_no_body_and_follows_no_redirect(monkeypatch):
    got = {}

    class Resp:
        status = 200
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self, n): got["read"] = n; return b""

    class Opener:
        def open(self, req, timeout=None):
            got.update(method=req.get_method(), data=req.data, url=req.full_url, ua=req.get_header("User-agent"), timeout=timeout)
            return Resp()
    monkeypatch.setattr(urllib.request, "build_opener", lambda *h: (got.update(handlers=h), Opener())[1])
    assert nt.default_fetch("https://test.example.com/about", "https://test.example.com/") == 200
    assert got["method"] == "GET" and got["data"] is None and got["read"] == nt.MAX_BODY and got["timeout"] == 10
    assert nt._NoRedirect in got["handlers"] and "Firefox" in got["ua"]
    assert nt._NoRedirect().redirect_request(None, None, 302, "", {}, "https://elsewhere.example.org/") is None


def test_the_script_uses_only_the_standard_library_and_sends_only_get():
    text = (cfn.ROOT / "tools" / "normal_traffic.py").read_text()
    imports = {l.split()[1].split(".")[0] for l in text.splitlines() if l.startswith(("import ", "from "))}
    assert imports <= set(sys.stdlib_module_names), imports - set(sys.stdlib_module_names)
    assert 'method="GET"' in text and "POST" not in text and "data=" not in text.replace("data=None", "")
