"""The target: a small HTTP server on 127.0.0.1 playing the web server behind a load balancer, with the WAF stand-in in front.
Each request is evaluated by the stand-in (using the rules REFLEX last wrote), answered by the app or by the WAF's block, and logged:
a WAF log record (AWS format) and an ALB access-log line (AWS format) with the simulated time. The client address the logs show is
the documentation address mapped from the loopback source address."""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from . import addrs
from .simclock import iso_ms

TG_ARN = f"arn:aws:elasticloadbalancing:us-east-1:{addrs.ACCOUNT}:targetgroup/example-tg/73e2d6bc24d8a067"
PAGES = {"/": 200, "/index.html": 200, "/about": 200, "/contact": 200, "/products": 200, "/pricing": 200, "/blog": 200, "/faq": 200,
         "/search": 200, "/health": 200, "/robots.txt": 200, "/sitemap.xml": 200, "/login": 200, "/api/data": 200, "/static/app.css": 200,
         "/static/logo.png": 200, "/download/fake.bin": 200}
LOOKALIKE_MARK = "lab-lookalike-marker"


def alb_line(t, client_ip, client_port, req_line, ua, status, target_status, rec_bytes, sent_bytes, waf_blocked, rid, host="example.test"):
    """One ALB access-log line in the documented field order (type time elb client:port target:port processing times, elb status,
    target status, bytes, "request", "user_agent", cipher, protocol, target group, "trace id", "domain", "cert", rule priority,
    creation time, "actions", "redirect", "error reason", "targets", "target statuses", "classification", "reason", connection trace id)."""
    target = "-" if waf_blocked else f"{addrs.TARGET_PRIVATE}:80"
    times = "-1 -1 -1" if waf_blocked else "0.000 0.001 0.000"
    ts = "-" if waf_blocked else str(target_status)
    return (f'https {iso_ms(t)} app/example-alb/50dc6c495c0c9188 {client_ip}:{client_port} {target} {times} {status} {ts} {rec_bytes} {sent_bytes} '
            f'"{req_line}" "{ua}" ECDHE-RSA-AES128-GCM-SHA256 TLSv1.2 {TG_ARN} "Root=1-{rid[:8]}-{rid[8:32]}" "{host}" "arn:aws:acm:us-east-1:{addrs.ACCOUNT}:certificate/12345678-1234-1234-1234-123456789012" '
            f'0 {iso_ms(t)} "{"waf" if waf_blocked else "forward"}" "-" "{"WAFBlocked" if waf_blocked else "-"}" "{target}" "{ts}" "-" "-" TID_{rid[:16]}')


class Target:
    """Owns the server thread. `records` collects (kind, sim time, text) log entries; `events` the app's own journal (what the app
    saw), which the flow-log writer and the report read. Stop it with close()."""

    def __init__(self, waf, clock, fake_bytes=2_000_000):
        self.waf, self.clock, self.fake_bytes = waf, clock, fake_bytes
        self.waf_log, self.alb_log, self.requests = [], [], []
        self.lock = threading.Lock()
        self.seq = 0
        outer = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def log_message(self, *a):
                pass

            def do_GET(self):
                outer._serve(self)
            do_POST = do_HEAD = do_GET

        self.httpd = ThreadingHTTPServer((addrs.TARGET_LOOPBACK, 0), H)
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(5)

    def _serve(self, h):
        src, sport = h.client_address
        u = urlsplit(h.path)
        headers = [(k, v) for k, v in h.headers.items()]
        ua = h.headers.get("User-Agent", "-")
        with self.lock:
            self.seq += 1
            now = self.clock.now()
            ip = addrs.logged(src)
            req = {"ip": ip, "uri": u.path, "args": u.query, "headers": headers, "method": h.command, "seq": self.seq}
            decision, wrec = self.waf.evaluate(req, now)
            if decision["action"] == "BLOCK":
                status, body, tstatus = decision["code"] or 403, (decision["body"] or "Forbidden").encode(), None
            else:
                status, body = self._app(h, u)
                tstatus = status
            rid = wrec["httpRequest"]["requestId"].split("-", 1)[1] + "0" * 8
            line = f"{h.command} https://example.test:443{h.path} HTTP/1.1"
            self.waf_log.append((now, wrec))
            self.alb_log.append((now, alb_line(now, ip, sport, line, ua.replace('"', "'"), status, tstatus, int(h.headers.get("Content-Length") or 0) + 120,
                                               len(body) + 200, decision["action"] == "BLOCK", rid)))
            self.requests.append({"t": now, "ip": ip, "src": src, "uri": u.path, "ua": ua, "status": status, "action": decision["action"],
                                  "rule": decision["rule"], "bytes": len(body), "labels": [l["name"] for l in wrec.get("labels", [])]})
        h.send_response(status)
        h.send_header("Content-Length", str(len(body)))
        h.end_headers()
        if h.command != "HEAD":
            try:
                h.wfile.write(body)
            except OSError:
                pass

    def _app(self, h, u):
        if u.path == "/download/fake.bin":
            return 200, b"\0" * min(self.fake_bytes, 4096)           # a small body; the lab's bulk transfer is the implant's, not the app's
        if u.path in PAGES:
            return PAGES[u.path], b"<html><body>example page " + u.path.encode() + b"</body></html>"
        return 404, b"Not Found"
