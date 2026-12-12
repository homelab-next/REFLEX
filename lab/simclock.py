"""A simulated clock. Everything the lab times (requests, AWS log delays, REFLEX's reaction) is in this clock;
REFLEX's own processing time is measured on the wall clock and added where it matters."""
from datetime import datetime, timezone

FMT = "%Y-%m-%dT%H:%M:%SZ"
START = datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc)


class SimClock:
    def __init__(self, start=START):
        self.t = start.timestamp()

    def now(self):
        return self.t

    def set(self, t):
        if t < self.t - 1e-9:
            raise ValueError("the simulated clock never goes back")
        self.t = t

    def dt(self):
        return datetime.fromtimestamp(self.t, tz=timezone.utc)

    def iso(self):
        return iso(self.t)


def iso(t):
    return datetime.fromtimestamp(t, tz=timezone.utc).strftime(FMT)


def iso_ms(t):
    return datetime.fromtimestamp(t, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"


def parse(s):
    return datetime.strptime(s, FMT).replace(tzinfo=timezone.utc).timestamp()
