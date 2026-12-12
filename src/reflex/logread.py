"""Reading log objects with a budget. An object is streamed (never read whole), a line is cut at 1 MB, and the run stops
reading when it has used its bytes, its lines or its time. Stopping early is never silent: the budget says what it
skipped and why, and the caller raises an event and returns the count (a run that cannot read everything must say so;
an attacker who pads the logs must not be able to make the product quietly look at less)."""
import time
from dataclasses import dataclass, field

from . import alerts

MAX_LINE = 1_000_000
DEFAULT_BYTES = 300 * 1024 * 1024            # decompressed bytes one run may read
DEFAULT_SECONDS = 90.0                        # the functions' timeout is 120 s


def _clock():
    return time.monotonic()


@dataclass
class Budget:
    max_bytes: int = field(default_factory=lambda: DEFAULT_BYTES)
    max_seconds: float = field(default_factory=lambda: DEFAULT_SECONDS)
    max_lines: int = 0                             # 0 = no limit on lines (a summary keeps bounded counters); the scorer sets one
    started: float = field(default=None)
    bytes_read: int = 0
    lines: int = 0
    objects_read: int = 0
    objects_skipped: int = 0
    reason: str = ""

    def start(self):
        self.started = _clock()
        return self

    def hit(self):
        if self.reason:
            return True
        if self.bytes_read >= self.max_bytes:
            self.reason = "bytes"
        elif self.max_lines and self.lines >= self.max_lines:
            self.reason = "lines"
        elif _clock() - self.started >= self.max_seconds:
            self.reason = "time"
        return bool(self.reason)

    def time_up(self):
        """Time alone (a phase after the reading asks this: the bytes and lines are spent by then, and only the clock says whether more CPU work may start)."""
        return self.started is not None and _clock() - self.started >= self.max_seconds

    def summary(self):
        return {"objects_read": self.objects_read, "objects_skipped": self.objects_skipped, "bytes": self.bytes_read,
                "lines": self.lines, "reason": self.reason}


def read_lines(aws, bucket, keys, budget: Budget):
    """Lines of each key in turn, until the budget is used. Keys not reached are counted in `objects_skipped`."""
    if budget.started is None:
        budget.start()
    for i, k in enumerate(keys):
        if budget.hit():
            budget.objects_skipped += len(keys) - i
            return
        budget.objects_read += 1
        for ln in aws.stream_lines(bucket, k, MAX_LINE):
            budget.bytes_read += len(ln) + 1
            budget.lines += 1
            yield ln
            if (budget.bytes_read >= budget.max_bytes or (budget.max_lines and budget.lines >= budget.max_lines)
                    or (budget.lines % 500 == 0 and budget.hit())):
                budget.hit()                                    # sets the reason
                budget.objects_skipped += len(keys) - i - 1
                return


def budget_event(budget: Budget, what, now):
    """The event for a run that stopped reading early, or None if it read everything."""
    if not budget.reason:
        return None
    s = budget.summary()
    return alerts.alert(
        f"log-budget|{what}|{now[:13]}", "high", f"The {what} did not read all the logs in its window",
        f"It stopped after {s['objects_read']} log objects ({s['lines']} lines) because it used its {s['reason']} budget; {s['objects_skipped']} objects "
        "(and the rest of the last one) were not read. What was read was used as it was; what was not read was not seen. "
        "A very large or padded log can cause this; look at the source.", now, "log_budget",
        {"reason": s["reason"], "objects_read": str(s["objects_read"]), "objects_skipped": str(s["objects_skipped"]), "lines": str(s["lines"])})
