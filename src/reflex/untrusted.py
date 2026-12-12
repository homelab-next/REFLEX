"""Every value read from a log is hostile data. These helpers are the only way such
a value is allowed into a summary, a proposal or an outgoing event."""
import ipaddress
import re

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f  ​-‏‪-‮⁦-⁩]")
_LINK = re.compile(r"(?i)\b(?:https?|ftp|file|javascript|data)://\S*|\bwww\.\S+")
_MARKUP = re.compile(r"[<>`]|\[[^\]]*\]\([^)]*\)")

# Built-in refusals: never watched, never blocked. (Python's is_private also covers
# the documentation ranges, so the list is written out.)
_SPECIAL = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
    "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8")]


# What one hostile line may raise in a parser; every per-line parser catches these, counts the line as invalid and goes on.
LINE_ERRORS = (ValueError, RecursionError, TypeError, KeyError, IndexError, AttributeError, OverflowError, UnicodeError)


def is_digits(v, maxlen=12):
    """True only for 1..maxlen ASCII decimal digits (str.isdigit also accepts '\u00b2', which int() refuses)."""
    return isinstance(v, str) and 0 < len(v) <= maxlen and v.isdecimal() and v.isascii()


def clean_text(value, maxlen=80):
    """Control characters out, length cut. Always returns a str; never raises."""
    if not isinstance(value, str):
        value = "" if value is None else str(value)
    value = _CONTROL.sub(" ", value)
    return value[:maxlen]


def clean_reason(value, maxlen=240):
    """For text that leaves the account: no links, markup or control characters."""
    value = clean_text(value, maxlen * 4)
    value = _MARKUP.sub("", value)
    value = _LINK.sub("[link removed]", value)
    value = value.replace("](", "] ")
    value = re.sub(r"\s+", " ", value).strip()
    return value[:maxlen]


def parse_ip(value):
    """A valid single address as its canonical string, or None."""
    if not isinstance(value, str) or len(value) > 45:
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def parse_network(value):
    if not isinstance(value, str) or len(value) > 50:
        return None
    try:
        return ipaddress.ip_network(value.strip(), strict=True)
    except ValueError:
        return None


def is_special_address(value):
    """True for private, loopback, link-local, multicast and reserved space."""
    net = value if hasattr(value, "network_address") else None
    if net is None:
        ip = parse_ip(value)
        if ip is None:
            return True
        net = ipaddress.ip_network(ip)
    return any(net.version == s.version and net.overlaps(s) for s in _SPECIAL)


def overlaps_any(network, cidrs):
    for c in cidrs:
        n = parse_network(c)
        if n is not None and n.version == network.version and network.overlaps(n):
            return True
    return False
