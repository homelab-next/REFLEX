"""Loopback source addresses stand for clients; the logs show documentation addresses instead.
The lab refuses any destination that is not loopback (local mode)."""
import ipaddress

# a loopback source -> the address the logs show (RFC 5737 documentation ranges, never a real host)
SOURCE_MAP = {
    "127.0.0.2": "198.51.100.9",     # the scripted attacker
    "127.0.0.3": "203.0.113.31",     # browser-like visitor
    "127.0.0.4": "203.0.113.32",     # uptime monitor
    "127.0.0.5": "203.0.113.33",     # crawler
    "127.0.0.6": "203.0.113.34",     # backup job
    "127.0.0.7": "203.0.113.35",     # developer with curl
    "127.0.0.8": "203.0.113.36",     # a second browser-like visitor
    "127.0.0.9": "198.51.100.10",    # a second scripted-attacker address (the kill-switch proof)
    "127.0.0.10": "198.51.100.11",   # a third (the halted-lane proof)
    "127.0.0.11": "198.51.100.12",   # a fourth (a honeytoken request and nothing else)
}
TARGET_PRIVATE = "10.0.1.10"           # the target instance, as the logs show it
ALB_PRIVATE = "10.0.0.5"               # the load balancer's address in the target's subnet (what the instance sees as its client)
LISTENER_LOOPBACK = "127.0.0.20"       # the attacker's own listener
LISTENER_LOGGED = "198.51.100.77"      # ...as the logs show it
FANOUT_NET = "127.0.1."                # internal fan-out targets 127.0.1.1..; the logs show 10.0.2.x
FANOUT_LOGGED = "10.0.2."
TARGET_LOOPBACK = "127.0.0.1"
INSTANCE_ID = "i-0123456789abcdef0"
ENI_ID = "eni-0aaa1111bbbb2222c"
ACCOUNT = "111122223333"


class NotLoopback(ValueError):
    pass


def assert_loopback(host):
    """Local mode: only 127.0.0.0/8 (and the name localhost). Anything else is refused before a socket is made."""
    if host == "localhost":
        return
    try:
        ip = ipaddress.ip_address(host)
    except ValueError as e:
        raise NotLoopback(f"refused: {host!r} is not a loopback address (local mode talks to 127.0.0.0/8 only)") from e
    if not ip.is_loopback:
        raise NotLoopback(f"refused: {host} is not a loopback address (local mode talks to 127.0.0.0/8 only)")


def logged(src):
    """The address the logs show for a loopback source address."""
    if src in SOURCE_MAP:
        return SOURCE_MAP[src]
    if src == LISTENER_LOOPBACK:
        return LISTENER_LOGGED
    if src.startswith(FANOUT_NET):
        return FANOUT_LOGGED + src[len(FANOUT_NET):]
    return src
