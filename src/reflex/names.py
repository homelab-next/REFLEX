"""The product's own resource names. Everything REFLEX may write is derived here."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Names:
    prefix: str = "example-fw"
    region: str = "us-east-1"
    account: str = "111122223333"
    scope: str = "REGIONAL"          # or CLOUDFRONT

    @property
    def arn_scope(self):
        return "global" if self.scope == "CLOUDFRONT" else "regional"

    @property
    def shadow_group(self):
        return f"{self.prefix}-shadow"

    @property
    def watch_set(self):
        return f"{self.prefix}-watch"

    @property
    def enforce_group(self):
        return f"{self.prefix}-enforce"

    @property
    def block_set(self):
        return f"{self.prefix}-block"

    @property
    def halt_param(self):
        return f"/{self.prefix}/halt"

    @property
    def never_block_set(self):
        return f"{self.prefix}-never-block"

    def own_ip_set_marker(self, which):
        return f"/ipset/{getattr(self, which)}/"

    @property
    def nfw_alert_group(self):
        return f"{self.prefix}-nfw-alert"

    @property
    def nfw_drop_group(self):
        return f"{self.prefix}-nfw-drop"

    @property
    def nacl_snapshot_name(self):
        return f"{self.prefix}-nacl"
