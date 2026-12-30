"""Short-lived presentation proof for a discoverable trusted iPhone."""

from __future__ import annotations

from typing import Final, Literal, TypeAlias

WINDOW_SECONDS: Final[float] = 8.0
DeviceState: TypeAlias = Literal[
    "idle", "checking", "ready", "unverified", "offline", "fault"
]


class WifiContinuity:
    """Never substitutes cached discovery for a usable device proof."""

    def __init__(self) -> None:
        self.udid: str | None = None
        self.state: DeviceState = "idle"
        self.deadline: float | None = None
        self.ready_route: int | None = None
        self.sample: tuple[int | None, float] | None = None
        self.misses: int = 0
        self.reset()

    def reset(self) -> None:
        self.udid = None
        self.state = "idle"
        self.deadline = None
        self.ready_route = None
        self.sample = None
        self.misses = 0

    def accepts(self, udid: str) -> bool:
        return self.udid is None or self.udid == udid

    def wired(self, udid: str) -> None:
        self.reset()
        self.udid = udid

    def expire(self, now: float) -> bool:
        if self.deadline is None or now < self.deadline:
            return False
        self.state, self.deadline = "unverified", None
        self.ready_route = None
        if self.sample and now - self.sample[1] >= WINDOW_SECONDS:
            self.sample = None
        return True

    def fresh(self, now: float) -> bool:
        return (
            self.state == "ready"
            and self.deadline is not None
            and now < self.deadline
        )

    def wireless(self, udid: str, route: int | None, now: float) -> bool:
        """A new route after any gap needs two current, consecutive observations."""
        if not self.accepts(udid):
            self.fail()
            return False
        self.expire(now)
        self.udid, self.misses = udid, 0
        if self.state == "ready" and self.ready_route != route:
            self.state, self.deadline = "checking", now + WINDOW_SECONDS
        same_recent_sample = (
            self.sample is not None
            and self.sample[0] == route
            and 0 <= now - self.sample[1] < WINDOW_SECONDS
        )
        if self.state in ("idle", "ready") or same_recent_sample:
            self.state, self.deadline = "ready", now + WINDOW_SECONDS
            self.ready_route, self.sample = route, None
            return True
        if self.state in ("fault", "offline"):
            self.state = "checking"
            self.deadline = now + WINDOW_SECONDS
        self.sample = (route, now)
        return False

    def missing(self, now: float) -> DeviceState:
        self.expire(now)
        self.sample = None
        self.misses += 1
        if self.state == "idle":
            self.state = "offline"
            self.ready_route = None
            return self.state
        if self.state == "fault":
            # A successful empty probe supersedes the earlier error. No current
            # wireless route is available to justify a continuity window.
            self.state = "offline"
        if self.state == "ready":
            self.state, self.deadline = "checking", now + WINDOW_SECONDS
        elif self.misses >= 2:
            self.state, self.deadline = "offline", None
        self.ready_route = None
        return self.state

    def fail(self) -> None:
        self.state, self.deadline = "fault", None
        self.ready_route, self.sample, self.misses = None, None, 0
