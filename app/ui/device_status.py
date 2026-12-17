"""Short-lived presentation proof for a discoverable trusted iPhone."""

WINDOW_SECONDS = 8.0


class WifiContinuity:
    """Never substitutes cached discovery for a usable device proof."""

    def __init__(self):
        self.reset()

    def reset(self):
        self.udid = None
        self.state = "idle"
        self.deadline = None
        self.ready_route = None
        self.sample = None
        self.misses = 0

    def accepts(self, udid):
        return self.udid is None or self.udid == udid

    def wired(self, udid):
        self.reset()
        self.udid = udid

    def expire(self, now):
        if self.deadline is None or now < self.deadline:
            return False
        self.state, self.deadline = "unverified", None
        self.ready_route = None
        if self.sample and now - self.sample[1] >= WINDOW_SECONDS:
            self.sample = None
        return True

    def fresh(self, now):
        return self.state == "ready" and self.deadline is not None and now < self.deadline

    def wireless(self, udid, route, now):
        """A new route after any gap needs two current, consecutive observations."""
        if not self.accepts(udid):
            self.fail()
            return False
        self.expire(now)
        self.udid, self.misses = udid, 0
        if self.state == "ready" and self.ready_route != route:
            self.state, self.deadline = "checking", now + WINDOW_SECONDS
        same_recent_sample = (
            self.sample is not None and self.sample[0] == route
            and 0 <= now - self.sample[1] < WINDOW_SECONDS
        )
        if self.state in ("idle", "ready") or same_recent_sample:
            self.state, self.deadline = "ready", now + WINDOW_SECONDS
            self.ready_route, self.sample = route, None
            return True
        self.sample = (route, now)
        return False

    def missing(self, now):
        self.expire(now)
        self.sample = None
        self.misses += 1
        if self.state == "idle":
            return "offline"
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

    def fail(self):
        self.state, self.deadline = "fault", None
        self.ready_route, self.sample, self.misses = None, None, 0
