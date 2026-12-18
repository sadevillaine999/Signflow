from concurrent.futures import Future

from app.ui.device_status import WINDOW_SECONDS
from app.ui.main_window import NO_PHONE, WIFI_CHECKING, WIFI_HINT, WIFI_READY, WIFI_UNVERIFIED, WRONG_PHONE
from test_native_workflow import PHONE, ipa
from test_wifi_ui import SimulatedController, click


WIRELESS = {**PHONE, "ConnectionType": "Network", "MuxDeviceID": 23}


class Clock:
    def __init__(self):
        self.now = 20.0

    def __call__(self):
        return self.now


def observed(window, controller, clock, pump, phone, *, after=3.0):
    clock.now += after
    window.poll_timer.stop()
    controller.probe.return_value = phone
    before = controller.probe.call_count
    window._probe()
    pump(lambda: controller.probe.call_count > before and not window._probing)
    window.poll_timer.stop()
    return window.connection.accessibleName()


def connected(native, pump, tmp_path):
    clock = Clock()
    controller = SimulatedController(tmp_path / "profile")
    controller.wifi_enabled = True
    controller.probe.return_value = WIRELESS
    window = native(installer=controller, monitor_device=True, device_clock=clock)
    pump(lambda: window.phone == WIRELESS)
    window.select(ipa(tmp_path / "fixture.ipa"))
    pump(lambda: not window.busy and window.primary.isEnabled())
    window.poll_timer.stop()
    return window, controller, clock


def test_alternating_wireless_observations_do_not_rearm_or_move_badge(native, pump, tmp_path):
    window, controller, clock = connected(native, pump, tmp_path)
    assert window.connection.text() == WIFI_READY
    width = window.device_chip.width()
    states = []
    for value in (None, WIRELESS, None, WIRELESS, None, WIRELESS):
        states.append(observed(window, controller, clock, pump, value))
        assert window.phone is None and not window.primary.isEnabled()
        assert window.device_chip.property("ready") is False
        assert window.device_chip.width() == width
    assert states == [WIFI_CHECKING] * 3 + [WIFI_UNVERIFIED] * 3
    assert observed(window, controller, clock, pump, WIRELESS) == WIFI_READY
    assert window.phone == WIRELESS and window.primary.isEnabled()
    controller.plan.assert_not_called()

    # Real disappearance can be rendered as missing after two consecutive misses.
    assert observed(window, controller, clock, pump, None) == WIFI_CHECKING
    assert observed(window, controller, clock, pump, None) == NO_PHONE
    assert observed(window, controller, clock, pump, WIRELESS) == NO_PHONE
    assert not window.primary.isEnabled()
    assert observed(window, controller, clock, pump, WIRELESS) == WIFI_READY


def test_no_fresh_proof_for_direct_install_or_reinstall_until_new_observation(native, pump, tmp_path):
    window, controller, clock = connected(native, pump, tmp_path)
    clock.now += WINDOW_SECONDS + .05
    # Guard the action itself even if Qt has not delivered the expiry timer yet.
    assert window._install_phone() is None
    window.start_install()
    controller.plan.assert_not_called()
    window._expire_wifi()
    assert window.connection.accessibleName() == WIFI_UNVERIFIED and not window.primary.isEnabled()
    assert window.phone is None
    assert observed(window, controller, clock, pump, WIRELESS) == WIFI_UNVERIFIED
    assert observed(window, controller, clock, pump, WIRELESS) == WIFI_READY
    # Same UDID but a new mux endpoint is not another hit for the old route.
    replugged = {**WIRELESS, "MuxDeviceID": 84}
    assert observed(window, controller, clock, pump, replugged) == WIFI_CHECKING
    assert window.phone is None
    assert observed(window, controller, clock, pump, replugged) == WIFI_READY
    assert window.phone == replugged


def test_wrong_phone_and_old_generation_cannot_replace_the_target(native, pump, tmp_path):
    window, controller, clock = connected(native, pump, tmp_path)
    other = {**WIRELESS, "Udid": "another-synthetic-iphone"}
    assert observed(window, controller, clock, pump, other) == WRONG_PHONE
    assert window.phone is None and not window.primary.isEnabled()
    assert observed(window, controller, clock, pump, WIRELESS) == WRONG_PHONE
    assert observed(window, controller, clock, pump, WIRELESS) == WIFI_READY
    # A fresh confirmed USB for the same selected phone takes precedence immediately.
    assert observed(window, controller, clock, pump, None) == WIFI_CHECKING
    assert observed(window, controller, clock, pump, PHONE) == "iPhone подключён"
    assert window.phone == PHONE and window.primary.isEnabled()
    assert not window.wifi_deadline.isActive()

    old = window._probe_ticket = object()
    window._probing = True
    controller.probe.return_value = PHONE
    click(window.wifi_toggle)
    pump(lambda: window.phone == PHONE and not window._probing)
    assert not window.wifi_toggle.isChecked()
    completed = Future()
    completed.set_result(WIRELESS)
    window._probed(completed, old)
    assert window.phone == PHONE and window.connection.text() == "iPhone по USB"

    # A callback delivered after close is ignored and cannot rearm the timers.
    old = window._probe_ticket = object()
    window._probing = True
    window.close()
    pump(lambda: window._exit_ready)
    window._probed(completed, old)
    assert window.phone is None and not window.poll_timer.isActive() and not window.wifi_deadline.isActive()
    controller.plan.assert_not_called()


def test_setup_hint_is_three_short_lines_in_the_real_widget(native):
    window = native()
    lines = window.wifi_toggle.toolTip().splitlines()
    assert lines == WIFI_HINT.splitlines()
    assert len(lines) == 3 and max(map(len, lines)) <= 68
    assert "Доверять" in lines[0] and "Применить" in lines[1] and "одной сети" in lines[2]
    assert window.wifi_toggle.accessibleDescription() == " ".join(lines)


def test_inflight_wifi_check_keeps_badge_but_disables_install(native, pump, tmp_path):
    from threading import Event

    window, controller, clock = connected(native, pump, tmp_path)
    started, release = Event(), Event()

    def delayed():
        started.set()
        assert release.wait(5)
        return None

    controller.probe.side_effect = delayed
    window._probe()
    try:
        pump(started.is_set)
        assert window.connection.text() == WIFI_READY
        assert window.device_chip.property("ready") is True
        assert not window.primary.isEnabled()
        assert window._install_phone() is None
        window.start_install()
        controller.plan.assert_not_called()
    finally:
        release.set()
    pump(lambda: not window._probing)
    assert window.connection.accessibleName() == WIFI_CHECKING
    assert window.phone is None and not window.primary.isEnabled()


def test_long_wifi_install_displays_route_without_extending_device_trust(native, pump, tmp_path):
    from threading import Event

    window, controller, clock = connected(native, pump, tmp_path)
    release = Event()
    started = Event()

    def install(plan, password):
        started.set()
        release.wait(10)
        raise ValueError("Установка прервана")

    controller.execute.side_effect = install
    before = controller.probe.call_count
    click(window.primary)
    try:
        pump(started.is_set)
        clock.now += WINDOW_SECONDS + 1
        window._expire_wifi()
        assert window.phone is None and not window.primary.isEnabled()
        assert window.connection.text() == "Установка по Wi‑Fi"
        assert window.connection.accessibleName() == window.connection.text()
        assert not window.device_chip.property("ready")
        controller.probe.return_value = None
    finally:
        release.set()
    pump(lambda: not window.busy and controller.probe.call_count > before and not window._probing)
    assert window.connection.text() != "Установка по Wi‑Fi"
    assert not window.confirmed and not window.primary.isEnabled()
    controller.execute.assert_called_once()
