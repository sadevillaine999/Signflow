"""Signflow paired Wi-Fi transport proof. All phone/Apple replies are local fixtures."""

from collections import deque
import json
from pathlib import Path
import subprocess
from unittest.mock import Mock
from zipfile import ZipFile

import pytest

from app.integrations import apple, usb
from app import installer as installer_module
from app.packages.ipa import Metadata


PHONE = "SYNTHETIC-ONE"
OTHER = "SYNTHETIC-TWO"
META = Metadata("Demo", "org.invalid.fixture", "2.1", "42")


def mux(udid, transport):
    return (71 if udid == PHONE else 81) + (1 if transport == "Network" else 0)


def route(udid, transport, device_id=None):
    return {"Udid": udid, "ConnectionType": transport,
            "MuxDeviceID": mux(udid, transport) if device_id is None else device_id}


def phone(udid, transport):
    return {**route(udid, transport), "ProductType": "iPhone00,0", "ProductVersion": "19.0"}


def reply_list(*rows):
    return {"event": "device_list", "devices": list(rows)}


def reply_phone(udid, transport):
    return {"event": "device", "phone": phone(udid, transport)}


def receipt(udid=PHONE, transport="Network"):
    return {"event": "installed", "confirmed": True, **route(udid, transport)}


@pytest.fixture
def subprocess_script(monkeypatch):
    cases = deque()
    calls = []
    monkeypatch.setattr(apple, "executable", lambda: Path("synthetic-ipa-account.exe"))
    monkeypatch.setattr(usb, "tool", Mock(side_effect=AssertionError("go-ios cannot select a transport")))
    monkeypatch.setattr(usb, "launch_apple", Mock(side_effect=AssertionError("no actual device launcher")))

    def simulate(argv, **kwargs):
        if not cases:
            raise AssertionError(f"unplanned subprocess: {argv}")
        expected, response, code = cases.popleft()
        assert argv[0].endswith("ipa-account.exe") and argv[1:] == ["--iphone-bridge"]
        payload = json.loads(kwargs["input"])
        assert payload == expected
        assert kwargs["capture_output"] and not kwargs["check"]
        assert kwargs["timeout"] > 0
        calls.append(payload)
        if callable(response):
            response = response()
        if isinstance(response, BaseException):
            raise response
        stdout = json.dumps(response).encode() if not isinstance(response, bytes) else response
        return subprocess.CompletedProcess(argv, code, stdout, b"")

    monkeypatch.setattr(usb.subprocess, "run", simulate)
    yield cases, calls
    assert not cases, f"fixture operations not reached: {cases}"
    usb.launch_apple.assert_not_called()
    usb.tool.assert_not_called()


def discover(cases, *rows, usb_only=False):
    query = {"action": "list", "usb_only": True} if usb_only else {"action": "list"}
    cases.append((query, reply_list(*rows), 0))


def describe(cases, udid=PHONE, transport="Network", response=None):
    cases.append(({"action": "describe", "udid": udid, "transport": transport,
                   "mux_device_id": mux(udid, transport)},
                  response if response is not None else reply_phone(udid, transport), 0))


def expected_install(path, udid=PHONE, transport="Network", meta=META):
    return {"action": "install_ipa", "path": str(path), "udid": udid, "transport": transport,
            "bundle_id": meta.bundle_id, "version": meta.version, "build": meta.build,
            "mux_device_id": mux(udid, transport)}


def test_default_usb_uses_exact_mux_and_ignores_network(subprocess_script):
    cases, _ = subprocess_script
    probe = usb.DeviceProbe()
    assert probe.wifi_enabled is False
    discover(cases, route(PHONE, "Network"), usb_only=True)
    assert probe() is None
    discover(cases, route(PHONE, "Network"), route(PHONE, "USB"), usb_only=True)
    describe(cases, transport="USB")
    assert probe() == phone(PHONE, "USB")


@pytest.mark.parametrize("wifi", [False, True])
@pytest.mark.parametrize("reason,exception,raw,code", [
    ("bridge", usb.BridgeUnavailable, {"event": "device_error", "reason": "bridge"}, 1),
    ("helper", usb.DeviceProbeError, FileNotFoundError("synthetic private path"), 0),
    ("probe_timeout", usb.DeviceProbeError, subprocess.TimeoutExpired("synthetic", 14), 0),
])
def test_probe_failure_is_not_an_empty_list_and_never_opens_apple(
    subprocess_script, wifi, reason, exception, raw, code,
):
    cases, _ = subprocess_script
    probe = usb.DeviceProbe()
    probe.set_wifi_enabled(wifi)
    query = {"action": "list"} if wifi else {"action": "list", "usb_only": True}
    cases.append((query, raw, code))
    with pytest.raises(exception) as raised:
        probe()
    assert raised.value.reason == reason
    assert str(raised.value) == usb.TRANSFER_ERRORS[reason]
    discover(cases, usb_only=not wifi)
    assert probe() is None


def test_off_with_dual_alias_uses_exact_cable_install(subprocess_script, tmp_path):
    cases, _ = subprocess_script
    source = local_ipa(tmp_path)
    discover(cases, route(PHONE, "Network"), route(PHONE, "USB"), usb_only=True)
    describe(cases, transport="USB")
    chosen = usb.device()
    cases.append((expected_install(source, transport="USB"), receipt(transport="USB"), 0))
    usb.install(PHONE, source, META, device_id=chosen["MuxDeviceID"])


def test_opt_in_picks_same_udid_usb_alias_then_wifi_without_switching_phone(subprocess_script):
    cases, calls = subprocess_script
    probe = usb.DeviceProbe()
    probe.set_wifi_enabled(True)
    discover(cases, route(PHONE, "Network"), route(PHONE, "USB"))
    describe(cases, transport="USB")
    assert probe() == phone(PHONE, "USB")
    discover(cases, route(PHONE, "Network"), route(OTHER, "USB"))
    describe(cases)
    assert probe() == phone(PHONE, "Network")
    discover(cases, route(OTHER, "USB"), route(OTHER, "Network"))
    assert probe() is None
    assert not any(isinstance(c, dict) and c.get("udid") == OTHER for c in calls)
    with pytest.raises(ValueError):
        probe.pin_plan(OTHER, "Network")


def test_two_distinct_devices_refuse_selection_without_reading_pair(subprocess_script):
    cases, calls = subprocess_script
    probe = usb.DeviceProbe()
    probe.set_wifi_enabled(True)
    discover(cases, route(PHONE, "Network"), route(OTHER, "USB"))
    with pytest.raises(ValueError, match="несколько"):
        probe()
    assert calls == [{"action": "list"}]


@pytest.mark.parametrize("reason", ["bridge", "untrusted", "disconnected", "not_encrypted"])
def test_wifi_errors_are_honest_no_fallback_or_launcher(subprocess_script, reason):
    cases, _ = subprocess_script
    probe = usb.DeviceProbe()
    probe.set_wifi_enabled(True)
    discover(cases, route(PHONE, "Network"))
    cases.append(({"action": "describe", "udid": PHONE, "transport": "Network",
                   "mux_device_id": mux(PHONE, "Network")},
                  {"event": "device_error", "reason": reason, "secrets": "ignored fixture"}, 1))
    with pytest.raises(ValueError) as raised:
        probe()
    assert str(raised.value) == usb.TRANSFER_ERRORS[reason]


@pytest.mark.parametrize("bad_phone", [phone(OTHER, "Network"), phone(PHONE, "USB"), {"Udid": PHONE}])
def test_probe_rejects_mismatched_target_or_transport(subprocess_script, bad_phone):
    cases, _ = subprocess_script
    discover(cases, route(PHONE, "Network"))
    describe(cases, response={"event": "device", "phone": bad_phone})
    with pytest.raises(ValueError, match="не соответствует"):
        usb.routed_phone()


def test_disabled_mid_probe_discards_late_network_result(subprocess_script):
    cases, _ = subprocess_script
    probe = usb.DeviceProbe()
    probe.set_wifi_enabled(True)
    discover(cases, route(PHONE, "Network"))

    def disable_while_awaiting():
        probe.set_wifi_enabled(False)
        return reply_phone(PHONE, "Network")

    describe(cases, response=disable_while_awaiting)
    assert probe() is None and not probe.wifi_enabled
    discover(cases, route(PHONE, "Network"), usb_only=True)
    assert probe() is None


def local_ipa(tmp_path):
    path = tmp_path / "synthetic.ipa"
    with ZipFile(path, "w") as archive:
        archive.writestr("Payload/Demo.app/Info.plist", b"SYNTHETIC")
    return path


@pytest.mark.parametrize("result,code,success", [
    (receipt(), 0, True),
    (receipt(OTHER), 0, False),
    (receipt(transport="USB"), 0, False),
    ({**receipt(), "MuxDeviceID": 401}, 0, False),
    ({"event": "installed", "Udid": PHONE, "ConnectionType": "Network"}, 0, False),
    ({"event": "device_error", "reason": "disconnected"}, 1, False),
    ({"event": "device_error", "reason": "unconfirmed"}, 1, False),
    ({"event": "device_error", "reason": "not_encrypted"}, 1, False),
    (subprocess.TimeoutExpired("synthetic-ipa-account.exe", 1800), 0, False),
])
def test_local_install_requires_exact_same_route_device_inventory_before_history(
    subprocess_script, monkeypatch, tmp_path, result, code, success,
):
    cases, _ = subprocess_script
    installer = installer_module.Installer(tmp_path)
    installer.set_wifi_enabled(True)
    source = local_ipa(tmp_path)
    monkeypatch.setattr(installer_module, "prepare", lambda *args: (5, META, source, None))
    record = Mock()
    monkeypatch.setattr(installer_module.history, "record", record)
    monkeypatch.setattr(installer_module.history, "expiration", lambda _: "synthetic-expiry")
    discover(cases, route(PHONE, "Network"))
    describe(cases)
    plan = installer.plan(source, installer.probe())
    assert plan.udid == PHONE and plan.transport == "Network" and plan.mux_device_id == mux(PHONE, "Network")
    cases.append((expected_install(source), result, code))
    if success:
        assert installer.execute(plan).meta == META
        record.assert_called_once_with(None, 5, PHONE, None, "synthetic-expiry")
    else:
        with pytest.raises(ValueError):
            installer.execute(plan)
        record.assert_not_called()


def test_plan_disallows_network_without_opt_in_and_when_toggle_changed(monkeypatch, tmp_path):
    installer = installer_module.Installer(tmp_path)
    source = local_ipa(tmp_path)
    prepare = Mock(return_value=(5, META, source, None))
    monkeypatch.setattr(installer_module, "prepare", prepare)
    with pytest.raises(ValueError, match="Сначала разрешите"):
        installer.plan(source, phone(PHONE, "Network"))
    prepare.assert_not_called()
    installer.set_wifi_enabled(True)
    plan = installer.plan(source, phone(PHONE, "Network"))
    installer.set_wifi_enabled(False)
    installer.set_wifi_enabled(True)
    with pytest.raises(ValueError, match="Подключение изменилось"):
        installer.execute(plan)


@pytest.mark.parametrize("confirmed", [True, False])
def test_apple_managed_install_pins_team_bundle_and_only_records_verified_success(
    subprocess_script, monkeypatch, tmp_path, confirmed,
):
    # No Session constructor, login, vault, process I/O, or real Apple profile.
    cases, _ = subprocess_script
    installer = installer_module.Installer(tmp_path)
    installer.set_wifi_enabled(True)
    session = apple.Session.__new__(apple.Session)
    session.team = "synthetic-team"
    installer.session = session
    source = local_ipa(tmp_path)
    monkeypatch.setattr(installer_module.history, "archive", lambda *args: (13, source, META))
    monkeypatch.setattr(apple, "read_ipa", lambda _: META)
    monkeypatch.setattr(apple, "unpack", lambda path, folder, **kw: folder / "Demo.app")
    monkeypatch.setattr(apple, "expiration", lambda _: "synthetic-expiry")
    monkeypatch.setattr(usb, "confirm", Mock(side_effect=AssertionError("legacy Go confirm cannot check Wi-Fi")))
    record = Mock()
    monkeypatch.setattr(installer_module.history, "record", record)
    discover(cases, route(PHONE, "Network"))
    describe(cases)
    plan = installer.plan(source, installer.probe())
    exchange = Mock(return_value=receipt() if confirmed else receipt(OTHER))
    session.exchange = exchange
    describe(cases)
    if confirmed:
        assert installer.execute(plan).meta == META
        record.assert_called_once_with(None, 13, PHONE, "synthetic-team", "synthetic-expiry")
    else:
        with pytest.raises(ValueError):
            installer.execute(plan)
        record.assert_not_called()
    request, wait = exchange.call_args.args
    assert request == {"action": "install", "path": request["path"], "udid": PHONE,
                       "transport": "Network", "bundle_id": "org.invalid.fixture.synthetic-team",
                       "version": "2.1", "build": "42", "mux_device_id": mux(PHONE, "Network")}
    assert wait == 1800
    usb.confirm.assert_not_called()


@pytest.mark.parametrize("phase", ["transfer", "inventory"])
def test_wired_only_late_cable_loss_never_mutates_or_verifies_over_same_phone_wifi(
    subprocess_script, monkeypatch, tmp_path, phase,
):
    cases, calls = subprocess_script
    installer = installer_module.Installer(tmp_path)
    source = local_ipa(tmp_path)
    monkeypatch.setattr(installer_module, "prepare", lambda *args: (5, META, source, None))
    record = Mock()
    monkeypatch.setattr(installer_module.history, "record", record)
    discover(cases, route(PHONE, "USB"), route(PHONE, "Network"), usb_only=True)
    describe(cases, transport="USB")
    plan = installer.plan(source, installer.probe())
    assert not installer.wifi_enabled and plan.transport is None and plan.mux_device_id == mux(PHONE, "USB")
    cases.append((expected_install(source, transport="USB"),
                  {"event": "device_error", "reason": "disconnected" if phase == "transfer" else "unconfirmed"}, 1))
    with pytest.raises(ValueError, match="не подтвер"):
        installer.execute(plan)
    record.assert_not_called()
    assert [call.get("transport") for call in calls if "transport" in call] == ["USB", "USB"]


def test_usb_replug_same_udid_different_mux_id_during_selection_is_rejected(subprocess_script):
    cases, _ = subprocess_script
    discover(cases, route(PHONE, "USB"), usb_only=True)
    describe(cases, transport="USB", response={"event":"device",
        "phone":{**phone(PHONE, "USB"), "MuxDeviceID": 600}})
    with pytest.raises(ValueError, match="не соответствует"):
        usb.device()
