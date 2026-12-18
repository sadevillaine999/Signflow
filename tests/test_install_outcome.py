"""Install result stage is synthetic; installer and temporary history are real."""

import json
import plistlib
import subprocess
from queue import Empty, Queue
from unittest.mock import Mock
from zipfile import ZipFile

import pytest

from app.integrations import apple, usb
from app import installer as installer_module
from test_wifi_transport import (
    META, PHONE, describe, discover, expected_install, mux, receipt, route,
    subprocess_script,
)


@pytest.mark.parametrize("account", [False, True])
@pytest.mark.parametrize("transport", ["USB", "Network"])
@pytest.mark.parametrize("result", [
    "preflight", "inventory", "timeout", "malformed", "wrong_mux", "verified",
])
def test_install_phase_preserves_route_and_never_retries_or_guesses_history(
    subprocess_script, monkeypatch, tmp_path, account, transport, result,
):
    cases, calls = subprocess_script
    source = tmp_path / "example.ipa"
    with ZipFile(source, "w") as archive:
        archive.writestr("Payload/Example.app/Info.plist", plistlib.dumps({
            "CFBundleName": META.name,
            "CFBundleExecutable": "Example",
            "CFBundleIdentifier": META.bundle_id,
            "CFBundleVersion": META.build,
            "CFBundleShortVersionString": META.version,
        }))
        archive.writestr("Payload/Example.app/_CodeSignature/CodeResources", b"fixture")
        archive.writestr("Payload/Example.app/Example", b"fixture")
    service = installer_module.Installer(tmp_path / "catalog")
    service.set_wifi_enabled(transport == "Network")
    service.open()
    discover(cases, route(PHONE, transport), usb_only=transport == "USB")
    describe(cases, transport=transport)
    writes = []
    code = 0
    reply = receipt(transport=transport)
    if result in ("preflight", "inventory"):
        reply = {
            "event": "install_failed" if account else "device_error",
            "install_state": "not_dispatched" if result == "preflight" else "possibly_dispatched",
            "reason": "disconnected" if result == "preflight" else "unconfirmed",
        }
        code = 1
    elif result == "wrong_mux":
        reply["MuxDeviceID"] = 909
    elif result == "timeout":
        reply = subprocess.TimeoutExpired("synthetic", 1800)
    elif result == "malformed":
        reply = b"{" if not account else [42]

    try:
        if account:
            session = apple.Session.__new__(apple.Session)
            session.team = "SYNTHETIC"
            session.process = Mock()
            session.events = Queue()
            service.session = session
            if result == "timeout":
                def timeout_get(*, timeout):
                    assert timeout == 1800
                    raise Empty
                # Skip the sleep, not the real Session.exchange timeout handler.
                monkeypatch.setattr(session.events, "get", timeout_get)

            def write(raw):
                request = json.loads(raw)
                assert request == {
                    "action": "install", "path": request["path"],
                    "udid": PHONE, "transport": transport,
                    "bundle_id": f"{META.bundle_id}.SYNTHETIC", "version": META.version,
                    "build": META.build, "mux_device_id": mux(PHONE, transport),
                }
                writes.append(request)
                if result != "timeout":
                    session.events.put(reply)

            session.process.stdin.write.side_effect = write
        plan = service.plan(source, service.probe())
        if account:
            describe(cases, transport=transport)
        else:
            cases.append((expected_install(plan.path, transport=transport), reply, code))

        if result == "verified":
            assert service.execute(plan).meta == META
            assert len(service.entries()) == 1
        elif result == "preflight":
            with pytest.raises(ValueError) as failure:
                service.execute(plan)
            assert not isinstance(failure.value, usb.InstallOutcomeUnknown)
            assert str(failure.value) == (
                usb.TRANSFER_ERRORS["disconnected"] + " " + usb.INSTALL_NOT_DISPATCHED
            )
            assert service.entries() == []
        else:
            with pytest.raises(usb.InstallOutcomeUnknown, match="уже может быть"):
                service.execute(plan)
            assert service.entries() == []

        assert len(writes) + sum(call["action"] == "install_ipa" for call in calls) == 1
        assert not any(call["action"] == "confirm" for call in calls)
    finally:
        service.close()
