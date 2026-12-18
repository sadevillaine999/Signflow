from unittest.mock import Mock

import pytest

from app import installer as installer_module


@pytest.mark.parametrize("error", [ValueError("temporary timeout"), OSError("pipe unavailable")])
def test_failed_restore_preserves_saved_session_and_explicit_logout_forgets(
    tmp_path, monkeypatch, error
):
    installer = installer_module.Installer(tmp_path)
    original = b"synthetic-dpapi-placeholder"
    installer.auth_file.write_bytes(original)
    monkeypatch.setattr(installer_module.vault, "load", lambda _path: {
        "email": "account@example.invalid", "team": "SYNTHETIC", "resume": {}
    })
    helper = Mock()
    helper.exchange.side_effect = error
    monkeypatch.setattr(installer_module, "Session", lambda: helper)

    assert installer.resume_login().kind == "failed"
    assert installer.session is None
    helper.close.assert_called_once()
    assert installer.auth_file.read_bytes() == original

    installer.logout(forget=True)
    assert not installer.auth_file.exists()
