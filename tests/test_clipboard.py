"""
Tests for pwgen.clipboard: copying passwords so Windows doesn't keep them.

These use the real Windows clipboard (whatever you had copied is put
back afterwards). Elsewhere only the fallback behaviour is tested.
"""

import sys

import pytest

from pwgen import clipboard

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="Win32 clipboard API")


@windows_only
@pytest.mark.usefixtures("keep_clipboard")
@pytest.mark.parametrize("text", ["s3cret!", "contraseña 🔑 with spaces ", "a" * 5000])
def test_copy_private_puts_the_text(text: str):
    assert clipboard.copy_private(text)
    assert clipboard.read_text() == text


@windows_only
@pytest.mark.usefixtures("keep_clipboard")
def test_copy_private_keeps_it_out_of_history_and_sync():
    assert clipboard.copy_private("s3cret!")
    zero = (0).to_bytes(4, "little")
    for name in ("CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"):
        assert clipboard.read_format(name) == zero, name
    assert clipboard.read_format("ExcludeClipboardContentFromMonitorProcessing") is not None


@windows_only
@pytest.mark.usefixtures("keep_clipboard")
def test_clear_empties_the_clipboard():
    clipboard.copy_private("s3cret!")
    assert clipboard.clear()
    assert clipboard.read_text() is None
    assert clipboard.read_format("CanIncludeInClipboardHistory") is None


def test_elsewhere_it_reports_it_did_nothing(monkeypatch: pytest.MonkeyPatch):
    # The GUI then falls back to Tk's plain clipboard.
    monkeypatch.setattr(clipboard.sys, "platform", "linux")
    assert not clipboard.available()
    assert clipboard.copy_private("x") is False
    assert clipboard.clear() is False
    assert clipboard.read_text() is None
    assert clipboard.read_format("CanIncludeInClipboardHistory") is None
