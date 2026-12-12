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


@windows_only
@pytest.mark.usefixtures("keep_clipboard")
@pytest.mark.parametrize("failing_call", [1, 2, 3, 4])   # 3 opt-out formats, then the text
def test_a_failed_copy_leaves_nothing_behind(
    monkeypatch: pytest.MonkeyPatch, failing_call: int,
):
    # Whatever step Windows refuses, no text is left on the clipboard
    # without its opt-out formats (it would go straight into Win+V).
    clipboard.copy_private("what was there")
    real_set_data = clipboard._Win32.set_data
    calls = 0

    def flaky_set_data(self: clipboard._Win32, fmt: int, data: bytes) -> bool:
        nonlocal calls
        calls += 1
        return False if calls == failing_call else real_set_data(self, fmt, data)

    monkeypatch.setattr(clipboard._Win32, "set_data", flaky_set_data)
    assert clipboard.copy_private("s3cret!") is False
    assert clipboard.read_text() is None
    for name in clipboard.PRIVATE_FORMATS:
        assert clipboard.read_format(name) is None, name


@windows_only
@pytest.mark.usefixtures("keep_clipboard")
def test_a_clipboard_held_by_another_app_is_left_alone(monkeypatch: pytest.MonkeyPatch):
    clipboard.copy_private("what was there")
    monkeypatch.setattr(clipboard._Win32, "open", lambda self: False)
    assert clipboard.copy_private("s3cret!") is False
    monkeypatch.undo()
    assert clipboard.read_text() == "what was there"


def test_elsewhere_it_reports_it_did_nothing(monkeypatch: pytest.MonkeyPatch):
    # The GUI then falls back to Tk's plain clipboard.
    monkeypatch.setattr(clipboard.sys, "platform", "linux")
    assert not clipboard.available()
    assert clipboard.copy_private("x") is False
    assert clipboard.clear() is False
    assert clipboard.read_text() is None
    assert clipboard.read_format("CanIncludeInClipboardHistory") is None
