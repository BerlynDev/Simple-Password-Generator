"""
Copy passwords so Windows doesn't keep them.

Tk's clipboard puts plain text on the clipboard. On Windows 10/11 that
text also lands in the clipboard history (Win+V) and, if enabled, is
synced to the user's other devices. The GUI wipes the clipboard after 30
seconds, but those copies would stay.

Windows lets an app opt out by putting extra, registered formats on the
clipboard next to the text, as KeePass and other password managers do:

- "ExcludeClipboardContentFromMonitorProcessing": clipboard managers and
  monitors should ignore this content.
- "CanIncludeInClipboardHistory" = 0: not added to the Win+V history.
- "CanUploadToCloudClipboard" = 0: not synced to other devices.

Tk can't add formats, so this module calls the Win32 clipboard API with
ctypes. Elsewhere (or if Windows refuses) the functions return False and
the GUI falls back to Tk's clipboard.
"""

import ctypes
import sys
import time
from typing import Any

# Registered formats that keep the text out of history, sync and monitors,
# with the value each one gets (a DWORD; the first only needs to exist).
PRIVATE_FORMATS = {
    "ExcludeClipboardContentFromMonitorProcessing": 0,
    "CanIncludeInClipboardHistory": 0,
    "CanUploadToCloudClipboard": 0,
}

_CF_UNICODETEXT = 13
_GMEM_MOVEABLE = 0x0002

# Another app may hold the clipboard for a moment (e.g. a clipboard
# manager reading it). Retry briefly before giving up.
_OPEN_ATTEMPTS = 10
_OPEN_RETRY_SECONDS = 0.02


def available() -> bool:
    """True where this module can do its job (Windows)."""
    return sys.platform == "win32"


def copy_private(text: str) -> bool:
    """
    Put `text` on the clipboard, marked to stay out of the clipboard
    history, cloud sync and clipboard monitors.

    Returns False (clipboard untouched or only emptied) if it can't be
    done here, so the caller can fall back to a plain copy.
    """
    if not available():
        return False
    api = _Win32()
    if not api.open():
        return False
    try:
        if not api.user32.EmptyClipboard():
            return False
        data = (text + "\0").encode("utf-16-le")
        if not api.set_data(_CF_UNICODETEXT, data):
            return False
        for name, value in PRIVATE_FORMATS.items():
            fmt = api.user32.RegisterClipboardFormatW(name)
            if not fmt or not api.set_data(fmt, value.to_bytes(4, "little")):
                return False
        return True
    finally:
        api.user32.CloseClipboard()


def clear() -> bool:
    """Empty the clipboard. False if it can't be done here."""
    if not available():
        return False
    api = _Win32()
    if not api.open():
        return False
    try:
        return bool(api.user32.EmptyClipboard())
    finally:
        api.user32.CloseClipboard()


def read_text() -> str | None:
    """The clipboard's text, or None if it holds none (or not on Windows)."""
    data = _read(_CF_UNICODETEXT)
    if data is None:
        return None
    return data.decode("utf-16-le").split("\0", 1)[0]


def read_format(name: str) -> bytes | None:
    """
    The raw bytes of a registered clipboard format, or None if it isn't
    on the clipboard. For tests: checks copy_private() marked the text.
    """
    if not available():
        return None
    fmt = _Win32().user32.RegisterClipboardFormatW(name)
    return _read(fmt) if fmt else None


def _read(fmt: int) -> bytes | None:
    if not available():
        return None
    api = _Win32()
    if not api.open():
        return None
    try:
        handle = api.user32.GetClipboardData(fmt)
        if not handle:
            return None
        size = api.kernel32.GlobalSize(handle)
        pointer = api.kernel32.GlobalLock(handle)
        if not pointer:
            return None
        try:
            return ctypes.string_at(pointer, size)
        finally:
            api.kernel32.GlobalUnlock(handle)
    finally:
        api.user32.CloseClipboard()


class _Win32:
    """The few Win32 functions we need, with their C types declared."""

    # ctypes DLL handles: their functions are looked up at run time.
    user32: Any
    kernel32: Any

    def __init__(self) -> None:
        # mypy understands this check: the code below is only type-checked
        # (and only run) for Windows, where ctypes.windll exists.
        if sys.platform != "win32":
            raise OSError("the Win32 clipboard API is only on Windows")
        from ctypes import wintypes

        self.user32 = ctypes.windll.user32
        self.kernel32 = ctypes.windll.kernel32

        # Without these, ctypes assumes C ints and 64-bit handles and
        # pointers get cut to 32 bits.
        u, k = self.user32, self.kernel32
        u.OpenClipboard.argtypes = [wintypes.HWND]
        u.OpenClipboard.restype = wintypes.BOOL
        u.CloseClipboard.restype = wintypes.BOOL
        u.EmptyClipboard.restype = wintypes.BOOL
        u.RegisterClipboardFormatW.argtypes = [wintypes.LPCWSTR]
        u.RegisterClipboardFormatW.restype = wintypes.UINT
        u.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
        u.SetClipboardData.restype = wintypes.HANDLE
        u.GetClipboardData.argtypes = [wintypes.UINT]
        u.GetClipboardData.restype = wintypes.HANDLE
        k.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
        k.GlobalAlloc.restype = wintypes.HGLOBAL
        k.GlobalLock.argtypes = [wintypes.HGLOBAL]
        k.GlobalLock.restype = wintypes.LPVOID
        k.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
        k.GlobalUnlock.restype = wintypes.BOOL
        k.GlobalFree.argtypes = [wintypes.HGLOBAL]
        k.GlobalFree.restype = wintypes.HGLOBAL
        k.GlobalSize.argtypes = [wintypes.HGLOBAL]
        k.GlobalSize.restype = ctypes.c_size_t

    def open(self) -> bool:
        for _ in range(_OPEN_ATTEMPTS):
            if self.user32.OpenClipboard(None):
                return True
            time.sleep(_OPEN_RETRY_SECONDS)
        return False

    def set_data(self, fmt: int, data: bytes) -> bool:
        """Copy `data` into global memory and hand it to the clipboard."""
        handle = self.kernel32.GlobalAlloc(_GMEM_MOVEABLE, len(data))
        if not handle:
            return False
        pointer = self.kernel32.GlobalLock(handle)
        if not pointer:
            self.kernel32.GlobalFree(handle)
            return False
        ctypes.memmove(pointer, data, len(data))
        self.kernel32.GlobalUnlock(handle)
        if not self.user32.SetClipboardData(fmt, handle):
            self.kernel32.GlobalFree(handle)    # still ours: free it
            return False
        return True                             # the clipboard owns it now
