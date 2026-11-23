"""Check the libcrypt (ctypes) fallback used when Python has no `crypt` module (3.13+).
Run as root:  systemd-run --wait --pipe -p MemoryDenyWriteExecute=yes python3 crypt_fallback.py"""
import os
import sys

sys.modules["crypt"] = None          # behave like Python >= 3.13
sys.path.insert(0, "/opt/sshwatch")
os.environ.setdefault("SSHWATCH_CONFIG", "/etc/sshwatch/sshwatch.env")
import app  # noqa: E402

print("backend:", type(app._crypt).__name__)
h = app._crypt.crypt("Corr3ct-Horse", "$y$j9T$abcdefghijklmnopqrstu.$") if app._crypt else None
print("yescrypt works:", bool(h and h.startswith("$y$") and app._crypt.crypt("Corr3ct-Horse", h) == h))
app._login_hashes = lambda: [h]
print("real password redacted:", app.safe_password("Corr3ct-Horse") == app.REDACTED)
print("bot password kept:     ", app.safe_password("123456") == "123456")
