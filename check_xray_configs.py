"""
check_xray_configs.py — اعتبارسنجی خروجی create_xray_config با `xray run -test`
=============================================================================
برای هر پروتکل یک لینک نمونه می‌سازد، کانفیگ Xray را تولید می‌کند و آن را به
باینری Xray می‌دهد. اگر Xray نصب/دانلود نشده باشد، از XRAY_PATH یا ./xray
(یا ./xray.exe در ویندوز) استفاده می‌شود.

دانلود Xray (باینری در ریپو کامیت نمی‌شود):
    https://github.com/XTLS/Xray-core/releases  →  Xray-<os>-<arch>.zip
    XRAY_PATH=/path/to/xray python check_xray_configs.py

اجرا:
    python check_xray_configs.py
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

from config import XRAY_PATH, create_xray_config

# کنسول ویندوز ممکن است cp1252 باشد؛ نمادهای وضعیت نباید اسکریپت را بشکنند.
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

# کدک واقعی x25519 از خودِ Xray گرفته می‌شود تا publicKey معتبر باشد.
PLACEHOLDER_PBK = "mMpRuBesZsdZlSyTIBcIv86jsJKX5ogad_TSmHuUPWo"

SAMPLE_LINKS = {
    "vless-reality": (
        "vless://11111111-2222-3333-4444-555555555555@example.com:443"
        "?type=tcp&security=reality&pbk={pbk}&fp=chrome&sni=www.example.com"
        "&sid=ab12&spx=%2F&flow=xtls-rprx-vision#sample"
    ),
    "vless-ws": (
        "vless://11111111-2222-3333-4444-555555555555@example.com:443"
        "?type=ws&security=tls&host=cdn.example.com&path=%2Fws&sni=cdn.example.com#sample"
    ),
    "vless-grpc": (
        "vless://11111111-2222-3333-4444-555555555555@example.com:443"
        "?type=grpc&security=tls&serviceName=svc&sni=example.com#sample"
    ),
    "vless-xhttp": (
        "vless://11111111-2222-3333-4444-555555555555@example.com:443"
        "?type=xhttp&security=tls&path=%2Fx&host=example.com&mode=auto&sni=example.com#sample"
    ),
    "vmess-ws": None,  # در main پایین ساخته می‌شود
    "trojan": "trojan://password123@example.com:443?type=tcp&security=tls&sni=example.com#sample",
    "shadowsocks": None,  # در main پایین ساخته می‌شود
    "hysteria2": (
        "hysteria2://password123@example.com:443"
        "?sni=example.com&obfs=salamander&obfs-password=obfspass#sample"
    ),
}


def _vmess_link() -> str:
    import base64

    payload = {
        "v": "2",
        "ps": "sample",
        "add": "example.com",
        "port": "443",
        "id": "11111111-2222-3333-4444-555555555555",
        "aid": "0",
        "net": "ws",
        "type": "none",
        "host": "example.com",
        "path": "/ws",
        "tls": "tls",
        "sni": "example.com",
    }
    return "vmess://" + base64.b64encode(json.dumps(payload).encode()).decode()


def _ss_link() -> str:
    import base64

    userinfo = base64.urlsafe_b64encode(b"aes-256-gcm:password123").decode().rstrip("=")
    return f"ss://{userinfo}@example.com:8388#sample"


def xray_binary() -> str | None:
    for candidate in (os.environ.get("XRAY_PATH"), XRAY_PATH, shutil.which("xray")):
        if candidate and os.path.isfile(candidate):
            return candidate
    return None


def main() -> int:
    binary = xray_binary()
    if not binary:
        print(
            "❌ باینری Xray پیدا نشد. آن را از "
            "https://github.com/XTLS/Xray-core/releases دانلود کن و "
            "XRAY_PATH را ست کن (باینری نباید کامیت شود)."
        )
        return 2

    links = dict(SAMPLE_LINKS)
    links["vmess-ws"] = _vmess_link()
    links["shadowsocks"] = _ss_link()
    links = {
        name: (uri.format(pbk=PLACEHOLDER_PBK) if uri else uri)
        for name, uri in links.items()
    }

    failures = []
    with tempfile.TemporaryDirectory() as tmp:
        for name, uri in links.items():
            config = create_xray_config(uri, 27080)
            if config is None:
                # برای hysteria2 این رفتار درست است: هیچ کانفیگ شکسته‌ای منتشر نمی‌شود.
                print(f"⚠️  {name:<14} create_xray_config → None (پروتکل پشتیبانی نمی‌شود)")
                if name in ("vless-reality", "vless-ws", "vless-grpc",
                            "vless-xhttp", "vmess-ws", "trojan", "shadowsocks"):
                    failures.append(f"{name}: parser returned None")
                continue

            path = os.path.join(tmp, f"cfg_{name}.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(config, fh)

            proc = subprocess.run(
                [binary, "run", "-test", "-c", path],
                capture_output=True,
                text=True,
            )
            if proc.returncode == 0:
                print(f"✅ {name:<14} xray run -test OK")
            else:
                detail = [ln for ln in (proc.stderr or proc.stdout).splitlines() if "Failed" in ln]
                print(f"❌ {name:<14} {detail[-1] if detail else 'xray -test failed'}")
                failures.append(f"{name}: xray run -test failed")

    if failures:
        print("\nنتیجه: %d مورد ناموفق" % len(failures))
        for item in failures:
            print("  -", item)
        return 1

    print("\nنتیجه: همه‌ی کانفیگ‌های تولیدشده معتبر هستند.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
