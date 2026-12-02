#!/usr/bin/env python3
"""Unofficial HMA VPN Linux CLI & shared API client (v5 / SurfEasy + Aladdin)."""

import argparse
import base64
import getpass
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Callable

# Ép IPv4 để tránh Python urllib bị treo 20s chờ IPv6 timeout trước khi fallback
_orig_getaddrinfo = socket.getaddrinfo


def _ipv4_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
    return _orig_getaddrinfo(host, port, socket.AF_INET, type, proto, flags)


socket.getaddrinfo = _ipv4_getaddrinfo

SE_BASE = "https://api.se-platform.com"
MY_ANDROID_BASE = "https://my-android.avast.com"

CLIENT_TYPE = "hma401"
CLIENT_API_KEY = "2A9315E737CAD190C87180EE77B5A6A9FBE67B6283E6101400A234EFD61A7FC4"
APP_PACKAGE = "com.hidemyass.hidemyassprovpn"
CLIENT_VERSION = "5.15.0"
SDK_VERSION = "android-6.0.15"
DIGEST_TOKEN = "FCjslKx88eSOgpXXQUsdg744e1THNtGT"

CONFIG_DIR = Path.home() / ".config" / "hma-cli"
SESSION_FILE = CONFIG_DIR / "session.json"
DEVICE_ID_FILE = CONFIG_DIR / "device_id"
DEFAULT_OVPN_DIR = CONFIG_DIR / "ovpn"


class HttpStatusError(RuntimeError):
    def __init__(self, code: int, url: str, body: str) -> None:
        super().__init__(f"HTTP {code} {url}: {body}")
        self.code = code
        self.url = url
        self.body = body


def http_json(method: str, url: str, headers: dict, body: dict | None = None) -> dict | list:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    for k, v in headers.items():
        if v is not None:
            req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw = resp.read().decode("utf-8")
            vaar_status = resp.headers.get("Vaar-Status")
            if vaar_status is not None and int(vaar_status) < 0:
                raise RuntimeError(f"Vaar error status {vaar_status} ({url}): {raw}")
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        err_body = e.read().decode("utf-8", errors="replace")
        raise HttpStatusError(e.code, url, err_body) from e


def get_public_ip(timeout: int = 5) -> str:
    """Fetch current public IPv4 address quickly."""
    for url in ("https://api.ipify.org", "https://ifconfig.me/ip"):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "curl/8.0"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                ip = resp.read().decode("utf-8").strip()
                if ip:
                    return ip
        except Exception:
            continue
    return "Không xác định"


def fetch_netmon_status(timeout: float = 1.5) -> dict | None:
    """Query local netmon HTTP API if available."""
    try:
        req = urllib.request.Request("http://127.0.0.1:666/api/status")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None


def _kernel_default_routes() -> list[tuple[str, str | None, int]]:
    """Return sorted list of (dev, gateway, metric) from `ip -4 route show default`."""
    try:
        out = subprocess.check_output(
            ["ip", "-4", "route", "show", "default"],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=3,
        )
    except Exception:
        return []
    routes: list[tuple[str, str | None, int]] = []
    for line in out.splitlines():
        m_dev = re.search(r"\bdev\s+(\S+)", line)
        if not m_dev:
            continue
        m_via = re.search(r"\bvia\s+(\S+)", line)
        m_met = re.search(r"\bmetric\s+(\d+)", line)
        routes.append((
            m_dev.group(1),
            m_via.group(1) if m_via else None,
            int(m_met.group(1)) if m_met else 0,
        ))
    routes.sort(key=lambda x: x[2])
    return routes


def _kernel_ipv4_addrs() -> dict[str, str]:
    """Return {dev: ipv4_address} without CIDR mask."""
    try:
        out = subprocess.check_output(
            ["ip", "-4", "-o", "addr", "show"],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=3,
        )
    except Exception:
        return {}
    addrs: dict[str, str] = {}
    for line in out.splitlines():
        m = re.match(r"\d+:\s+(\S+)\s+inet\s+([0-9.]+)/\d+", line)
        if m:
            addrs.setdefault(m.group(1), m.group(2))
    return addrs


def _iface_is_up(dev: str) -> bool:
    sys_dir = Path(f"/sys/class/net/{dev}")
    if not sys_dir.exists():
        return False
    try:
        state = (sys_dir / "operstate").read_text().strip().lower()
        if state == "down":
            return False
    except OSError:
        pass
    try:
        carrier = (sys_dir / "carrier").read_text().strip()
        if carrier == "0":
            return False
    except OSError:
        pass
    return True


EXTERNAL_LINK_SPECS = (
    ("wifi", "wlx", "Wi-Fi USB"),
    ("iphone", "enx", "iPhone 4G"),
)


def _classify_blocked_reason(dev: str | None, active_label: str | None = None, via_netmon: bool = False) -> str:
    prefix = "Netmon đang chọn " if via_netmon else "Đang ưu tiên "
    if not dev:
        return "Chưa có mạng Wi-Fi (wlx*) hoặc iPhone 4G (enx*) — tạm ngắt HMA để tránh mạng nội bộ/ZTNA."
    if dev == "ens37" or dev.startswith(("ens", "eth", "enp")):
        lbl = active_label or f"mạng chính/nội bộ ({dev})"
        return f"{prefix}{lbl} ({dev}) — tạm ngắt HMA để tránh VPN qua mạng nội bộ."
    if dev.startswith(("zt", "tailscale", "wt", "wg", "cscotun", "gpd", "utun")) or "warp" in dev.lower():
        return f"{prefix}ZTNA ({dev}) — tạm ngắt HMA để tránh chạy VPN chồng qua ZTNA."
    return f"{prefix}{active_label or dev} ({dev}) — HMA chỉ chạy qua Wi-Fi hoặc iPhone."


def check_network_policy() -> dict:
    """Allow HMA VPN ONLY over external Wi-Fi (wlx*) or iPhone (enx*), blocking internal/ZTNA links."""
    routes = _kernel_default_routes()
    addrs = _kernel_ipv4_addrs()
    nm = fetch_netmon_status()

    top_dev = routes[0][0] if routes else None

    nm_links: dict[str, dict] = {}
    nm_active_dev = None
    nm_active_label = None
    nm_location = None
    nm_ens37_isolated = None
    if nm:
        nm_links = {l.get("key"): l for l in nm.get("links", []) if l.get("key")}
        nm_active_dev = nm.get("active_dev")
        nm_active_label = nm.get("active_label")
        nm_location = (nm.get("location") or {}).get("current")
        iso = nm.get("isolation") or {}
        nm_ens37_isolated = "ens37" in (iso.get("isolated") or [])

    ext_candidates: dict[str, dict] = {}
    for link_key, sys_prefix, link_label in EXTERNAL_LINK_SPECS:
        devs = sorted(p.name for p in Path("/sys/class/net").glob(f"{sys_prefix}*") if _iface_is_up(p.name))
        nm_dev = (nm_links.get(link_key) or {}).get("dev")
        if nm_dev and nm_dev not in devs and _iface_is_up(nm_dev):
            devs.insert(0, nm_dev)
        for dev in devs:
            ip = addrs.get(dev)
            route_hit = next(((g, m) for d, g, m in routes if d == dev and g), None)
            if ip and route_hit:
                ext_candidates[dev] = {
                    "link_key": link_key,
                    "dev": dev,
                    "ip": ip,
                    "gw": route_hit[0],
                    "metric": route_hit[1],
                    "label": link_label,
                }

    def deny(reason: str) -> dict:
        return {
            "allowed": False,
            "link_key": None,
            "ext_dev": None,
            "ext_ip": None,
            "ext_gw": None,
            "ext_label": None,
            "active_dev": nm_active_dev or top_dev,
            "active_label": nm_active_label,
            "netmon_ok": nm is not None,
            "netmon_location": nm_location,
            "ens37_isolated": nm_ens37_isolated,
            "reason": reason,
        }

    if not ext_candidates:
        return deny(_classify_blocked_reason(nm_active_dev or top_dev, nm_active_label))

    if top_dev not in ext_candidates:
        return deny(_classify_blocked_reason(top_dev, nm_active_label if top_dev == nm_active_dev else None))

    selected = ext_candidates[top_dev]
    if nm is not None:
        if nm_active_dev and nm_active_dev != selected["dev"]:
            return deny(_classify_blocked_reason(nm_active_dev, nm_active_label, via_netmon=True))
        link_health = (nm_links.get(selected["link_key"]) or {}).get("health")
        if link_health in ("failing", "penalized"):
            return deny(f"Netmon báo {selected['label']} ({selected['dev']}) đang lỗi ({link_health}) — tạm ngắt HMA.")

    return {
        "allowed": True,
        "link_key": selected["link_key"],
        "ext_dev": selected["dev"],
        "ext_ip": selected["ip"],
        "ext_gw": selected["gw"],
        "ext_label": selected["label"],
        "active_dev": selected["dev"],
        "active_label": selected["label"],
        "netmon_ok": nm is not None,
        "netmon_location": nm_location,
        "ens37_isolated": nm_ens37_isolated,
        "reason": f"Mạng {selected['label']} ({selected['dev']} · {selected['ip']}) — hợp lệ để bật HMA.",
    }


def se_headers(auth: str | None = None) -> dict:
    h = {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "User-Agent": f"HMA/{CLIENT_VERSION} (Android)",
        "SE-Client-Type": CLIENT_TYPE,
        "SE-Client-API-Key": CLIENT_API_KEY,
        "SE-Operating-System-Type": "Android",
        "SE-Operating-System-Version": "14",
        "SE-Client-Version": CLIENT_VERSION,
        "SE-Client-Locale": "en",
        "SE-SDK-Version": SDK_VERSION,
        "X-Symc-Telemetry-Id": f"HMA/Android/{CLIENT_VERSION}_{uuid.uuid4()}",
    }
    if auth:
        h["Authorization"] = auth
    return h


def my_avast_headers(app_id: str, device_id: str, extra: dict | None = None) -> dict:
    raw = {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "Device-Id": device_id,
        "Device-Platform": "ANDROID",
        "App-Build-Version": "1",
        "App-Id": app_id,
        "App-IPM-Product": "49",
        "App-Product-Brand": "PRIVAX",
        "App-Product-Edition": "1",
        "App-Product-Mode": "PAID",
        "App-Package-Name": APP_PACKAGE,
        "App-Flavor": "default",
        "Client-Build-Version": CLIENT_VERSION,
    }
    if extra:
        raw.update(extra)
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Vaar-Version": "0",
    }
    for k, v in raw.items():
        headers[f"Vaar-Header-{k}"] = v
    return headers


def compute_digest(app_id: str, email: str, password: str) -> str:
    msg = f"{DIGEST_TOKEN}{app_id}{email}:{password}".encode("utf-8")
    return base64.b64encode(hashlib.sha256(msg).digest()).decode("ascii")


def load_session() -> dict:
    if not SESSION_FILE.exists():
        raise RuntimeError(f"Chưa đăng nhập. Hãy chạy `{sys.argv[0]} login` trước.")
    return json.loads(SESSION_FILE.read_text(encoding="utf-8"))


def save_session(session: dict) -> None:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    SESSION_FILE.write_text(json.dumps(session, indent=2), encoding="utf-8")
    os.chmod(SESSION_FILE, 0o600)


def get_or_create_device_id() -> str:
    """Return a persistent 80-hex-char device_id stored in CONFIG_DIR/device_id."""
    if DEVICE_ID_FILE.exists():
        existing = DEVICE_ID_FILE.read_text(encoding="utf-8").strip()
        if existing:
            return existing
    if SESSION_FILE.exists():
        try:
            sess_id = json.loads(SESSION_FILE.read_text(encoding="utf-8")).get("device_id", "").strip()
            if sess_id:
                CONFIG_DIR.mkdir(parents=True, exist_ok=True)
                DEVICE_ID_FILE.write_text(sess_id + "\n", encoding="utf-8")
                os.chmod(DEVICE_ID_FILE, 0o600)
                return sess_id
        except Exception:
            pass
    machine_id_path = Path("/etc/machine-id")
    if machine_id_path.exists():
        mid = machine_id_path.read_text(encoding="utf-8").strip()
        if mid:
            d1 = hashlib.sha256(f"hma-cli:device_id:1:{mid}".encode("utf-8")).hexdigest()
            d2 = hashlib.sha256(f"hma-cli:device_id:2:{mid}".encode("utf-8")).hexdigest()
            device_id = (d1 + d2)[:80]
        else:
            device_id = os.urandom(40).hex()
    else:
        device_id = os.urandom(40).hex()
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    DEVICE_ID_FILE.write_text(device_id + "\n", encoding="utf-8")
    os.chmod(DEVICE_ID_FILE, 0o600)
    return device_id


def fetch_geos() -> list[dict]:
    """Return normalized list of HMA locations (countries, cities, and P2P)."""
    resp = http_json("GET", f"{SE_BASE}/discovery/v12/geos", se_headers())
    data = resp.get("data", {})
    items: list[dict] = []
    for country in data.get("geos", []):
        c_name = country.get("country", "")
        c_code = country.get("country_code", "")
        c_key = country.get("location_key", "")
        items.append({
            "location_key": c_key,
            "country": c_name,
            "city": "",
            "country_code": c_code,
            "kind": "Country",
            "label": f"{c_name} ({c_code})",
        })
        for city in country.get("cities", []):
            city_name = city.get("city", "")
            city_key = city.get("location_key", "")
            items.append({
                "location_key": city_key,
                "country": c_name,
                "city": city_name,
                "country_code": c_code,
                "kind": "City",
                "label": f"{c_name} — {city_name}" if city_name else f"{c_name} ({city_key})",
            })
    for loc in data.get("p2p", {}).get("locations", []):
        lk = loc.get("location_key", "")
        ln = loc.get("location_name", "")
        cc = loc.get("country_code", "")
        items.append({
            "location_key": lk,
            "country": ln,
            "city": "",
            "country_code": cc,
            "kind": "P2P",
            "label": f"P2P — {ln}",
        })
    return items


def cmd_geos(args: argparse.Namespace) -> None:
    items = fetch_geos()
    query = (args.search or "").lower()
    count = 0
    for it in items:
        haystack = f"{it['location_key']} {it['country']} {it['city']} {it['country_code']} {it['kind']}".lower()
        if not query or query in haystack:
            indent = "" if it["kind"] == "Country" else "  "
            width = 10 if it["kind"] == "Country" else 18
            print(f"{indent}{it['location_key']:<{width}} | {it['label']}")
            count += 1
    print(f"\nTổng cộng khớp: {count} location(s).")


def associate_and_save(
    wallet_key: str,
    container_id: str,
    device_id: str,
    email: str | None = None,
    progress_cb: Callable[[str], None] | None = None,
) -> dict:
    def report(msg: str) -> None:
        if progress_cb:
            progress_cb(msg)
        else:
            print(msg, flush=True)

    aladdin_headers = {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "SE-Operating-System-Type": "android",
        "SE-Client-Version": CLIENT_VERSION,
        "SE-Client-Name": APP_PACKAGE,
        "SE-SDK-Version": SDK_VERSION,
        "SE-Operating-System-Version": "14",
        "SE-Client-Locale": "en",
        "SE-Client-Type": CLIENT_TYPE,
        "SE-Platform-ID": "android-arm-64",
    }
    payload = {
        "wallet_key": wallet_key,
        "container_id": container_id,
        "device_fingerprint": device_id,
        "client_package_name": APP_PACKAGE,
    }
    report("[3/4] Liên kết thiết bị (Aladdin)...")
    aladdin_resp = http_json(
        "POST",
        f"{SE_BASE}/aladdin/v1/authorization/associate-license",
        aladdin_headers,
        payload,
    )
    access_token = aladdin_resp["access_token"]
    refresh_token = aladdin_resp["refresh_token"]
    device_udid = aladdin_resp["device_udid"]

    report("[4/4] Lấy OpenVPN credentials & CA cert...")
    cred_resp = http_json(
        "PUT",
        f"{SE_BASE}/passage/v6/devices/{urllib.parse.quote(device_udid)}/credentials",
        se_headers(auth=f"Bearer {access_token}"),
        {},
    )
    creds = cred_resp.get("data", {}).get("credentials") or cred_resp.get("credentials") or {}
    session = {
        "email": email,
        "device_id": device_id,
        "wallet_key": wallet_key,
        "container_id": container_id,
        "device_udid": device_udid,
        "access_token": access_token,
        "refresh_token": refresh_token,
        "device_password": creds.get("device_password"),
        "openvpn_ca_certificate": creds.get("openvpn_ca_certificate"),
    }
    save_session(session)
    return session


def login_with_email(
    email: str,
    password: str,
    progress_cb: Callable[[str], None] | None = None,
) -> dict:
    def report(msg: str) -> None:
        if progress_cb:
            progress_cb(msg)
        else:
            print(msg, flush=True)

    device_id = get_or_create_device_id()
    app_id = str(uuid.uuid4())
    digest = compute_digest(app_id, email, password)
    login_body = {
        "email": email,
        "password": password,
        "requestedTicketTypes": ["DEVT"],
    }
    report("[1/4] Đăng nhập tài khoản HMA...")
    ticket_resp = http_json(
        "POST",
        f"{MY_ANDROID_BASE}/v1/command/login/email",
        my_avast_headers(app_id, device_id, {"Digest": digest}),
        login_body,
    )
    tickets = ticket_resp.get("tickets")
    auth_token = None
    if isinstance(tickets, dict):
        auth_token = tickets.get("DEVT") or next(iter(tickets.values()), None)
    elif isinstance(tickets, list):
        for t in tickets:
            if isinstance(t, dict) and (t.get("type") == "DEVT" or t.get("value")):
                auth_token = t.get("value")
                break
    if not auth_token:
        auth_token = ticket_resp.get("ticket") or ticket_resp.get("authToken")
    if not auth_token:
        raise RuntimeError("Sai email/mật khẩu hoặc tài khoản không lấy được Auth-Token.")

    report("[2/4] Lấy danh sách license...")
    licenses = http_json(
        "POST",
        f"{MY_ANDROID_BASE}/v1/query/get-all-user-licenses",
        my_avast_headers(app_id, device_id, {"Auth-Token": auth_token}),
        {},
    )
    if not isinstance(licenses, list) or not licenses:
        raise RuntimeError(f"Không tìm thấy license HMA nào trong tài khoản: {licenses}")

    chosen_wk = None
    chosen_cid = None
    for lic in licenses:
        wk = lic.get("walletKey") or (lic.get("walletKeys") or [None])[0]
        cid = lic.get("containerId") or lic.get("id")
        if wk and cid:
            chosen_wk, chosen_cid = wk, cid
            if str(lic.get("mode", "")).upper() in ("PAID", "PREAUTHTRIAL", "TRIAL") or str(lic.get("status", "")).lower() == "active":
                break
    if not chosen_wk or not chosen_cid:
        raise RuntimeError(f"Không thấy walletKey/containerId trong licenses: {licenses}")

    return associate_and_save(chosen_wk, chosen_cid, device_id, email=email, progress_cb=progress_cb)


def cmd_login(args: argparse.Namespace) -> None:
    if args.wallet_key and args.container_id:
        device_id = get_or_create_device_id()
        session = associate_and_save(args.wallet_key, args.container_id, device_id)
        print(f"Đăng nhập thành công (device_udid={session['device_udid']}).")
        return

    email = args.email or input("HMA Email: ").strip()
    password = args.password or getpass.getpass("HMA Password: ")
    session = login_with_email(email, password)
    print(f"Đăng nhập thành công! device_udid={session['device_udid']}")
    print(f"Đã lưu session tại {SESSION_FILE}")


def refresh_session() -> dict:
    session = load_session()
    basic_raw = f"nsv:{session['device_udid']}".encode("latin1")
    basic_auth = "Basic " + base64.b64encode(basic_raw).decode("ascii")
    resp = http_json(
        "POST",
        f"{SE_BASE}/elysium/v1/renew",
        se_headers(auth=basic_auth),
        {"grant_type": "refresh_token", "refresh_token": session["refresh_token"]},
    )
    data = resp.get("data", resp)
    session["access_token"] = data["access_token"]
    if "refresh_token" in data:
        session["refresh_token"] = data["refresh_token"]
    save_session(session)
    return session


def cmd_refresh(_: argparse.Namespace) -> None:
    refresh_session()
    print("Đã làm mới JWT token.")


def _jwt_is_expired(token: str, leeway_sec: int = 60) -> bool:
    """Return True if JWT access token is expired or within leeway_sec of expiry."""
    if not token or token.count(".") < 2:
        return False
    try:
        payload_b64 = token.split(".")[1]
        payload_b64 += "=" * (-len(payload_b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(payload_b64).decode("utf-8"))
        exp = payload.get("exp")
        return isinstance(exp, (int, float)) and time.time() >= float(exp) - leeway_sec
    except Exception:
        return False


def _discover_openvpn_servers(location_key: str) -> tuple[dict, list[dict]]:
    """Load session (auto-refreshing JWT if expired or on HTTP 401 / status 101) and query OpenVPN servers."""
    session = load_session()
    if _jwt_is_expired(session.get("access_token", "")) and session.get("refresh_token"):
        session = refresh_session()

    params = urllib.parse.urlencode({"location_key": location_key, "protocol": "openvpn"})
    url = f"{SE_BASE}/discovery/v9/discover?{params}"

    try:
        resp = http_json("GET", url, se_headers(auth=f"Bearer {session['access_token']}"))
        status_code = resp.get("status", {}).get("code", 0)
        if status_code == 101:
            session = refresh_session()
            resp = http_json("GET", url, se_headers(auth=f"Bearer {session['access_token']}"))
    except HttpStatusError as e:
        if e.code == 401 and session.get("refresh_token"):
            session = refresh_session()
            resp = http_json("GET", url, se_headers(auth=f"Bearer {session['access_token']}"))
        else:
            raise

    ips = resp.get("data", {}).get("ips", [])
    if not ips:
        raise RuntimeError(f"Không có server OpenVPN nào cho location '{location_key}': {resp}")
    return session, ips


def _write_ovpn_from_server(
    session: dict,
    location_key: str,
    server: dict,
    tcp: bool = False,
    port: int | None = None,
    out_dir: Path = DEFAULT_OVPN_DIR,
) -> dict:
    """Write auth credentials and .ovpn profile for one discovered server node."""
    ip = server["ip"]
    proto = "tcp" if tcp else "udp"
    ports = server.get("ports", []) if tcp else (server.get("udp_ports") or server.get("ports", []))
    chosen_port = port or (ports[0] if ports else (443 if tcp else 1194))

    ca_pem = session.get("openvpn_ca_certificate")
    if not ca_pem:
        raise RuntimeError("Session thiếu openvpn_ca_certificate; hãy đăng nhập lại.")

    out_dir.mkdir(parents=True, exist_ok=True)
    safe_loc = location_key.replace("/", "_")
    auth_file = out_dir / "hma-auth.txt"
    auth_file.write_text(f"{session['device_udid']}\n{session['device_password']}\n", encoding="utf-8")
    os.chmod(auth_file, 0o600)

    ovpn_file = out_dir / f"hma-{safe_loc}-{proto}.ovpn"
    ovpn_content = f"""client
dev tun
proto {proto}
remote {ip} {chosen_port}
resolv-retry 1
lport 0
persist-key
persist-tun
remote-cert-tls server
tls-client
cipher AES-256-GCM
data-ciphers AES-256-GCM:AES-256-CBC
pull-filter ignore "ifconfig-ipv6"
pull-filter ignore "route-ipv6"
reneg-sec 0
mssfix 1360
ping 10
ping-restart 15
hand-window 10
verb 3
auth-user-pass {auth_file.resolve()}
<ca>
{ca_pem.strip()}
</ca>
"""
    ovpn_file.write_text(ovpn_content, encoding="utf-8")
    os.chmod(ovpn_file, 0o600)
    return {
        "ovpn_file": ovpn_file.resolve(),
        "ip": ip,
        "port": chosen_port,
        "proto": proto,
        "geo": server.get("geo", {}),
        "timeout_ms": int((server.get("connect_parameters") or {}).get("timeout_ms") or 10000),
    }


def generate_ovpn(
    location_key: str,
    tcp: bool = False,
    port: int | None = None,
    out_dir: Path = DEFAULT_OVPN_DIR,
) -> dict:
    """Discover OpenVPN server for location_key and write .ovpn file."""
    session, ips = _discover_openvpn_servers(location_key)
    return _write_ovpn_from_server(session, location_key, ips[0], tcp=tcp, port=port, out_dir=out_dir)


def generate_ovpn_pair(
    location_key: str,
    out_dir: Path = DEFAULT_OVPN_DIR,
) -> dict:
    """Generate primary UDP and fallback TCP .ovpn profiles from one discover call."""
    session, ips = _discover_openvpn_servers(location_key)
    primary = _write_ovpn_from_server(session, location_key, ips[0], tcp=False, out_dir=out_dir)
    # Prefer secondary server node with TCP ports so fallback survives both UDP blocks and single-node outages.
    tcp_candidates = [s for s in (ips[1:] + ips[:1]) if s.get("ports")]
    fallback_server = tcp_candidates[0] if tcp_candidates else (ips[1] if len(ips) > 1 else ips[0])
    fallback = _write_ovpn_from_server(session, location_key, fallback_server, tcp=True, out_dir=out_dir)
    return {"primary": primary, "fallback": fallback}


def cmd_ovpn(args: argparse.Namespace) -> None:
    info = generate_ovpn(
        location_key=args.location,
        tcp=args.tcp,
        port=args.port,
        out_dir=Path(args.out_dir),
    )
    print(f"Đã tạo config OpenVPN: {info['ovpn_file']}")
    print(f"Server: {info['ip']}:{info['port']} ({info['proto']}) - {info['geo']}")
    print(f"Chạy kết nối bằng: sudo openvpn --config {info['ovpn_file']}")


def main() -> None:
    parser = argparse.ArgumentParser(description="HMA VPN unofficial Linux CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_geos = sub.add_parser("geos", help="Liệt kê danh sách server/quốc gia HMA")
    p_geos.add_argument("-s", "--search", help="Lọc theo tên nước/thành phố/location_key")
    p_geos.set_defaults(func=cmd_geos)

    p_login = sub.add_parser("login", help="Đăng nhập tài khoản HMA & lấy OpenVPN credentials")
    p_login.add_argument("--email", help="HMA email")
    p_login.add_argument("--password", help="HMA password")
    p_login.add_argument("--wallet-key", help="Wallet key (tuỳ chọn thay cho email/pass)")
    p_login.add_argument("--container-id", help="Container ID (tuỳ chọn thay cho email/pass)")
    p_login.set_defaults(func=cmd_login)

    p_refresh = sub.add_parser("refresh", help="Làm mới access token")
    p_refresh.set_defaults(func=cmd_refresh)

    p_ovpn = sub.add_parser("ovpn", help="Sinh file .ovpn cho một location_key")
    p_ovpn.add_argument("location", help="Mã location_key (ví dụ: SG, JP, US, VN...)")
    p_ovpn.add_argument("--tcp", action="store_true", help="Dùng TCP thay vì UDP")
    p_ovpn.add_argument("--port", type=int, help="Chỉ định port thủ công")
    p_ovpn.add_argument("-o", "--out-dir", default=str(DEFAULT_OVPN_DIR), help="Thư mục lưu file .ovpn")
    p_ovpn.set_defaults(func=cmd_ovpn)

    p_net = sub.add_parser("netcheck", help="Kiểm tra tương thích Netmon & chính sách Wi-Fi / iPhone")
    p_net.set_defaults(func=lambda _a: print(json.dumps(check_network_policy(), indent=2, ensure_ascii=False)))

    args = parser.parse_args()
    try:
        args.func(args)
    except Exception as e:
        print(f"Lỗi: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
