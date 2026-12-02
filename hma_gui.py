#!/usr/bin/env python3
"""GTK 3 Desktop GUI for HMA VPN on Linux (reuses hma_vpn.py + hma_vpn_daemon.py)."""

import json
import os
import socket
import subprocess
import sys
import threading
import time
import traceback
from pathlib import Path

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
gi.require_version("GdkPixbuf", "2.0")
from gi.repository import Gdk, GdkPixbuf, GLib, Gtk  # noqa: E402

APP_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(APP_DIR))

import hma_vpn  # noqa: E402

DAEMON_SCRIPT = APP_DIR / "hma_vpn_daemon.py"
ICON_PATH = APP_DIR / "hma-logo.png"
RUNTIME_DIR = Path(os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}")
SOCK_PATH = RUNTIME_DIR / "hma-vpn.sock"
LOG_FILE = hma_vpn.CONFIG_DIR / "openvpn-gui.log"
STATE_FILE = hma_vpn.CONFIG_DIR / "gui-state.json"

QUICK_LOCATIONS = [
    ("VN", "🇻🇳 Việt Nam"),
    ("SG", "🇸🇬 Singapore"),
    ("IN", "🇮🇳 India"),
    ("JP", "🇯🇵 Japan"),
    ("US", "🇺🇸 USA"),
    ("GB", "🇬🇧 UK"),
]

CSS = b"""
.status-card {
    background-color: alpha(@theme_fg_color, 0.045);
    border: 1px solid alpha(@theme_fg_color, 0.14);
    border-radius: 12px;
    padding: 14px;
}
.status-card-connected {
    background-color: alpha(#26a269, 0.09);
    border: 1px solid alpha(#26a269, 0.45);
}
.status-card-connecting {
    background-color: alpha(#f5a623, 0.09);
    border: 1px solid alpha(#f5a623, 0.45);
}
.status-card-error {
    background-color: alpha(#e01b24, 0.08);
    border: 1px solid alpha(#e01b24, 0.45);
}
.pill-badge {
    border-radius: 999px;
    padding: 3px 10px;
    font-size: 9pt;
    font-weight: bold;
}
.badge-connected {
    background-color: alpha(#26a269, 0.20);
    color: #26a269;
}
.badge-connecting {
    background-color: alpha(#f5a623, 0.22);
    color: #d98200;
}
.badge-disconnected {
    background-color: alpha(@theme_fg_color, 0.10);
    color: alpha(@theme_fg_color, 0.72);
}
.badge-error {
    background-color: alpha(#e01b24, 0.18);
    color: #e01b24;
}
.policy-ok {
    background-color: alpha(#26a269, 0.12);
    color: #26a269;
    border-radius: 8px;
    padding: 6px 10px;
    font-size: 9pt;
    font-weight: 600;
}
.policy-blocked {
    background-color: alpha(#e01b24, 0.12);
    color: #e01b24;
    border-radius: 8px;
    padding: 6px 10px;
    font-size: 9pt;
    font-weight: 600;
}
.ip-pill {
    background-color: alpha(@theme_fg_color, 0.07);
    border-radius: 8px;
    padding: 4px 10px;
    font-family: monospace;
    font-size: 9.5pt;
}
.location-title {
    font-size: 13pt;
    font-weight: bold;
}
.hma-btn-primary {
    background-image: none;
    background-color: #f5a623;
    color: #1a1a1a;
    font-weight: bold;
    border-radius: 8px;
    padding: 8px 14px;
    border: none;
}
.hma-btn-primary:hover {
    background-color: #ffb838;
}
.hma-btn-primary:disabled {
    background-color: alpha(#f5a623, 0.45);
    color: alpha(#1a1a1a, 0.55);
}
.quick-chip {
    border-radius: 8px;
    padding: 4px 10px;
    font-size: 9.5pt;
}
.seg-active {
    background-color: alpha(#f5a623, 0.22);
    border-color: alpha(#f5a623, 0.65);
    font-weight: bold;
}
.mono {
    font-family: monospace;
    font-size: 8.8pt;
}
"""


def country_flag(code: str) -> str:
    cc = (code or "").strip().upper()
    if len(cc) != 2 or not cc.isalpha():
        return "🌐"
    return chr(0x1F1E6 + ord(cc[0]) - ord("A")) + chr(0x1F1E6 + ord(cc[1]) - ord("A"))


def load_pixbuf(size: int) -> GdkPixbuf.Pixbuf | None:
    if not ICON_PATH.exists():
        return None
    try:
        return GdkPixbuf.Pixbuf.new_from_file_at_scale(str(ICON_PATH), size, size, True)
    except Exception:
        return None


def find_external_hma_openvpn() -> str | None:
    """Detect any standalone CLI openvpn using configs inside DEFAULT_OVPN_DIR."""
    prefix = str(hma_vpn.DEFAULT_OVPN_DIR.resolve())
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            raw = (entry / "cmdline").read_bytes().split(b"\x00")
            argv = [a.decode("utf-8", errors="replace") for a in raw if a]
        except Exception:
            continue
        if argv and Path(argv[0]).name == "openvpn":
            for arg in argv[1:]:
                if prefix in arg and arg.endswith(".ovpn"):
                    return arg
    return None


def tun0_ipv4() -> str | None:
    if not Path("/sys/class/net/tun0").exists():
        return None
    try:
        out = subprocess.check_output(
            ["ip", "-4", "-o", "addr", "show", "dev", "tun0"],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=2,
        )
        for tok in out.split():
            if "/" in tok and tok.count(".") == 3:
                return tok.split("/")[0]
    except Exception:
        pass
    return None


def daemon_call(payload: dict, timeout: float = 3.0) -> dict | None:
    if not SOCK_PATH.exists():
        return None
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(str(SOCK_PATH))
        s.sendall((json.dumps(payload) + "\n").encode("utf-8"))
        data = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
            if b"\n" in data:
                break
        if not data:
            return None
        return json.loads(data.decode("utf-8").splitlines()[0])
    except Exception:
        return None
    finally:
        s.close()


class HmaGuiWindow(Gtk.ApplicationWindow):
    def __init__(self, app: Gtk.Application) -> None:
        super().__init__(application=app, title="HMA VPN")
        self.set_default_size(560, 760)
        self.set_position(Gtk.WindowPosition.CENTER)
        if ICON_PATH.exists():
            try:
                self.set_icon_from_file(str(ICON_PATH))
            except Exception:
                pass

        provider = Gtk.CssProvider()
        provider.load_from_data(CSS)
        Gtk.StyleContext.add_provider_for_screen(
            Gdk.Screen.get_default(), provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
        )

        self.geos: list[dict] = []
        self.quick_buttons: list[Gtk.Button] = []
        self.kind_filter: str = "ALL"
        self.last_state: str = "disconnected"
        self.last_policy: dict = hma_vpn.check_network_policy()
        self.last_server_info: dict = self._load_gui_state()
        self.daemon_launching = False
        self.busy_action = False
        self.poll_inflight = False

        self._build_header()
        self._build_body()
        self.connect("delete-event", self._on_delete_event)
        self.show_all()

        if hma_vpn.SESSION_FILE.exists():
            self._switch_to_main()
        else:
            self._switch_to_login()

        GLib.timeout_add(1200, self._poll_status)

    def _load_gui_state(self) -> dict:
        if STATE_FILE.exists():
            try:
                return json.loads(STATE_FILE.read_text(encoding="utf-8"))
            except Exception:
                pass
        return {}

    def _save_gui_state(self, data: dict) -> None:
        try:
            hma_vpn.CONFIG_DIR.mkdir(parents=True, exist_ok=True)
            STATE_FILE.write_text(json.dumps(data), encoding="utf-8")
        except Exception:
            pass

    def _build_header(self) -> None:
        hb = Gtk.HeaderBar()
        hb.set_show_close_button(True)
        hb.props.title = "HMA VPN"
        self.header_bar = hb
        self.set_titlebar(hb)

        pb = load_pixbuf(22)
        if pb:
            hb.pack_start(Gtk.Image.new_from_pixbuf(pb))

        self.btn_refresh_ip = Gtk.Button.new_from_icon_name("view-refresh-symbolic", Gtk.IconSize.BUTTON)
        self.btn_refresh_ip.set_tooltip_text("Kiểm tra lại Public IP & tải lại danh sách server")
        self.btn_refresh_ip.connect("clicked", self._on_refresh_clicked)
        hb.pack_end(self.btn_refresh_ip)

        self.btn_logout = Gtk.Button(label="Đăng xuất")
        self.btn_logout.connect("clicked", self._on_logout_clicked)
        hb.pack_end(self.btn_logout)

    def _build_body(self) -> None:
        self.stack = Gtk.Stack()
        self.stack.set_transition_type(Gtk.StackTransitionType.CROSSFADE)
        self.add(self.stack)

        # --- Login Page ---
        login_outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        login_outer.set_margin_top(48)
        login_outer.set_margin_bottom(32)
        login_outer.set_margin_start(64)
        login_outer.set_margin_end(64)

        pb_big = load_pixbuf(84)
        if pb_big:
            login_outer.pack_start(Gtk.Image.new_from_pixbuf(pb_big), False, False, 0)

        lbl_title = Gtk.Label(label="<b><big>Đăng nhập HMA VPN</big></b>", use_markup=True)
        lbl_sub = Gtk.Label(label="Dùng tài khoản HideMyAss của bạn để lấy token & cấu hình OpenVPN.")
        lbl_sub.set_line_wrap(True)
        lbl_sub.set_justify(Gtk.Justification.CENTER)
        login_outer.pack_start(lbl_title, False, False, 0)
        login_outer.pack_start(lbl_sub, False, False, 4)

        self.entry_email = Gtk.Entry()
        self.entry_email.set_placeholder_text("Email HMA")
        self.entry_pass = Gtk.Entry()
        self.entry_pass.set_placeholder_text("Mật khẩu HMA")
        self.entry_pass.set_visibility(False)
        self.entry_pass.connect("activate", lambda *_: self._on_login_clicked(None))

        self.btn_login = Gtk.Button(label="Đăng nhập")
        self.btn_login.get_style_context().add_class("hma-btn-primary")
        self.btn_login.connect("clicked", self._on_login_clicked)

        self.lbl_login_status = Gtk.Label(label="")
        self.lbl_login_status.set_line_wrap(True)

        login_outer.pack_start(self.entry_email, False, False, 0)
        login_outer.pack_start(self.entry_pass, False, False, 0)
        login_outer.pack_start(self.btn_login, False, False, 4)
        login_outer.pack_start(self.lbl_login_status, False, False, 0)
        self.stack.add_named(login_outer, "login")

        # --- Main VPN Page ---
        main = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        main.set_margin_top(12)
        main.set_margin_bottom(12)
        main.set_margin_start(14)
        main.set_margin_end(14)

        # Status Card
        self.status_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        self.status_card.get_style_context().add_class("status-card")

        card_top = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        pb_card = load_pixbuf(52)
        if pb_card:
            card_top.pack_start(Gtk.Image.new_from_pixbuf(pb_card), False, False, 0)

        card_mid = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        badge_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.lbl_badge = Gtk.Label(label="○ CHƯA KẾT NỐI")
        self.lbl_badge.get_style_context().add_class("pill-badge")
        self.lbl_badge.get_style_context().add_class("badge-disconnected")
        badge_row.pack_start(self.lbl_badge, False, False, 0)

        self.lbl_ip = Gtk.Label(label="IP: ...")
        self.lbl_ip.get_style_context().add_class("ip-pill")
        self.lbl_ip.set_selectable(True)
        badge_row.pack_end(self.lbl_ip, False, False, 0)
        card_mid.pack_start(badge_row, False, False, 0)

        self.lbl_location_title = Gtk.Label(label="Sẵn sàng kết nối")
        self.lbl_location_title.get_style_context().add_class("location-title")
        self.lbl_location_title.set_xalign(0)
        self.lbl_location_title.set_ellipsize(3)  # Pango.EllipsizeMode.END
        card_mid.pack_start(self.lbl_location_title, False, False, 0)

        self.lbl_conn_detail = Gtk.Label(label="Chọn quốc gia/thành phố bên dưới hoặc bấm nhanh ở thanh Quick Switch.")
        self.lbl_conn_detail.set_xalign(0)
        self.lbl_conn_detail.set_line_wrap(True)
        self.lbl_conn_detail.get_style_context().add_class("dim-label")
        card_mid.pack_start(self.lbl_conn_detail, False, False, 0)

        card_top.pack_start(card_mid, True, True, 0)
        self.status_card.pack_start(card_top, False, False, 0)

        btn_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.btn_connect = Gtk.Button(label="⚡ Kết nối / Đổi VPN")
        self.btn_connect.get_style_context().add_class("hma-btn-primary")
        self.btn_connect.connect("clicked", self._on_connect_clicked)

        self.btn_disconnect = Gtk.Button(label="Ngắt kết nối")
        self.btn_disconnect.get_style_context().add_class("destructive-action")
        self.btn_disconnect.set_sensitive(False)
        self.btn_disconnect.connect("clicked", self._on_disconnect_clicked)

        btn_row.pack_start(self.btn_connect, True, True, 0)
        btn_row.pack_start(self.btn_disconnect, False, False, 0)
        self.status_card.pack_start(btn_row, False, False, 0)

        self.lbl_policy = Gtk.Label(label="Đang kiểm tra trạng thái Netmon / Wi-Fi · iPhone...")
        self.lbl_policy.set_xalign(0)
        self.lbl_policy.set_line_wrap(True)
        self.lbl_policy.get_style_context().add_class("policy-ok")
        self.status_card.pack_start(self.lbl_policy, False, False, 0)
        main.pack_start(self.status_card, False, False, 0)

        # Quick Switch Bar
        quick_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        lbl_q = Gtk.Label(label="Đổi nhanh:")
        lbl_q.get_style_context().add_class("dim-label")
        quick_box.pack_start(lbl_q, False, False, 2)
        for key, label in QUICK_LOCATIONS:
            btn = Gtk.Button(label=label)
            btn.get_style_context().add_class("quick-chip")
            btn.connect("clicked", self._on_quick_clicked, key, label)
            self.quick_buttons.append(btn)
            quick_box.pack_start(btn, True, True, 0)
        main.pack_start(quick_box, False, False, 0)

        # Search Bar (mặc định OpenVPN UDP, tự fallback TCP nếu bị chặn như app HMA chính thức)
        self.search_entry = Gtk.SearchEntry()
        self.search_entry.set_placeholder_text("Tìm nước, thành phố, mã (vd: India, Tokyo, VN, P2P)...")
        self.search_entry.connect("search-changed", lambda *_: self.filter_model.refilter())
        main.pack_start(self.search_entry, False, False, 0)

        # Category Tabs
        cat_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        self.cat_buttons: dict[str, Gtk.Button] = {}
        for kind_key, title in [
            ("ALL", "Tất cả"),
            ("Country", "Quốc gia"),
            ("City", "Thành phố"),
            ("P2P", "P2P"),
        ]:
            b = Gtk.Button(label=title)
            b.connect("clicked", self._on_category_clicked, kind_key)
            self.cat_buttons[kind_key] = b
            cat_row.pack_start(b, True, True, 0)
        self._update_category_styles()
        main.pack_start(cat_row, False, False, 0)

        # Locations TreeView
        self.store = Gtk.ListStore(str, str, str, str)  # display_label, location_key, kind, search_text
        self.filter_model = self.store.filter_new()
        self.filter_model.set_visible_func(self._filter_row)

        self.tree = Gtk.TreeView(model=self.filter_model)
        self.tree.set_headers_visible(True)
        self.tree.connect("row-activated", self._on_row_activated)

        for idx, (title, expand) in enumerate([("Địa điểm", True), ("Mã", False), ("Loại", False)]):
            renderer = Gtk.CellRendererText()
            renderer.set_padding(6, 5)
            col = Gtk.TreeViewColumn(title, renderer, text=idx)
            col.set_expand(expand)
            col.set_sort_column_id(idx)
            self.tree.append_column(col)

        scrolled = Gtk.ScrolledWindow()
        scrolled.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        scrolled.set_vexpand(True)
        scrolled.add(self.tree)
        main.pack_start(scrolled, True, True, 0)

        # Log Expander
        expander = Gtk.Expander(label="Log OpenVPN")
        self.log_view = Gtk.TextView()
        self.log_view.set_editable(False)
        self.log_view.set_cursor_visible(False)
        self.log_view.get_style_context().add_class("mono")
        log_scroll = Gtk.ScrolledWindow()
        log_scroll.set_min_content_height(110)
        log_scroll.add(self.log_view)
        expander.add(log_scroll)
        main.pack_start(expander, False, False, 0)

        self.lbl_hint = Gtk.Label(
            label="Mẹo: Double-click địa điểm hoặc bấm Đổi nhanh. Đóng cửa sổ vẫn giữ VPN chạy nền."
        )
        self.lbl_hint.set_xalign(0)
        self.lbl_hint.set_line_wrap(True)
        self.lbl_hint.get_style_context().add_class("dim-label")
        main.pack_start(self.lbl_hint, False, False, 0)

        self.stack.add_named(main, "main")

    def _update_category_styles(self) -> None:
        for k, btn in self.cat_buttons.items():
            ctx = btn.get_style_context()
            if k == self.kind_filter:
                ctx.add_class("seg-active")
            else:
                ctx.remove_class("seg-active")

    def _on_category_clicked(self, _btn, kind_key: str) -> None:
        self.kind_filter = kind_key
        self._update_category_styles()
        self.filter_model.refilter()

    def _filter_row(self, model, it, _data) -> bool:
        kind = model[it][2] or ""
        if self.kind_filter != "ALL" and kind != self.kind_filter:
            return False
        q = self.search_entry.get_text().strip().lower()
        if not q:
            return True
        return q in (model[it][3] or "")

    def _switch_to_login(self) -> None:
        self.btn_logout.set_visible(False)
        self.btn_refresh_ip.set_visible(False)
        self.header_bar.props.subtitle = "Chưa đăng nhập"
        self.stack.set_visible_child_name("login")

    def _switch_to_main(self) -> None:
        self.btn_logout.set_visible(True)
        self.btn_refresh_ip.set_visible(True)
        try:
            sess = hma_vpn.load_session()
            sub = sess.get("email") or sess.get("device_udid", "")[:24]
            self.header_bar.props.subtitle = sub
        except Exception:
            self.header_bar.props.subtitle = ""
        self.stack.set_visible_child_name("main")
        self._load_geos_async()
        self._refresh_ip_async()
        self._poll_status()

    def _load_geos_async(self) -> None:
        if self.geos:
            return

        def worker():
            try:
                items = hma_vpn.fetch_geos()
                GLib.idle_add(self._populate_geos, items)
            except Exception as e:
                GLib.idle_add(self.lbl_conn_detail.set_text, f"Không tải được danh sách server: {e}")

        threading.Thread(target=worker, daemon=True).start()

    def _populate_geos(self, items: list[dict]) -> None:
        self.geos = items
        self.store.clear()
        for it in items:
            flag = country_flag(it.get("country_code", ""))
            display_label = f"{flag}  {it['label']}"
            search_text = f"{it['label']} {it['location_key']} {it['kind']} {it.get('country_code', '')}".lower()
            self.store.append([display_label, it["location_key"], it["kind"], search_text])

    def _refresh_ip_async(self) -> None:
        self.lbl_ip.set_text("IP: đang kiểm tra...")

        def worker():
            ip = hma_vpn.get_public_ip()
            t_ip = tun0_ipv4()
            text = f"IP: {ip}" + (f" · tun0: {t_ip}" if t_ip else "")
            GLib.idle_add(self.lbl_ip.set_text, text)

        threading.Thread(target=worker, daemon=True).start()

    def _on_refresh_clicked(self, _btn) -> None:
        self.geos = []
        self._load_geos_async()
        self._refresh_ip_async()

    def _on_logout_clicked(self, _btn) -> None:
        if SOCK_PATH.exists():
            daemon_call({"cmd": "disconnect"})
        if hma_vpn.SESSION_FILE.exists():
            hma_vpn.SESSION_FILE.unlink()
        self._switch_to_login()

    def _on_login_clicked(self, _btn) -> None:
        email = self.entry_email.get_text().strip()
        password = self.entry_pass.get_text()
        if not email or not password:
            self.lbl_login_status.set_text("Vui lòng nhập đầy đủ Email và Password.")
            return

        self.btn_login.set_sensitive(False)
        self.lbl_login_status.set_text("Đang bắt đầu đăng nhập...")

        def worker():
            try:
                hma_vpn.login_with_email(
                    email,
                    password,
                    progress_cb=lambda msg: GLib.idle_add(self.lbl_login_status.set_text, msg),
                )
                GLib.idle_add(self._on_login_done, None)
            except Exception as e:
                GLib.idle_add(self._on_login_done, str(e))

        threading.Thread(target=worker, daemon=True).start()

    def _on_login_done(self, err: str | None) -> None:
        self.btn_login.set_sensitive(True)
        if err:
            self.lbl_login_status.set_text(f"Lỗi: {err}")
        else:
            self.entry_pass.set_text("")
            self.lbl_login_status.set_text("")
            self._switch_to_main()

    def _selected_location(self) -> tuple[str, str] | None:
        sel = self.tree.get_selection()
        model, it = sel.get_selected()
        if not it:
            return None
        return model[it][1], model[it][0]

    def _on_quick_clicked(self, _btn, location_key: str, label: str) -> None:
        self._connect_to(location_key, label)

    def _on_row_activated(self, _tree, path, _col) -> None:
        model = self.tree.get_model()
        it = model.get_iter(path)
        if it:
            self._connect_to(model[it][1], model[it][0])

    def _on_connect_clicked(self, _btn) -> None:
        picked = self._selected_location()
        if not picked:
            self.lbl_conn_detail.set_text("Hãy chọn một địa điểm trong danh sách hoặc bấm nút Đổi nhanh.")
            return
        self._connect_to(*picked)

    def _ensure_daemon(self) -> bool:
        if daemon_call({"cmd": "status"}) is not None:
            return True
        if self.daemon_launching:
            return False
        self.daemon_launching = True
        try:
            cmd = [
                "pkexec",
                sys.executable,
                str(DAEMON_SCRIPT),
                "--uid",
                str(os.getuid()),
                "--gid",
                str(os.getgid()),
                "--sock",
                str(SOCK_PATH),
                "--allowed-dir",
                str(hma_vpn.DEFAULT_OVPN_DIR),
                "--log-file",
                str(LOG_FILE),
            ]
            proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            for _ in range(90):
                if daemon_call({"cmd": "status"}) is not None:
                    return True
                if proc.poll() is not None:
                    return False
                time.sleep(0.5)
            return False
        finally:
            self.daemon_launching = False

    def _apply_policy_ui(self, policy: dict) -> None:
        self.last_policy = policy
        allowed = bool(policy.get("allowed"))
        can_connect = allowed and not self.busy_action
        self.btn_connect.set_sensitive(can_connect)
        for btn in self.quick_buttons:
            btn.set_sensitive(can_connect)

        p_ctx = self.lbl_policy.get_style_context()
        for cls in ("policy-ok", "policy-blocked"):
            p_ctx.remove_class(cls)
        if allowed:
            p_ctx.add_class("policy-ok")
            icon = "📶" if policy.get("link_key") == "wifi" else "📱"
            ext_label = policy.get("ext_label") or "Mạng ngoài"
            iso_note = " · ens37 đã cách ly" if policy.get("ens37_isolated") else ""
            nm_note = " · Netmon OK" if policy.get("netmon_ok") else ""
            self.lbl_policy.set_text(
                f"{icon} {ext_label} ({policy.get('ext_dev')} · {policy.get('ext_ip')}){nm_note}{iso_note}"
            )
        else:
            p_ctx.add_class("policy-blocked")
            self.lbl_policy.set_text(f"⛔ {policy.get('reason')}")

    def _lookup_server_info(self, ovpn: str) -> dict:
        if not ovpn:
            return {}
        by_ovpn = self.last_server_info.get("by_ovpn") or {}
        if ovpn in by_ovpn:
            return by_ovpn[ovpn]
        if self.last_server_info.get("ovpn") == ovpn:
            return self.last_server_info
        return {}

    def _set_last_server_info(self, gui_state: dict) -> None:
        self.last_server_info = gui_state

    def _connect_to(self, location_key: str, label: str) -> None:
        if self.busy_action:
            return
        policy = hma_vpn.check_network_policy()
        self._apply_policy_ui(policy)
        if not policy["allowed"]:
            self._set_visual_state("error", "⛔ TẠM KHÓA HMA", label, policy["reason"])
            return

        self.busy_action = True
        self._apply_policy_ui(policy)
        self._set_visual_state("connecting", f"◐ ĐANG KẾT NỐI {location_key}", label, "Đang lấy cấu hình OpenVPN...")

        def worker():
            try:
                pair = hma_vpn.generate_ovpn_pair(location_key)
                primary = pair["primary"]
                fallback = pair["fallback"]
                gui_state = {
                    "location_key": location_key,
                    "label": label,
                    "ip": primary["ip"],
                    "port": primary["port"],
                    "proto": primary["proto"].upper(),
                    "ovpn": str(primary["ovpn_file"]),
                    "by_ovpn": {
                        str(entry["ovpn_file"]): {
                            "location_key": location_key,
                            "label": label,
                            "ip": entry["ip"],
                            "port": entry["port"],
                            "proto": entry["proto"].upper(),
                            "ovpn": str(entry["ovpn_file"]),
                        }
                        for entry in (primary, fallback)
                    },
                }
                self._save_gui_state(gui_state)
                GLib.idle_add(self._set_last_server_info, gui_state)
                GLib.idle_add(
                    self.lbl_conn_detail.set_text,
                    f"Server {primary['ip']}:{primary['port']} ({primary['proto'].upper()}) — đang bật qua {policy['ext_dev']} (tự chuyển TCP nếu bị chặn)...",
                )
                existing = daemon_call({"cmd": "status"})
                if existing is not None and not existing.get("fallback_support"):
                    daemon_call({"cmd": "shutdown"}, timeout=4.0)
                    for _ in range(20):
                        if not SOCK_PATH.exists():
                            break
                        time.sleep(0.1)
                if not self._ensure_daemon():
                    raise RuntimeError("Không khởi động được dịch vụ VPN (đã huỷ pkexec hoặc lỗi quyền).")
                timeout_sec = max(8.0, min(18.0, primary.get("timeout_ms", 10000) / 1000.0 + 2.0))
                resp = daemon_call(
                    {
                        "cmd": "connect",
                        "ovpn": str(primary["ovpn_file"]),
                        "fallback_ovpns": [str(fallback["ovpn_file"])],
                        "fallback_timeout": timeout_sec,
                    },
                    timeout=8.0,
                )
                if not resp or not resp.get("ok"):
                    raise RuntimeError((resp or {}).get("error", "Không gửi được lệnh connect tới daemon."))
                GLib.idle_add(self._on_action_done, None, primary, label)
            except Exception as e:
                GLib.idle_add(self._on_action_done, str(e), None, label)

        threading.Thread(target=worker, daemon=True).start()

    def _on_action_done(self, err: str | None, info: dict | None, label: str) -> None:
        self.busy_action = False
        self._apply_policy_ui(hma_vpn.check_network_policy())
        if err:
            self._set_visual_state("error", "✕ LỖI KẾT NỐI", label, err)
            return
        self.last_server_info = self._load_gui_state()
        self._poll_status()

    def _on_disconnect_clicked(self, _btn) -> None:
        if self.busy_action:
            return
        self.busy_action = True
        self.btn_disconnect.set_sensitive(False)

        def worker():
            try:
                if SOCK_PATH.exists():
                    daemon_call({"cmd": "disconnect"}, timeout=8.0)
                elif find_external_hma_openvpn():
                    if self._ensure_daemon():
                        daemon_call({"cmd": "disconnect"}, timeout=8.0)
            finally:
                GLib.idle_add(self._on_disconnect_done)

        threading.Thread(target=worker, daemon=True).start()

    def _on_disconnect_done(self) -> None:
        self.busy_action = False
        self._refresh_ip_async()
        self._poll_status()

    def _set_visual_state(self, state: str, badge_text: str, title: str, detail: str) -> None:
        b_ctx = self.lbl_badge.get_style_context()
        for cls in ("badge-connected", "badge-connecting", "badge-disconnected", "badge-error"):
            b_ctx.remove_class(cls)
        b_ctx.add_class(f"badge-{state}")
        self.lbl_badge.set_text(badge_text)

        c_ctx = self.status_card.get_style_context()
        for cls in ("status-card-connected", "status-card-connecting", "status-card-error"):
            c_ctx.remove_class(cls)
        if state in ("connected", "connecting", "error"):
            c_ctx.add_class(f"status-card-{state}")

        self.lbl_location_title.set_text(title)
        self.lbl_conn_detail.set_text(detail)

    def _poll_status(self) -> bool:
        if self.stack.get_visible_child_name() != "main":
            return True
        if self.poll_inflight:
            return True
        self.poll_inflight = True

        def worker():
            try:
                snap = daemon_call({"cmd": "status"}, timeout=1.0)
                policy = hma_vpn.check_network_policy()
                ext = None if (snap and snap.get("ok")) else find_external_hma_openvpn()
                t_ip = tun0_ipv4() if ext else None
                GLib.idle_add(self._apply_poll_result, snap, policy, ext, t_ip)
            finally:
                GLib.idle_add(self._clear_poll_flag)

        threading.Thread(target=worker, daemon=True).start()
        return True

    def _clear_poll_flag(self) -> None:
        self.poll_inflight = False

    def _set_idle_or_blocked_state(self, policy: dict) -> None:
        self._set_visual_state(
            "disconnected",
            "○ CHƯA KẾT NỐI" if policy["allowed"] else "⛔ TẠM KHÓA HMA",
            "Sẵn sàng kết nối" if policy["allowed"] else "Chỉ chạy HMA qua Wi-Fi hoặc iPhone",
            "Chọn quốc gia/thành phố bên dưới hoặc bấm thanh Đổi nhanh." if policy["allowed"] else policy["reason"],
        )
        self.btn_disconnect.set_sensitive(False)

    def _apply_poll_result(self, snap: dict | None, policy: dict, ext: str | None, t_ip: str | None) -> None:
        self._apply_policy_ui(policy)

        if snap and snap.get("ok"):
            state = snap.get("state", "disconnected")
            ovpn = snap.get("ovpn") or ""
            info = self._lookup_server_info(ovpn)
            loc_title = info.get("label") or (Path(ovpn).stem if ovpn else "Sẵn sàng kết nối")

            if state == "connected":
                ext_desc = policy.get("ext_label") or "Wi-Fi / iPhone"
                srv_txt = (
                    f"Server {info.get('ip')}:{info.get('port')} · OpenVPN {info.get('proto')}"
                    if info.get("ip")
                    else f"Tunnel OpenVPN qua {ext_desc}"
                )
                self._set_visual_state("connected", "● ĐÃ KẾT NỐI", loc_title, srv_txt)
                self.btn_disconnect.set_sensitive(not self.busy_action)
            elif state == "connecting":
                if info.get("proto") == "TCP":
                    conn_txt = f"UDP bị chặn — đang tự chuyển TCP · {info.get('ip')}:{info.get('port')}"
                elif info.get("ip"):
                    conn_txt = f"Server {info.get('ip')}:{info.get('port')} · UDP (tự chuyển TCP nếu bị chặn)"
                else:
                    conn_txt = "Đang bắt tay TLS với server HMA..."
                self._set_visual_state("connecting", "◐ ĐANG KẾT NỐI...", loc_title, conn_txt)
                self.btn_disconnect.set_sensitive(not self.busy_action)
            elif state == "blocked":
                self._set_visual_state("error", "⛔ TẠM NGẮT HMA", "Đã ngắt VPN", snap.get("error") or policy["reason"])
                self.btn_disconnect.set_sensitive(False)
            elif state == "error":
                self._set_visual_state("error", "✕ LỖI OPENVPN", loc_title, snap.get("error") or "OpenVPN bị ngắt đột ngột.")
                self.btn_disconnect.set_sensitive(False)
            elif not self.busy_action:
                self._set_idle_or_blocked_state(policy)

            if state != self.last_state and state in ("connected", "disconnected", "blocked"):
                self._refresh_ip_async()
            self.last_state = state

            tail = snap.get("log_tail", "")
            buf = self.log_view.get_buffer()
            if buf.get_text(buf.get_start_iter(), buf.get_end_iter(), False) != tail:
                buf.set_text(tail)
        else:
            if ext and t_ip:
                self._set_visual_state(
                    "connected",
                    "● ĐÃ KẾT NỐI (CLI)",
                    Path(ext).stem,
                    f"Đang chạy qua terminal · tun0: {t_ip}"
                    + ("" if policy["allowed"] else f"\n⚠ {policy['reason']}"),
                )
                self.btn_disconnect.set_sensitive(not self.busy_action)
                if self.last_state != "connected":
                    self._refresh_ip_async()
                self.last_state = "connected"
            elif not self.busy_action:
                self._set_idle_or_blocked_state(policy)
                if self.last_state != "disconnected":
                    self._refresh_ip_async()
                self.last_state = "disconnected"

    def _on_delete_event(self, *_args) -> bool:
        return False


class HmaApp(Gtk.Application):
    def __init__(self) -> None:
        GLib.set_prgname("com.local.hmavpn.gui")
        GLib.set_application_name("HMA VPN")
        if ICON_PATH.exists():
            try:
                Gtk.Window.set_default_icon_from_file(str(ICON_PATH))
            except Exception:
                pass
        super().__init__(application_id="com.local.hmavpn.gui")

    def do_activate(self) -> None:
        win = self.props.active_window
        if not win:
            win = HmaGuiWindow(self)
        win.present()


if __name__ == "__main__":
    hma_vpn.CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    log_path = hma_vpn.CONFIG_DIR / "gui.log"

    def _log_excepthook(exc_type, exc, tb):
        with open(log_path, "a", encoding="utf-8") as f:
            traceback.print_exception(exc_type, exc, tb, file=f)
        sys.__excepthook__(exc_type, exc, tb)

    sys.excepthook = _log_excepthook
    app = HmaApp()
    sys.exit(app.run(sys.argv))
