#!/usr/bin/env python3
"""Privileged OpenVPN supervisor for HMA GUI with Netmon / external-only policy.

Launched once per GUI session via pkexec. Enforces:
1. HMA may connect ONLY when Wi-Fi USB (wlx*) or iPhone USB (enx*) is the active link,
   never over the internal network (ens37) or ZTNA.
2. Pins the VPN server host route (<server_ip>/32 via <ext_gw> dev <ext_dev>)
   and binds OpenVPN --local to the active external interface IP so VPN traffic
   never leaks over ens37/ZTNA.
3. Watchdog disconnects OpenVPN immediately if the link drops or switches to ens37/ZTNA,
   and seamlessly re-pins OpenVPN if the active external interface changes (Wi-Fi <-> iPhone).
"""

import argparse
import ipaddress
import json
import os
import pwd
import re
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(APP_DIR))

import hma_vpn  # noqa: E402


class VpnSupervisor:
    """Manage the active OpenVPN process with strict path & Wi-Fi/iPhone-only network policy."""

    _FAILURE_MARKERS = (
        "TLS Error: TLS key negotiation failed",
        "TLS Error: TLS handshake failed",
        "TLS handshake failed",
        "SIGUSR1[soft,tls-error]",
        "SIGTERM[soft,tls-error]",
    )

    def __init__(self, allowed_dir: Path, log_file: Path) -> None:
        self.allowed_dir = allowed_dir.resolve()
        self.log_file = log_file
        self.lock = threading.Lock()
        self.proc: subprocess.Popen | None = None
        self.current_ovpn: str | None = None
        self.pinned_route: tuple[str, str, str] | None = None
        self.pinned_ext: tuple[str, str, str] | None = None
        self.fallback_queue: list[Path] = []
        self.connect_started_at: float = 0.0
        self.fallback_timeout: float = 12.0
        self.attempt_log_offset: int = 0
        self.state = "disconnected"
        self.last_error: str | None = None
        self.stop_requested = False

    def _find_stale_hma_pids(self) -> list[int]:
        """Return PIDs of external `openvpn` binaries running configs inside allowed_dir."""
        prefix = str(self.allowed_dir)
        my_pid = os.getpid()
        parent_pid = os.getppid()
        pids: list[int] = []
        for entry in Path("/proc").iterdir():
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            if pid in (my_pid, parent_pid) or (self.proc and pid == self.proc.pid):
                continue
            try:
                raw_args = (entry / "cmdline").read_bytes().split(b"\x00")
                argv = [a.decode("utf-8", errors="replace") for a in raw_args if a]
            except Exception:
                continue
            if argv and Path(argv[0]).name == "openvpn" and any(prefix in arg for arg in argv[1:]):
                pids.append(pid)
        return pids

    def _kill_stale_hma_openvpn(self) -> None:
        for pid in self._find_stale_hma_pids():
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                continue
            proc_dir = Path(f"/proc/{pid}")
            for _ in range(30):
                if not proc_dir.exists():
                    break
                time.sleep(0.1)
            else:
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass

    def _clear_pinned_route_locked(self) -> None:
        if not self.pinned_route:
            return
        ip, gw, dev = self.pinned_route
        subprocess.run(
            ["ip", "-4", "route", "del", f"{ip}/32", "via", gw, "dev", dev],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=3,
        )
        self.pinned_route = None

    def _stop_current_locked(
        self,
        next_state: str = "disconnected",
        reason: str | None = None,
        clear_fallbacks: bool = True,
    ) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=4)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=2)
        self.proc = None
        self._kill_stale_hma_openvpn()
        self._clear_pinned_route_locked()
        self.pinned_ext = None
        self.current_ovpn = None
        if clear_fallbacks:
            self.fallback_queue = []
        self.state = next_state
        self.last_error = reason

    def _validate_ovpn(self, ovpn_path: str) -> Path:
        candidate = Path(ovpn_path).resolve()
        if candidate.parent != self.allowed_dir and self.allowed_dir not in candidate.parents:
            raise ValueError("OVPN path ngoài thư mục cho phép.")
        if candidate.suffix != ".ovpn" or not candidate.is_file():
            raise ValueError("File .ovpn không hợp lệ.")
        return candidate

    def _extract_remote_ip(self, candidate: Path) -> str | None:
        for line in candidate.read_text(encoding="utf-8", errors="replace").splitlines():
            m = re.match(r"^\s*remote\s+(\S+)", line)
            if m:
                host = m.group(1)
                try:
                    ipaddress.IPv4Address(host)
                    return host
                except ValueError:
                    return None
        return None

    def _append_log(self, msg: str) -> None:
        try:
            self.log_file.parent.mkdir(parents=True, exist_ok=True)
            ts = time.strftime("%Y-%m-%d %H:%M:%S")
            with open(self.log_file, "a", encoding="utf-8") as f:
                f.write(f"{ts} {msg}\n")
        except Exception:
            pass

    def _start_openvpn_locked(self, candidate: Path, policy: dict, append_log: bool = False) -> dict:
        ext_dev = policy["ext_dev"]
        ext_ip = policy["ext_ip"]
        ext_gw = policy["ext_gw"]
        ext_label = policy.get("ext_label") or ext_dev
        remote_ip = self._extract_remote_ip(candidate)

        if remote_ip and ext_gw and ext_dev:
            subprocess.run(
                ["ip", "-4", "route", "replace", f"{remote_ip}/32", "via", ext_gw, "dev", ext_dev, "metric", "10"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=3,
            )
            self.pinned_route = (remote_ip, ext_gw, ext_dev)
        self.pinned_ext = (ext_dev, ext_gw, ext_ip)

        self.log_file.parent.mkdir(parents=True, exist_ok=True)
        log_mode = "a" if append_log else "w"
        log_handle = open(self.log_file, log_mode, encoding="utf-8")
        os.chmod(self.log_file, 0o644)
        log_handle.write(
            f"{time.strftime('%Y-%m-%d %H:%M:%S')} [POLICY] Pin HMA qua {ext_label}: {ext_dev} ({ext_ip} via {ext_gw})\n"
        )
        log_handle.flush()
        self.attempt_log_offset = os.fstat(log_handle.fileno()).st_size

        cmd = ["/usr/sbin/openvpn", "--config", str(candidate), "--verb", "3"]
        ovpn_txt = candidate.read_text(encoding="utf-8", errors="replace")
        if ext_ip and not re.search(r"^\s*nobind\b", ovpn_txt, re.M):
            cmd.extend(["--local", ext_ip])

        self.proc = subprocess.Popen(
            cmd,
            stdout=log_handle,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        log_handle.close()
        self.current_ovpn = str(candidate)
        self.connect_started_at = time.monotonic()
        self.state = "connecting"
        self.last_error = None
        return self._snapshot_locked()

    def _try_next_fallback_locked(self, policy: dict, reason_msg: str) -> bool:
        """Advance to the next fallback .ovpn profile (e.g. UDP -> TCP) if queued."""
        if not self.fallback_queue:
            return False
        next_ovpn = self.fallback_queue.pop(0)
        self._append_log(f"[AUTO] {reason_msg} — tự động chuyển sang {next_ovpn.name}")
        self._stop_current_locked(clear_fallbacks=False)
        self._start_openvpn_locked(next_ovpn, policy, append_log=True)
        return True

    def connect(
        self,
        ovpn_path: str,
        fallback_ovpns: list[str] | None = None,
        fallback_timeout: float = 12.0,
    ) -> dict:
        candidate = self._validate_ovpn(ovpn_path)
        validated_fallbacks = [self._validate_ovpn(p) for p in (fallback_ovpns or []) if p]
        timeout_sec = max(6.0, min(30.0, float(fallback_timeout or 12.0)))

        policy = hma_vpn.check_network_policy()
        if not policy["allowed"]:
            with self.lock:
                self._stop_current_locked(next_state="blocked", reason=policy["reason"])
            self._append_log(f"[POLICY] Từ chối kết nối HMA: {policy['reason']}")
            return {**self.status(), "ok": False, "error": policy["reason"]}

        with self.lock:
            self._stop_current_locked(clear_fallbacks=True)
            self.fallback_queue = validated_fallbacks
            self.fallback_timeout = timeout_sec
            return self._start_openvpn_locked(candidate, policy, append_log=False)

    def disconnect(self) -> dict:
        with self.lock:
            self._stop_current_locked()
            return self._snapshot_locked()

    def status(self) -> dict:
        with self.lock:
            return self._snapshot_locked()

    def enforce_policy_tick(self) -> None:
        """Enforce external-only routing, re-pin on Wi-Fi <-> iPhone switch, and auto-fallback UDP -> TCP."""
        with self.lock:
            has_child = self.proc is not None and self.proc.poll() is None
            pending_fallback = self.state == "connecting" and bool(self.fallback_queue)
            stale_pids = self._find_stale_hma_pids()
            if not has_child and not stale_pids and not pending_fallback:
                return
        policy = hma_vpn.check_network_policy()
        if not policy["allowed"]:
            with self.lock:
                self._stop_current_locked(next_state="blocked", reason=policy["reason"])
            self._append_log(f"[POLICY] Tự động ngắt HMA: {policy['reason']}")
            return

        new_ext = (policy["ext_dev"], policy["ext_gw"], policy["ext_ip"])
        with self.lock:
            snap = self._snapshot_locked()
            if snap["state"] == "connecting" and self.fallback_queue:
                attempt_log = self._read_attempt_log_locked()
                elapsed = time.monotonic() - self.connect_started_at
                if self.proc is None:
                    if self._try_next_fallback_locked(policy, "OpenVPN UDP thoát sớm"):
                        return
                elif any(marker in attempt_log for marker in self._FAILURE_MARKERS):
                    if self._try_next_fallback_locked(policy, "OpenVPN UDP không bắt tay TLS được"):
                        return
                elif elapsed >= self.fallback_timeout:
                    if self._try_next_fallback_locked(
                        policy, f"Quá {int(self.fallback_timeout)}s chưa thông UDP"
                    ):
                        return

            if (
                self.proc is not None
                and self.proc.poll() is None
                and self.current_ovpn
                and self.pinned_ext is not None
                and self.pinned_ext != new_ext
            ):
                ovpn_candidate = Path(self.current_ovpn)
                if ovpn_candidate.is_file():
                    self._append_log(
                        f"[POLICY] Đổi đường ra sang {policy.get('ext_label')} ({policy['ext_dev']} · {policy['ext_ip']}) — khởi động lại OpenVPN."
                    )
                    self._stop_current_locked(clear_fallbacks=False)
                    self._start_openvpn_locked(ovpn_candidate, policy, append_log=True)

    def _read_attempt_log_locked(self) -> str:
        if not self.log_file.exists():
            return ""
        try:
            with open(self.log_file, "rb") as f:
                if self.attempt_log_offset > 0:
                    f.seek(self.attempt_log_offset)
                return f.read().decode("utf-8", errors="replace")
        except Exception:
            return ""

    def _read_log_tail(self, lines: int = 50) -> str:
        if not self.log_file.exists():
            return ""
        try:
            content = self.log_file.read_text(encoding="utf-8", errors="replace").splitlines()
            return "\n".join(content[-lines:])
        except Exception:
            return ""

    def _snapshot_locked(self) -> dict:
        log_tail = self._read_log_tail(50)
        attempt_log = self._read_attempt_log_locked()
        if "Initialization Sequence Completed" in attempt_log and self.proc is not None:
            self.state = "connected"
            self.fallback_queue = []
        elif "AUTH_FAILED" in attempt_log:
            self.state = "error"
            self.fallback_queue = []
            self.last_error = "OpenVPN AUTH_FAILED (có thể cần đăng nhập lại)."

        if self.proc is not None:
            rc = self.proc.poll()
            if rc is not None:
                self._clear_pinned_route_locked()
                self.proc = None
                if rc != 0 and self.fallback_queue and "AUTH_FAILED" not in attempt_log:
                    self.state = "connecting"
                    self.last_error = None
                else:
                    self.fallback_queue = []
                    self.state = "error" if rc != 0 else "disconnected"
                    if rc != 0 and not self.last_error:
                        self.last_error = f"OpenVPN thoát với mã {rc}"
        return {
            "ok": True,
            "state": self.state,
            "ovpn": self.current_ovpn,
            "pid": self.proc.pid if self.proc else None,
            "error": self.last_error,
            "log_tail": log_tail,
            "fallback_support": True,
            "fallback_pending": len(self.fallback_queue),
        }


def handle_client(conn: socket.socket, sup: VpnSupervisor) -> None:
    try:
        raw = b""
        while True:
            chunk = conn.recv(4096)
            if not chunk:
                break
            raw += chunk
            if b"\n" in raw:
                break
        if not raw.strip():
            return
        req = json.loads(raw.decode("utf-8").splitlines()[0])
        cmd = req.get("cmd")
        if cmd in ("status", "ping"):
            resp = sup.status()
        elif cmd == "connect":
            resp = sup.connect(
                req["ovpn"],
                fallback_ovpns=req.get("fallback_ovpns"),
                fallback_timeout=req.get("fallback_timeout", 12.0),
            )
        elif cmd == "disconnect":
            resp = sup.disconnect()
        elif cmd == "shutdown":
            resp = sup.disconnect()
            sup.stop_requested = True
        else:
            resp = {"ok": False, "error": f"Unknown cmd: {cmd}"}
    except Exception as e:
        resp = {"ok": False, "error": str(e)}
    try:
        conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
    finally:
        conn.close()


def _watchdog_loop(sup: VpnSupervisor) -> None:
    while not sup.stop_requested:
        try:
            sup.enforce_policy_tick()
        except Exception:
            pass
        time.sleep(1.5)


def main() -> None:
    parser = argparse.ArgumentParser(description="HMA OpenVPN supervisor daemon")
    parser.add_argument("--uid", type=int, required=True)
    parser.add_argument("--gid", type=int, required=True)
    parser.add_argument("--sock", required=True)
    parser.add_argument("--allowed-dir", required=True)
    parser.add_argument("--log-file", required=True)
    args = parser.parse_args()

    pwd.getpwuid(args.uid)

    sock_path = Path(args.sock)
    if sock_path.exists():
        sock_path.unlink()
    sock_path.parent.mkdir(parents=True, exist_ok=True)

    sup = VpnSupervisor(Path(args.allowed_dir), Path(args.log_file))

    def _on_signal(_signum, _frame):
        sup.stop_requested = True

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)

    wd = threading.Thread(target=_watchdog_loop, args=(sup,), daemon=True)
    wd.start()

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(sock_path))
    os.chown(sock_path, args.uid, args.gid)
    os.chmod(sock_path, 0o600)
    srv.listen(8)
    srv.settimeout(0.5)

    try:
        while not sup.stop_requested:
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            handle_client(conn, sup)
    finally:
        sup.disconnect()
        srv.close()
        if sock_path.exists():
            sock_path.unlink()


if __name__ == "__main__":
    main()
