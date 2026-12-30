#!/usr/bin/env python3
"""FW Đậu Thần Online — lớp proxy TCP bọc IP VPS gốc.

Người chơi kết nối tới IP:Port của FW. FW chỉ chuyển về VPS gốc khi
kết nối trông giống client game thật:
  - TCP thô (Android/PC): gói đầu tiên đúng handshake -27  ->  E5 00 00
  - WebSocket (WebGL):    HTTP GET có "Upgrade: websocket"

Kết nối rác bị cắt ngay tại FW, không chạm tới VPS gốc.
Kèm giới hạn theo IP thật của người chơi: số kết nối mới/phút,
số kết nối cùng lúc, khóa IP tạm thời khi phá quá ngưỡng.

Bản nâng cấp 2026-12-19 thêm:
  - Giới hạn theo dải mạng (/24 IPv4, /64 IPv6) chống botnet cùng dải
  - Chặn flood dữ liệu gửi lên từ client đã qua handshake
  - Kết nối mở rồi đóng ngay liên tục tính là phá, đủ ngưỡng thì khóa
  - Nhiều VPS gốc dự phòng: máy chính chết thì kết nối mới sang máy sau
  - Lưu danh sách IP khóa qua lần khởi động lại, ghi file trạng thái
  - Cắt kết nối treo im lặng quá lâu (tùy chọn, mặc định tắt)

Chỉ dùng thư viện chuẩn Python 3.10+. Chạy:
    python3 fw_dau_than.py --config fw_config.json
"""

from __future__ import annotations

import argparse
import asyncio
import gzip
import hmac
import ipaddress
import json
import logging
import os
import signal
import smtplib
import socket
import ssl
import sys
import time
import urllib.parse
import urllib.request
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from email.message import EmailMessage
from pathlib import Path

log = logging.getLogger("fw-dau-than")

# Gói handshake đầu tiên của client NRO: cmd -27 (0xE5), size 0.
HANDSHAKE = bytes([0xE5, 0x00, 0x00])


def tune_socket(writer) -> None:
    """Tắt Nagle + đệm lớn: gói game nhỏ đi ngay, không chờ gom gói.

    Nagle mặc định có thể giữ gói nhỏ tới ~40ms chờ ACK, đó là độ trễ
    cộng thêm lớn nhất FW tự gây ra. Bật TCP_NODELAY cả hai đầu
    (client <-> FW <-> máy gốc) cho gói đi thẳng.
    """
    try:
        sock = writer.transport.get_extra_info("socket")
        if sock is None:
            return
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        # ACK ngay, không giữ ACK làm đầu bên kia chờ gom gói.
        if hasattr(socket, "TCP_QUICKACK"):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_QUICKACK, 1)
        # Trần đệm chờ gửi 128KB: tải data lớn không phình đệm gây
        # bufferbloat, gói game nhỏ chen qua vẫn nhanh.
        if hasattr(socket, "TCP_NOTSENT_LOWAT"):
            sock.setsockopt(socket.IPPROTO_TCP,
                            socket.TCP_NOTSENT_LOWAT, 128 * 1024)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        # Điện thoại rớt mạng/NAT treo: dò sau 60s im lặng, 3 lần cách
        # 10s không trả thì cắt, khỏi giữ slot người chơi ma.
        if hasattr(socket, "TCP_KEEPIDLE"):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 60)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 10)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1024 * 1024)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024 * 1024)
    except (OSError, AttributeError):
        pass


@dataclass
class Config:
    listen_host: str = "0.0.0.0"
    listen_port: int = 14445
    origin_host: str = "127.0.0.1"   # IP VPS gốc (không công bố cho người chơi)
    origin_port: int = 14445
    # Nhiều VPS gốc dự phòng, thử theo thứ tự khi máy trước không nối được.
    # Ví dụ: [{"host": "1.2.3.4", "port": 14445}, {"host": "5.6.7.8", "port": 14445}]
    # Để trống thì dùng origin_host/origin_port ở trên.
    origins: list[dict] = field(default_factory=list)
    # Gửi dòng PROXY protocol v1 để server gốc thấy IP thật của người chơi.
    # CHỈ bật khi server gốc đã hỗ trợ đọc PROXY (xem README), tắt thì
    # server gốc thấy mọi người chơi là IP của FW.
    proxy_protocol: bool = False
    strict_handshake: bool = True
    allow_websocket: bool = True
    max_connections_total: int = 1000
    # Số tiến trình FW cùng nghe một cổng (SO_REUSEPORT), hệ điều hành
    # chia kết nối mới. VPS nhiều nhân đặt bằng số nhân. Khóa IP đồng
    # bộ qua ban_file. 1 = một tiến trình như cũ.
    workers: int = 1
    max_connections_per_ip: int = 15  # 10 acc/IP o server + du 5 cho reconnect
    # Client o man hinh chon server tu ket noi lai moi 5 giay (12/phut)
    # khi chua noi duoc, relog lai mo them ket noi probe + login. Tran
    # 20/phut cu (attack mode siet con 10) lam nguoi choi that relog
    # binh thuong cham tran, tich vi pham roi bi khoa IP 5 phut
    # (Love 2026-12-31: vao lan dau tai du lieu duoc, lan 2 mat ket
    # noi). 60/phut van chan flood tu 1 IP, attack mode siet con 30.
    max_new_connections_per_ip_per_minute: int = 60
    # Giới hạn theo dải mạng: chống botnet nhiều IP cùng một dải.
    # Để rộng tay vì mạng 4G CGNAT nhiều người chơi chung dải.
    max_connections_per_subnet: int = 100
    max_new_connections_per_subnet_per_minute: int = 200
    # Chặn flood dữ liệu client gửi lên (client game thật gửi rất ít).
    # 0 = tắt. Burst là lượng được gửi dồn một lúc trước khi tính tốc độ.
    max_upload_kb_per_second: int = 512
    upload_burst_kb: int = 1024
    # Kết nối qua handshake rồi đóng nhanh hơn số giây này tính 1 lần phá.
    short_connection_seconds: float = 2.0
    # Cắt kết nối không có dữ liệu hai chiều quá số giây này. 0 = tắt
    # (người chơi treo máy AFK lâu thì đừng bật, hoặc để thật lớn).
    idle_timeout_seconds: float = 0
    # Phá ngưỡng (kết nối rác / vượt giới hạn) đủ số lần trong cửa sổ
    # thì khóa IP tạm thời.
    violations_to_ban: int = 60
    violation_window_seconds: int = 60
    ban_seconds: int = 300
    first_packet_timeout_seconds: float = 5.0
    origin_connect_timeout_seconds: float = 5.0
    # Hồ kết nối mở sẵn tới máy gốc chính: handshake qua là dùng ngay,
    # không chờ thêm một vòng nối TCP (SG->Đức ~180ms). Rác không bao
    # giờ được cấp kết nối trong hồ. 0 = tắt.
    origin_pool_size: int = 4
    # File lưu IP đang khóa để khởi động lại FW không mất. Trống = không lưu.
    ban_file: str = ""
    # File JSON trạng thái (online, thống kê, IP khóa) ghi định kỳ.
    # Trống = không ghi. Chỉ để admin xem, đừng công bố file này.
    status_file: str = ""
    status_interval_seconds: int = 60
    # Panel quản lý web: xem online, khóa/mở IP bằng tay, đá kết nối.
    # Mặc định TẮT. Bật thì bắt buộc token dài >= 16 ký tự và panel chỉ
    # nghe 127.0.0.1 (vào qua SSH tunnel), đừng mở panel ra internet:
    # panel không hiện IP VPS gốc nhưng vẫn là cửa quản trị.
    panel_enabled: bool = False
    panel_host: str = "127.0.0.1"
    panel_port: int = 18080
    panel_token: str = ""
    # Panel báo "đang bị đánh" khi trong 2 phút gần nhất số kết nối rác
    # hoặc tổng kết nối mới vượt ngưỡng này.
    attack_alert_junk_per_minute: int = 100
    attack_alert_new_per_minute: int = 300
    # Bản siêu mạnh: đang bị đánh thì FW tự siết giới hạn xuống một nửa
    # và rút ngắn thời gian chờ gói đầu, hết đánh tự nới lại.
    attack_mode_enabled: bool = True
    # Kết nối đang chờ handshake (chưa gửi gói đầu): chống slowloris
    # mở nhiều kết nối treo giữ chỗ.
    max_pending_handshakes_per_ip: int = 5
    max_pending_handshakes_total: int = 500
    # Nhiều IP khác nhau trong cùng dải /24 cùng phá thì khóa cả dải.
    # 0 = tắt. Chỉ tính IP có hành vi phá, người chơi thật không dính.
    subnet_ban_distinct_ips: int = 8
    subnet_ban_seconds: int = 1800
    # Khóa IP leo thang: phá lại trong 24h thì thời gian khóa gấp đôi
    # mỗi lần, tối đa max_ban_seconds.
    ban_escalation: bool = True
    max_ban_seconds: int = 86400
    # Webhook báo khi bắt đầu/hết bị DDoS và khi VPS gốc chính chết
    # (Discord webhook dùng được ngay, nhận JSON có trường "text").
    alert_webhook_url: str = ""
    alert_cooldown_seconds: int = 300
    # Đồng bộ IP khóa xuống nftables để nhân Linux cắt ngay từ gói đầu,
    # FW không phải xử lý nữa. Cần chạy script cứng hóa trước để tạo
    # bảng/set, và FW chạy quyền root. Mặc định tắt.
    nft_ban_sync: bool = False
    # --- Bản công thủ tuyệt đối ---
    # Báo cảnh báo qua Telegram (bot token là bí mật, chỉ để trong file
    # config trên VPS FW, đừng chia sẻ).
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    # Báo qua email (không cần Telegram): FW gửi mail từ Gmail game
    # tới hộp thư của Love. alert_smtp_password là mật khẩu ứng dụng
    # Gmail, chỉ để trong config trên VPS FW.
    alert_email_to: str = ""
    alert_smtp_host: str = "smtp.gmail.com"
    alert_smtp_port: int = 587
    alert_smtp_user: str = ""
    alert_smtp_password: str = ""
    telegram_api_base: str = "https://api.telegram.org"
    # File danh sách CIDR chặn sẵn (mỗi dòng một dải, # là ghi chú).
    # Sửa file là FW tự nạp lại, không cần khởi động lại.
    blocklist_file: str = ""
    # Hai FW dự phòng đồng bộ khóa IP cho nhau: FW kia khóa IP nào thì
    # FW này khóa theo. peer_fw_url là địa chỉ cổng đồng bộ của FW kia,
    # chỉ nên đi qua mạng riêng/VPN/SSH tunnel, token >= 16 ký tự.
    peer_fw_url: str = ""
    peer_fw_token: str = ""
    peer_listen_host: str = "127.0.0.1"
    peer_listen_port: int = 0  # 0 = không mở cổng nhận đồng bộ
    # Kiểm tra sức khỏe VPS gốc định kỳ (giây). 0 = tắt. Bật thì panel
    # hiện gốc sống/chết + độ trễ, gốc chết/sống lại có cảnh báo.
    origin_health_check_seconds: int = 0
    # Client không đọc dữ liệu, bộ đệm đầy quá số giây này thì cắt
    # (chống treo bộ đệm giữ kết nối).
    drain_timeout_seconds: float = 30.0
    # File ghi báo cáo mỗi đợt bị đánh (JSON mỗi dòng một đợt).
    attack_report_file: str = ""
    # --- Lá chắn website (WAF tự dựng trong FW) ---
    # Bật thì FW nghe thêm cổng web, lọc request rồi mới chuyển về
    # website trên VPS gốc. Tên miền web trỏ về IP FW, VPS gốc khóa
    # cổng web chỉ nhận IP FW giống cổng game.
    web_enabled: bool = False
    web_listen_host: str = "0.0.0.0"
    web_listen_port: int = 80
    web_origin_host: str = ""   # trống = dùng origin_host của game
    web_origin_port: int = 80
    # HTTPS: điền file chứng chỉ + khóa (Let's Encrypt trên VPS FW)
    # thì cổng web chạy HTTPS; web_http_redirect_port > 0 thì mở thêm
    # cổng HTTP chỉ để chuyển hướng sang HTTPS.
    web_tls_cert_file: str = ""
    web_tls_key_file: str = ""
    web_http_redirect_port: int = 0
    web_max_requests_per_ip_per_minute: int = 300
    # Đường nhạy cảm (đăng nhập/đăng ký/quên mật khẩu/nạp) giới hạn
    # chặt hơn nhiều để chống dò mật khẩu và spam tài khoản.
    web_sensitive_max_per_ip_per_minute: int = 15
    web_max_body_mb: int = 10
    web_header_timeout_seconds: float = 10.0
    # Cache file tĩnh (ảnh/css/js) trong RAM FW, giảm tải VPS gốc.
    web_cache_mb: int = 64
    web_cache_ttl_seconds: int = 300
    # Chống hút băng thông: một IP tải web quá mức này trong 1 phút
    # thì tạm chặn (WebGL tải lần đầu ~21MB, mức này vẫn rộng tay).
    web_max_download_mb_per_ip_per_minute: int = 300
    # Lịch bảo trì tự động hằng ngày, ví dụ ["04:00-04:10"] giờ máy FW.
    maintenance_windows: list = field(default_factory=list)
    # Báo cáo tổng kết mỗi ngày (ghi file + Telegram/webhook nếu có).
    daily_summary_file: str = ""
    # IP không bị giới hạn/khóa (ví dụ IP nhà của admin). CIDR cũng được.
    whitelist: list[str] = field(default_factory=list)
    # Bọc nhiều IP gốc cùng lúc bằng một máy FW: mỗi đường thêm là một
    # cổng nghe riêng trỏ về một IP gốc riêng, ví dụ
    # [{"name": "server2", "listen_port": 14446,
    #   "origin_host": "1.2.3.4", "origin_port": 14445}]
    # Chung bộ lọc/khóa IP/panel/báo động với đường chính.
    extra_routes: list = field(default_factory=list)

    def origin_list(self) -> list[tuple[str, int]]:
        if self.origins:
            return [(str(o["host"]), int(o.get("port", self.origin_port)))
                    for o in self.origins]
        return [(self.origin_host, self.origin_port)]

    def validate(self) -> None:
        if not (1 <= self.listen_port <= 65535):
            raise SystemExit(f"listen_port không hợp lệ: {self.listen_port}")
        for host, port in self.origin_list():
            # Giá trị mẫu trong fw_config.example.json phải bị chặn ngay,
            # không để FW chạy với IP/token ai cũng biết.
            if host in ("", "0.0.0.0", "DIEN-IP-VPS-GOC-VAO-DAY"):
                raise SystemExit("Chưa điền IP VPS gốc (origin_host/origins)")
            if not (1 <= port <= 65535):
                raise SystemExit(f"Cổng VPS gốc không hợp lệ: {port}")
        for name in ("max_connections_total", "max_connections_per_ip",
                     "max_new_connections_per_ip_per_minute",
                     "max_connections_per_subnet",
                     "max_new_connections_per_subnet_per_minute",
                     "violations_to_ban", "ban_seconds"):
            if getattr(self, name) <= 0:
                raise SystemExit(f"{name} phải lớn hơn 0")
        if not (1 <= self.workers <= 16):
            raise SystemExit(f"workers phải từ 1 đến 16: {self.workers}")
        for w in self.whitelist:
            try:
                ipaddress.ip_network(w, strict=False)
            except ValueError:
                raise SystemExit(f"whitelist có IP/CIDR sai: {w}")
        route_ports = set()
        for route in self.extra_routes:
            listen_port = int(route.get("listen_port", 0))
            origin_port = int(route.get("origin_port", self.origin_port))
            if not (1 <= listen_port <= 65535) or \
                    listen_port == self.listen_port or \
                    listen_port in route_ports:
                raise SystemExit(
                    f"extra_routes cổng nghe trùng/sai: {listen_port}")
            if route.get("origin_host") in (
                    None, "", "DIEN-IP-VPS-GOC-VAO-DAY"):
                raise SystemExit("extra_routes thiếu origin_host")
            if not (1 <= origin_port <= 65535):
                raise SystemExit(
                    f"extra_routes cổng gốc sai: {origin_port}")
            route_ports.add(listen_port)
        if self.panel_enabled:
            if len(self.panel_token) < 16 or \
                    self.panel_token == "DOI-TOKEN-DAI-IT-NHAT-16-KY-TU":
                raise SystemExit("panel_token phải dài ít nhất 16 ký tự "
                                 "và không phải token mẫu khi bật panel")
            if not (1 <= self.panel_port <= 65535):
                raise SystemExit(f"panel_port không hợp lệ: {self.panel_port}")
            if self.panel_port == self.listen_port:
                raise SystemExit("panel_port trùng cổng game")
        if self.web_enabled:
            if not (1 <= self.web_listen_port <= 65535):
                raise SystemExit("web_listen_port không hợp lệ")
            if self.web_listen_port == self.listen_port:
                raise SystemExit("web_listen_port trùng cổng game")
            if bool(self.web_tls_cert_file) != bool(self.web_tls_key_file):
                raise SystemExit("HTTPS web cần cả file chứng chỉ và khóa")

    @classmethod
    def load(cls, path: str | None) -> "Config":
        cfg = cls()
        if path:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
            unknown = set(data) - {f for f in cfg.__dataclass_fields__}
            if unknown:
                raise SystemExit(f"Config có khóa lạ: {sorted(unknown)}")
            for key, value in data.items():
                setattr(cfg, key, value)
        cfg.validate()
        return cfg


class IpGuard:
    """Giới hạn kết nối theo IP thật + khóa tạm thời khi phá."""

    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.active: dict[str, int] = defaultdict(int)
        self.new_conn: dict[str, deque[float]] = defaultdict(deque)
        self.active_subnet: dict[str, int] = defaultdict(int)
        self.new_conn_subnet: dict[str, deque[float]] = defaultdict(deque)
        self.violations: dict[str, deque[float]] = defaultdict(deque)
        self.banned_until: dict[str, float] = {}
        self.banned_subnets: dict[str, float] = {}
        self.subnet_offenders: dict[str, dict[str, float]] = defaultdict(dict)
        self.ban_history: dict[str, tuple[int, float]] = {}
        self.attack_mode = False
        self.origin_slow = False
        # Firewall gắn callback để đồng bộ nftables/FW dự phòng khi khóa/mở.
        self.ban_callbacks: list = []
        self.unban_callbacks: list = []
        self.blocklist: list = []
        self._blocklist_mtime = 0.0
        self._ban_mtime = 0.0
        self._ban_checked_at = 0.0
        self.whitelist = [ipaddress.ip_network(w, strict=False)
                          for w in cfg.whitelist]
        self._load_bans()
        self.reload_blocklist()

    def reload_blocklist(self) -> None:
        if not self.cfg.blocklist_file:
            self.blocklist = []
            return
        try:
            mtime = os.path.getmtime(self.cfg.blocklist_file)
            if mtime == self._blocklist_mtime and self.blocklist:
                return
            lines = Path(self.cfg.blocklist_file).read_text(
                encoding="utf-8").splitlines()
        except OSError:
            return
        nets = []
        for line in lines:
            line = line.split("#")[0].strip()
            if not line:
                continue
            try:
                nets.append(ipaddress.ip_network(line, strict=False))
            except ValueError:
                log.warning("Blocklist có dòng sai, bỏ qua: %s", line)
        self.blocklist = nets
        self._blocklist_mtime = mtime
        log.info("Nạp blocklist %d dải từ %s", len(nets),
                 self.cfg.blocklist_file)

    def is_blocklisted(self, ip: str) -> bool:
        if not self.blocklist:
            return False
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in net for net in self.blocklist)
        self.whitelist = [ipaddress.ip_network(w, strict=False) for w in cfg.whitelist]
        self._load_bans()

    @staticmethod
    def subnet_of(ip: str) -> str:
        """Dải mạng của IP: /24 với IPv4, /64 với IPv6."""
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return ip
        bits = 24 if addr.version == 4 else 64
        return str(ipaddress.ip_network(f"{ip}/{bits}", strict=False))

    def reload_bans_if_changed(self) -> None:
        """Nhiều tiến trình FW: tiến trình khác khóa IP thì nạp ngay.

        Kiểm tra file tối đa 2 giây một lần, chỉ nạp khi file đổi.
        """
        if not self.cfg.ban_file or self.cfg.workers <= 1:
            return
        now = time.monotonic()
        if now - self._ban_checked_at < 2:
            return
        self._ban_checked_at = now
        try:
            mtime = os.path.getmtime(self.cfg.ban_file)
        except OSError:
            return
        if mtime != self._ban_mtime:
            self._ban_mtime = mtime
            self._load_bans()

    def _load_bans(self) -> None:
        if not self.cfg.ban_file:
            return
        try:
            data = json.loads(Path(self.cfg.ban_file).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        now_wall, now_mono = time.time(), time.monotonic()
        # Định dạng mới {"ips": {...}, "subnets": {...}}, vẫn đọc được
        # định dạng cũ là dict IP -> thời điểm hết khóa.
        ips = data.get("ips", data) if isinstance(data, dict) else {}
        subnets = data.get("subnets", {}) if isinstance(data, dict) else {}
        for ip, expiry in ips.items():
            remaining = float(expiry) - now_wall
            if remaining > 0:
                self.banned_until[ip] = now_mono + remaining
        for subnet, expiry in subnets.items():
            remaining = float(expiry) - now_wall
            if remaining > 0:
                self.banned_subnets[subnet] = now_mono + remaining
        # Lịch sử khóa leo thang giữ qua khởi động lại: phá lại sau khi
        # FW restart vẫn bị khóa lâu hơn, không reset về mức đầu.
        history = data.get("history", {}) if isinstance(data, dict) else {}
        for ip, (count, wall) in history.items():
            age = now_wall - float(wall)
            if age <= 86400:
                self.ban_history[ip] = (int(count), now_mono - age)
        if self.banned_until or self.banned_subnets:
            log.info("Nạp lại %d IP + %d dải đang khóa từ %s",
                     len(self.banned_until), len(self.banned_subnets),
                     self.cfg.ban_file)

    def _save_bans(self) -> None:
        if not self.cfg.ban_file:
            return
        now_wall, now_mono = time.time(), time.monotonic()
        data = {
            "ips": {ip: now_wall + (until - now_mono)
                    for ip, until in self.banned_until.items()
                    if until > now_mono},
            "subnets": {sn: now_wall + (until - now_mono)
                        for sn, until in self.banned_subnets.items()
                        if until > now_mono},
            "history": {ip: [count, now_wall - (now_mono - last)]
                        for ip, (count, last) in self.ban_history.items()
                        if now_mono - last <= 86400},
        }
        try:
            tmp = f"{self.cfg.ban_file}.tmp{os.getpid()}"
            Path(tmp).write_text(json.dumps(data), encoding="utf-8")
            os.replace(tmp, self.cfg.ban_file)
        except OSError as exc:
            log.warning("Không lưu được file khóa IP: %s", exc)

    def is_whitelisted(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in net for net in self.whitelist)

    def check_new_connection(self, ip: str) -> str | None:
        """Trả lý do chặn, hoặc None nếu được vào. Ghi nhận kết nối mới."""
        self.reload_bans_if_changed()
        if self.is_whitelisted(ip):
            return None
        if self.is_blocklisted(ip):
            return "blocklist"
        now = time.monotonic()
        until = self.banned_until.get(ip, 0)
        if until > now:
            return "banned"
        subnet = self.subnet_of(ip)
        if self.banned_subnets.get(subnet, 0) > now:
            return "subnet_banned"
        # Đang bị đánh hoặc VPS gốc đang ì: siết giới hạn một nửa,
        # giữ người đang chơi, người mới vào chậm lại.
        tighten = (self.attack_mode and self.cfg.attack_mode_enabled) \
            or self.origin_slow
        def limit(value: int, floor: int) -> int:
            # Nhiều tiến trình: chia giới hạn cho từng tiến trình để
            # tổng trần vẫn đúng cấu hình, không nhân đôi theo workers.
            per_worker = max(1, -(-value // max(1, self.cfg.workers)))
            return max(floor, per_worker // 2) if tighten else per_worker
        # Vuot tran toc do/dong thoi chi cat ket noi nay, KHONG tinh
        # vi pham khoa IP: client that tu ket noi lai moi 5 giay o man
        # hinh chon server, tinh vi pham la relog binh thuong cung bi
        # khoa (Love 2026-12-31). Khoa IP chi danh cho ket noi rac sai
        # handshake, mo-dong ngay lien tuc va flood du lieu.
        if self.active[ip] >= limit(self.cfg.max_connections_per_ip, 2):
            return "too_many_concurrent"
        window = self.new_conn[ip]
        while window and window[0] <= now - 60:
            window.popleft()
        # Tran 60 siet mot nua con 30/phut, tren muc tu ket noi lai
        # 12/phut cua client + relog, nguoi choi that khong cham tran.
        if len(window) >= limit(
                self.cfg.max_new_connections_per_ip_per_minute, 5):
            return "too_many_new"
        if self.active_subnet[subnet] >= limit(
                self.cfg.max_connections_per_subnet, 10):
            return "too_many_subnet_concurrent"
        subnet_window = self.new_conn_subnet[subnet]
        while subnet_window and subnet_window[0] <= now - 60:
            subnet_window.popleft()
        if len(subnet_window) >= limit(
                self.cfg.max_new_connections_per_subnet_per_minute, 20):
            return "too_many_subnet_new"
        window.append(now)
        subnet_window.append(now)
        return None

    def violation(self, ip: str) -> None:
        if not self.is_whitelisted(ip):
            self._violation(ip, time.monotonic())

    def ban(self, ip: str, seconds: int) -> None:
        """Khóa IP bằng tay từ panel."""
        self.banned_until[ip] = time.monotonic() + seconds
        log.warning("Khóa IP %s trong %ds (panel, khóa tay)", ip, seconds)
        self._save_bans()
        for cb in self.ban_callbacks:
            cb(ip)

    def unban(self, ip: str) -> bool:
        """Mở khóa IP từ panel. Trả True nếu IP đang bị khóa."""
        existed = self.banned_until.pop(ip, None) is not None
        if existed:
            log.info("Mở khóa IP %s (panel)", ip)
            self._save_bans()
            for cb in self.unban_callbacks:
                cb(ip)
        return existed

    def apply_remote_ban(self, ip: str, seconds: int) -> None:
        """Khóa IP theo đồng bộ từ FW dự phòng, không đồng bộ ngược lại."""
        self.banned_until[ip] = time.monotonic() + seconds
        log.warning("Khóa IP %s trong %ds (đồng bộ từ FW dự phòng)",
                    ip, seconds)
        self._save_bans()
        for cb in self.ban_callbacks:
            cb(ip, remote=True)

    def apply_remote_unban(self, ip: str) -> None:
        if self.banned_until.pop(ip, None) is not None:
            log.info("Mở khóa IP %s (đồng bộ từ FW dự phòng)", ip)
            self._save_bans()
            for cb in self.unban_callbacks:
                cb(ip, remote=True)

    def unban_subnet(self, subnet: str) -> bool:
        existed = self.banned_subnets.pop(subnet, None) is not None
        if existed:
            log.info("Mở khóa dải %s (panel)", subnet)
            self._save_bans()
        return existed

    def _violation(self, ip: str, now: float) -> None:
        # Ghi nhận IP phá theo dải: đủ số IP khác nhau cùng dải cùng phá
        # trong 10 phút thì khóa cả dải (botnet cùng một nhà mạng).
        threshold = self.cfg.subnet_ban_distinct_ips
        if threshold > 0:
            subnet = self.subnet_of(ip)
            offenders = self.subnet_offenders[subnet]
            offenders[ip] = now
            for old in [k for k, v in offenders.items() if v <= now - 600]:
                del offenders[old]
            if len(offenders) >= threshold and \
                    self.banned_subnets.get(subnet, 0) <= now:
                self.banned_subnets[subnet] = now + self.cfg.subnet_ban_seconds
                offenders.clear()
                log.warning("Khóa cả dải %s trong %ds (%d IP cùng phá)",
                            subnet, self.cfg.subnet_ban_seconds, threshold)
                self._save_bans()
        window = self.violations[ip]
        while window and window[0] <= now - self.cfg.violation_window_seconds:
            window.popleft()
        window.append(now)
        needed = self.cfg.violations_to_ban
        if self.attack_mode and self.cfg.attack_mode_enabled:
            needed = max(2, needed // 2)
        if len(window) >= needed:
            seconds = self.cfg.ban_seconds
            if self.cfg.ban_escalation:
                count, last = self.ban_history.get(ip, (0, 0.0))
                count = count + 1 if now - last <= 86400 else 1
                self.ban_history[ip] = (count, now)
                seconds = min(self.cfg.max_ban_seconds,
                              seconds * (2 ** (count - 1)))
            self.banned_until[ip] = now + seconds
            window.clear()
            log.warning("Khóa IP %s trong %ds (phá quá ngưỡng)", ip, seconds)
            self._save_bans()
            for cb in self.ban_callbacks:
                cb(ip)

    def connected(self, ip: str) -> None:
        self.active[ip] += 1
        self.active_subnet[self.subnet_of(ip)] += 1

    def disconnected(self, ip: str) -> None:
        self.active[ip] -= 1
        if self.active[ip] <= 0:
            del self.active[ip]
        subnet = self.subnet_of(ip)
        self.active_subnet[subnet] -= 1
        if self.active_subnet[subnet] <= 0:
            del self.active_subnet[subnet]

    def cleanup(self) -> None:
        """Dọn bộ nhớ IP cũ, tránh phình khi bị quét từ nhiều IP."""
        now = time.monotonic()
        for store, span in ((self.new_conn, 60),
                            (self.new_conn_subnet, 60),
                            (self.violations, self.cfg.violation_window_seconds)):
            for ip in [k for k, v in store.items() if not v or v[-1] <= now - span]:
                del store[ip]
        expired = [k for k, v in self.banned_until.items() if v <= now]
        for ip in expired:
            del self.banned_until[ip]
            for cb in self.unban_callbacks:
                cb(ip)
        expired_subnets = [k for k, v in self.banned_subnets.items()
                           if v <= now]
        for subnet in expired_subnets:
            del self.banned_subnets[subnet]
        if expired or expired_subnets:
            self._save_bans()


PANEL_HTML = """<!DOCTYPE html>
<html lang="vi"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Panel FW Đậu Thần Online</title>
<style>
body{font-family:system-ui,sans-serif;margin:16px;background:#0f1f1a;color:#e8f5ee}
h1{font-size:20px} h2{font-size:16px;margin-top:24px}
table{border-collapse:collapse;width:100%;max-width:860px}
td,th{border:1px solid #2c4a3e;padding:6px 10px;text-align:left;font-size:14px}
button{background:#1d7a4f;color:#fff;border:0;border-radius:6px;padding:5px 12px;cursor:pointer}
button.red{background:#b03a2e} input{padding:6px;border-radius:6px;border:1px solid #2c4a3e}
.card{background:#16302a;border-radius:10px;padding:14px;max-width:860px}
</style></head><body>
<h1>Panel FW Đậu Thần Online</h1>
<div id="attack" style="display:none;background:#7a1f1f;border-radius:10px;
padding:14px;max-width:860px;margin-bottom:12px">
<b>Đang có dấu hiệu bị DDoS</b> — <span id="attackDetail"></span>
Kết nối rác đang bị cắt tại FW, VPS gốc không nhận chúng.
</div>
<div class="card">
<label>Token panel: <input id="token" type="password" size="32"></label>
<button onclick="saveToken()">Lưu token</button>
<span id="msg"></span>
<p>Đang online: <b id="online">-</b> · Tổng kết nối: <b id="seen">-</b>
· Rác bị cắt: <b id="junk">-</b> · IP đang khóa: <b id="bannedCount">-</b></p>
<p>VPS gốc: <b id="originHealth">chưa kiểm tra</b> ·
Website: <b id="webHealth">chưa kiểm tra</b> ·
Web đã chặn: <b id="webBlocked">0</b> ·
<button onclick="clearWebCache()">Xóa cache web</button></p>
<p>Bảo trì: <b id="maintenanceState">tắt</b>
<button id="maintenanceBtn" onclick="toggleMaintenance()">Bật bảo trì</button></p>
</div>
<h2>Khóa IP bằng tay</h2>
<div class="card">
<input id="banIp" placeholder="IP cần khóa" size="18">
<input id="banMinutes" type="number" value="60" min="1" style="width:80px"> phút
<button class="red" onclick="ban()">Khóa IP</button>
</div>
<h2>30 phút gần nhất (xanh: vào được, đỏ: rác bị cắt)</h2>
<div class="card"><div id="chart" style="display:flex;align-items:flex-end;gap:2px;height:90px"></div>
<div id="chartNote" style="font-size:12px;opacity:.8"></div></div>
<h2>IP phá nhiều nhất gần đây</h2>
<table><thead><tr><th>IP</th><th>Rác</th><th>Vượt giới hạn</th><th>Flood</th><th></th></tr></thead>
<tbody id="offenders"></tbody></table>
<h2>Đang online</h2>
<table><thead><tr><th>IP</th><th>Thời gian</th><th>Gửi lên</th><th>Tải xuống</th><th></th></tr></thead>
<tbody id="conns"></tbody></table>
<h2>IP đang bị khóa</h2>
<table><thead><tr><th>IP</th><th>Còn lại</th><th></th></tr></thead>
<tbody id="banned"></tbody></table>
<h2>Dải mạng đang bị khóa</h2>
<table><thead><tr><th>Dải</th><th>Còn lại</th><th></th></tr></thead>
<tbody id="bannedSubnets"></tbody></table>
<script>
const $=id=>document.getElementById(id);
$('token').value=sessionStorage.getItem('fwToken')||'';
function saveToken(){sessionStorage.setItem('fwToken',$('token').value);refresh();}
async function api(path,body){
  const r=await fetch(path,{method:body?'POST':'GET',
    headers:{'X-Panel-Token':sessionStorage.getItem('fwToken')||'',
             'Content-Type':'application/json'},
    body:body?JSON.stringify(body):undefined});
  const d=await r.json();
  if(!r.ok)throw new Error(d.error||r.status);
  return d;
}
function fmtTime(s){return Math.floor(s/60)+' phút '+(s%60)+' giây';}
function fmtBytes(b){return b>1048576?(b/1048576).toFixed(1)+' MB':Math.round(b/1024)+' KB';}
function row(cells,btnText,btnClass,onclick){
  const tr=document.createElement('tr');
  cells.forEach(t=>{const td=document.createElement('td');td.textContent=t;tr.appendChild(td);});
  const td=document.createElement('td');
  if(btnText){const b=document.createElement('button');b.textContent=btnText;
    if(btnClass)b.className=btnClass;b.onclick=onclick;td.appendChild(b);}
  tr.appendChild(td);return tr;
}
async function ban(){
  try{await api('/api/ban',{ip:$('banIp').value.trim(),
    minutes:parseInt($('banMinutes').value)});$('msg').textContent='Đã khóa.';refresh();}
  catch(e){$('msg').textContent=e.message;}
}
async function clearWebCache(){
  try{await api('/api/web_cache_clear',{});$('msg').textContent='Đã xóa cache web.';}
  catch(e){$('msg').textContent=e.message;}
}
async function toggleMaintenance(){
  try{const d=await api('/api/status');
    await api('/api/maintenance',{on:!d.maintenance});refresh();}
  catch(e){$('msg').textContent=e.message;}
}
async function refresh(){
  try{
    const d=await api('/api/status');
    $('msg').textContent='';
    $('online').textContent=d.online;
    $('seen').textContent=d.stats.seen||0;
    $('junk').textContent=d.stats.drop_junk||0;
    $('bannedCount').textContent=d.banned.length;
    const oh=d.origin_health||{};
    $('originHealth').textContent=oh.up===null||oh.up===undefined?
      'chưa kiểm tra':(oh.up?'sống ('+oh.latency_ms+'ms)':'CHẾT');
    const wh=d.web_health||{};
    $('webHealth').textContent=wh.up===null||wh.up===undefined?
      'chưa kiểm tra':(wh.up?'sống ('+wh.latency_ms+'ms)':'CHẾT');
    const web=d.web||{};
    $('webBlocked').textContent=Object.keys(web)
      .filter(k=>k.startsWith('web_drop'))
      .reduce((sum,k)=>sum+web[k],0);
    $('maintenanceState').textContent=d.maintenance?'ĐANG BẬT':'tắt';
    $('maintenanceBtn').textContent=d.maintenance?'Tắt bảo trì':'Bật bảo trì';
    const atk=d.attack;
    $('attack').style.display=atk.active?'block':'none';
    if(atk.active)$('attackDetail').textContent=
      atk.junk_last_2_minutes+' kết nối rác, '+atk.new_last_2_minutes+
      ' kết nối mới trong 2 phút gần nhất.';
    const chart=$('chart');chart.textContent='';
    const max=Math.max(1,...d.history.map(h=>h.accepted+h.junk));
    d.history.forEach(h=>{
      const col=document.createElement('div');
      col.style.cssText='flex:1;display:flex;flex-direction:column;justify-content:flex-end;height:100%';
      col.title=h.time+' vào '+h.accepted+', rác '+h.junk;
      const junk=document.createElement('div');
      junk.style.cssText='background:#e05252;height:'+(h.junk/max*100)+'%';
      const ok=document.createElement('div');
      ok.style.cssText='background:#2ea36b;height:'+(h.accepted/max*100)+'%';
      col.appendChild(junk);col.appendChild(ok);chart.appendChild(col);
    });
    $('chartNote').textContent='Cao nhất '+max+' kết nối/phút trong 30 phút qua.';
    const off=$('offenders');off.textContent='';
    d.top_offenders.forEach(o=>off.appendChild(row(
      [o.ip,o.junk,o.dropped,o.flood],'Khóa IP','red',
      async()=>{await api('/api/ban',{ip:o.ip,minutes:60});refresh();})));
    const conns=$('conns');conns.textContent='';
    d.connections.forEach(c=>conns.appendChild(row(
      [c.ip,fmtTime(c.seconds),fmtBytes(c.bytes_up),fmtBytes(c.bytes_down)],
      'Khóa IP','red',async()=>{await api('/api/ban',{ip:c.ip,minutes:60});refresh();})));
    const banned=$('banned');banned.textContent='';
    d.banned.forEach(b=>banned.appendChild(row(
      [b.ip,fmtTime(b.remaining_seconds)],'Mở khóa','',
      async()=>{await api('/api/unban',{ip:b.ip});refresh();})));
    const bs=$('bannedSubnets');bs.textContent='';
    (d.banned_subnets||[]).forEach(b=>bs.appendChild(row(
      [b.subnet,fmtTime(b.remaining_seconds)],'Mở khóa dải','',
      async()=>{await api('/api/unban_subnet',{subnet:b.subnet});refresh();})));
  }catch(e){$('msg').textContent=e.message;}
}
refresh();setInterval(refresh,5000);
</script></body></html>
"""


class Firewall:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.guard = IpGuard(cfg)
        self.total_active = 0
        self.stats = defaultdict(int)
        self.started_at = time.monotonic()
        # Kết nối đang online, để panel xem và đá/khóa theo IP.
        self.connections: dict[int, dict] = {}
        self._next_conn_id = 0
        # Thống kê theo từng phút (giữ 60 phút) để panel vẽ biểu đồ
        # và nhận biết đang bị DDoS. offenders: IP phá nhiều nhất gần đây.
        self.buckets: deque[dict] = deque(maxlen=60)
        self.offenders: dict[str, dict] = {}
        # Kết nối đang chờ gói đầu (chưa qua handshake).
        self.pending_per_ip: dict[str, int] = defaultdict(int)
        self.pending_total = 0
        self._last_alert: dict[str, float] = {}
        # Test gắn runner giả vào đây; thật thì gọi lệnh nft.
        self.nft_runner = None
        if cfg.nft_ban_sync:
            self.guard.ban_callbacks.append(
                lambda ip, remote=False: self._nft_sync(ip, add=True))
            self.guard.unban_callbacks.append(
                lambda ip, remote=False: self._nft_sync(ip, add=False))
        if cfg.peer_fw_url:
            self.guard.ban_callbacks.append(
                lambda ip, remote=False: None if remote
                else self._peer_sync(ip, add=True))
            self.guard.unban_callbacks.append(
                lambda ip, remote=False: None if remote
                else self._peer_sync(ip, add=False))
        self.maintenance = False
        self.panel_failures: dict[str, list[float]] = defaultdict(list)
        self.origin_health = {"up": None, "latency_ms": None}
        self._health_checked_at = 0.0
        self._origin_pool: list[tuple] = []
        self._origin_pool_task = None
        self._origin_pool_wake = None
        self._attack_started_at: float | None = None
        self._attack_peak_junk = 0
        self.config_path: str | None = None
        # Lá chắn web: đếm request theo IP + cache file tĩnh.
        self.web_requests: dict[str, deque[float]] = defaultdict(deque)
        self.web_sensitive: dict[str, deque[float]] = defaultdict(deque)
        self.web_health = {"up": None, "latency_ms": None}
        self.web_offenders: Counter = Counter()
        self.web_download: dict[str, tuple[int, int]] = {}
        self.origin_slow = False
        self._maintenance_auto = False
        # Gốc/website tắt trong giờ bảo trì là chuyện đã hẹn trước:
        # không báo động giả, nhưng hết bảo trì mà vẫn tắt thì báo ngay.
        self._origin_down_alert_pending = False
        self._web_down_alert_pending = False
        self._summary_day = time.strftime("%Y-%m-%d")
        self._day_start_stats = dict(self.stats)
        self.web_cache: dict[str, tuple[float, bytes, bytes]] = {}
        self.web_cache_bytes = 0

    def _peer_sync(self, ip: str, add: bool) -> None:
        """Báo FW dự phòng khóa/mở cùng IP này."""
        url = self.cfg.peer_fw_url.rstrip("/") + \
            ("/peer/ban" if add else "/peer/unban")
        seconds = int(self.guard.banned_until.get(ip, 0)
                      - time.monotonic()) if add else 0
        payload = json.dumps({"ip": ip, "seconds": max(seconds, 60)}).encode()
        def send() -> None:
            req = urllib.request.Request(
                url, data=payload,
                headers={"Content-Type": "application/json",
                         "X-Peer-Token": self.cfg.peer_fw_token})
            try:
                urllib.request.urlopen(req, timeout=5).close()
            except OSError as exc:
                log.warning("Đồng bộ FW dự phòng lỗi: %s", exc)
        try:
            asyncio.get_running_loop().run_in_executor(None, send)
        except RuntimeError:
            pass

    async def handle_peer(self, reader: asyncio.StreamReader,
                          writer: asyncio.StreamWriter) -> None:
        """Cổng nhận đồng bộ khóa IP từ FW dự phòng (token bắt buộc)."""
        try:
            raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
            lines = raw.decode("iso-8859-1").split("\r\n")
            method, path = lines[0].split(" ")[:2]
            headers = {}
            for line in lines[1:]:
                if ":" in line:
                    key, value = line.split(":", 1)
                    headers[key.strip().lower()] = value.strip()
            length = int(headers.get("content-length", "0") or 0)
            body = await asyncio.wait_for(
                reader.readexactly(length), 5) if length else b""
            def send(code: int, data: dict) -> None:
                content = json.dumps(data).encode()
                writer.write(f"HTTP/1.1 {code} X\r\nContent-Type: "
                             "application/json\r\nContent-Length: "
                             f"{len(content)}\r\nConnection: close\r\n\r\n"
                             .encode() + content)
            if len(self.cfg.peer_fw_token) < 16 or not hmac.compare_digest(
                    headers.get("x-peer-token", ""), self.cfg.peer_fw_token):
                send(401, {"error": "Sai token đồng bộ"})
                return
            data = json.loads(body or b"{}")
            ip = str(ipaddress.ip_address(str(data.get("ip", ""))))
            if method == "POST" and path == "/peer/ban":
                seconds = min(max(int(data.get("seconds", 300)), 60), 86400)
                self.guard.apply_remote_ban(ip, seconds)
                self.kick_ip(ip)
                send(200, {"ok": True})
            elif method == "POST" and path == "/peer/unban":
                self.guard.apply_remote_unban(ip)
                send(200, {"ok": True})
            else:
                send(404, {"error": "Không có trang này"})
        except (asyncio.TimeoutError, asyncio.IncompleteReadError,
                asyncio.LimitOverrunError, ConnectionError, ValueError):
            pass
        finally:
            writer.close()

    def _nft_sync(self, ip: str, add: bool) -> None:
        """Đẩy IP khóa xuống nftables: nhân Linux cắt từ gói đầu tiên."""
        action = "add" if add else "delete"
        nft_set = "banned_ips6" if ":" in ip else "banned_ips"
        args = ["nft", action, "element", "inet", "fw_dau_than",
                nft_set, "{", ip, "}"]
        async def run() -> None:
            try:
                if self.nft_runner is not None:
                    await self.nft_runner(args)
                    return
                proc = await asyncio.create_subprocess_exec(
                    *args, stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.DEVNULL)
                await proc.wait()
            except OSError as exc:
                log.warning("Đồng bộ nftables lỗi (%s %s): %s", action, ip, exc)
        try:
            asyncio.get_running_loop().create_task(run())
        except RuntimeError:
            pass

    def _alert(self, event: str, text: str) -> None:
        """Gửi webhook báo sự kiện, có chống spam theo từng loại."""
        url = self.cfg.alert_webhook_url
        email_ready = bool(self.cfg.alert_email_to
                           and self.cfg.alert_smtp_user
                           and self.cfg.alert_smtp_password)
        if not url and not email_ready and not (
                self.cfg.telegram_bot_token and self.cfg.telegram_chat_id):
            return
        now = time.monotonic()
        if now - self._last_alert.get(event, -1e9) < \
                self.cfg.alert_cooldown_seconds:
            return
        self._last_alert[event] = now
        payload = json.dumps({"event": event, "text": text,
                              "content": text}).encode()
        def send() -> None:
            if url:
                req = urllib.request.Request(
                    url, data=payload,
                    headers={"Content-Type": "application/json"})
                try:
                    urllib.request.urlopen(req, timeout=5).close()
                except OSError as exc:
                    log.warning("Gửi webhook cảnh báo lỗi: %s", exc)
            if self.cfg.telegram_bot_token and self.cfg.telegram_chat_id:
                tg_url = (f"{self.cfg.telegram_api_base.rstrip('/')}"
                          f"/bot{self.cfg.telegram_bot_token}/sendMessage")
                tg_payload = json.dumps(
                    {"chat_id": self.cfg.telegram_chat_id,
                     "text": text}).encode()
                req = urllib.request.Request(
                    tg_url, data=tg_payload,
                    headers={"Content-Type": "application/json"})
                try:
                    urllib.request.urlopen(req, timeout=5).close()
                except OSError as exc:
                    log.warning("Gửi Telegram cảnh báo lỗi: %s", exc)
            if email_ready:
                msg = EmailMessage()
                msg["From"] = self.cfg.alert_smtp_user
                msg["To"] = self.cfg.alert_email_to
                msg["Subject"] = "FW Đậu Thần: " + text.split(": ", 1)[-1][:80]
                msg.set_content(text + "\n\n-- FW Đậu Thần Online")
                try:
                    with smtplib.SMTP(self.cfg.alert_smtp_host,
                                      self.cfg.alert_smtp_port,
                                      timeout=10) as smtp:
                        smtp.starttls()
                        smtp.login(self.cfg.alert_smtp_user,
                                   self.cfg.alert_smtp_password)
                        smtp.send_message(msg)
                except (OSError, smtplib.SMTPException) as exc:
                    log.warning("Gửi email cảnh báo lỗi: %s", exc)
        try:
            asyncio.get_running_loop().run_in_executor(None, send)
        except RuntimeError:
            pass

    def _refresh_attack_mode(self) -> None:
        status = self.attack_status()
        active = status["active"]
        if active:
            self._attack_peak_junk = max(
                self._attack_peak_junk, status["junk_last_2_minutes"])
        if active and not self.guard.attack_mode:
            self.guard.attack_mode = True
            self._attack_started_at = time.time()
            self._attack_peak_junk = status["junk_last_2_minutes"]
            log.warning("BẬT chế độ chống đánh: siết giới hạn xuống một nửa")
            self._alert("attack_start",
                        "FW Đậu Thần: đang bị DDoS, đã bật chế độ siết "
                        "giới hạn. Mở panel xem IP phá nhiều nhất.")
        elif not active and self.guard.attack_mode:
            self.guard.attack_mode = False
            log.info("Hết dấu hiệu bị đánh, nới giới hạn lại bình thường")
            self._write_attack_report()
            self._alert("attack_end",
                        "FW Đậu Thần: hết dấu hiệu bị DDoS, giới hạn "
                        "đã về bình thường.")

    def _write_attack_report(self) -> None:
        if not self.cfg.attack_report_file:
            return
        report = {
            "started": time.strftime(
                "%Y-%m-%d %H:%M:%S",
                time.localtime(self._attack_started_at or time.time())),
            "ended": time.strftime("%Y-%m-%d %H:%M:%S"),
            "peak_junk_2_minutes": self._attack_peak_junk,
            "top_offenders": [
                {k: o[k] for k in ("ip", "junk", "dropped", "flood")}
                for o in self.top_offenders()],
            "banned_ips": len(self.guard.banned_until),
            "banned_subnets": len(self.guard.banned_subnets),
        }
        try:
            with open(self.cfg.attack_report_file, "a",
                      encoding="utf-8") as fh:
                fh.write(json.dumps(report, ensure_ascii=False) + "\n")
        except OSError as exc:
            log.warning("Không ghi được báo cáo đợt đánh: %s", exc)

    def _bucket(self) -> dict:
        minute = int(time.time() // 60)
        if not self.buckets or self.buckets[-1]["minute"] != minute:
            self.buckets.append({"minute": minute, "seen": 0, "junk": 0,
                                 "accepted": 0, "dropped": 0, "flood": 0,
                                 "bytes_up": 0, "bytes_down": 0})
        return self.buckets[-1]

    def _count(self, name: str, ip: str | None = None, amount: int = 1) -> None:
        self.stats[name] += amount
        bucket = self._bucket()
        key = {"seen": "seen", "accepted": "accepted", "drop_junk": "junk",
               "drop_upload_flood": "flood", "bytes_up": "bytes_up",
               "bytes_down": "bytes_down"}.get(name)
        if key:
            bucket[key] += amount
        elif name.startswith("drop_"):
            bucket["dropped"] += amount
        if ip and name in ("drop_junk", "drop_upload_flood") or \
                ip and name.startswith("drop_too_many"):
            rec = self.offenders.setdefault(
                ip, {"junk": 0, "dropped": 0, "flood": 0, "last": 0.0})
            if name == "drop_junk":
                rec["junk"] += amount
            elif name == "drop_upload_flood":
                rec["flood"] += amount
            else:
                rec["dropped"] += amount
            rec["last"] = time.monotonic()
        if name == "seen" or name.startswith("drop_"):
            self._refresh_attack_mode()

    def attack_status(self) -> dict:
        """Đang bị đánh không, dựa trên 2 phút gần nhất."""
        self._bucket()
        recent = list(self.buckets)[-2:]
        junk = sum(b["junk"] + b["dropped"] + b["flood"] for b in recent)
        seen = sum(b["seen"] for b in recent)
        active = junk >= self.cfg.attack_alert_junk_per_minute or \
            seen >= self.cfg.attack_alert_new_per_minute
        return {"active": active, "junk_last_2_minutes": junk,
                "new_last_2_minutes": seen,
                "junk_threshold": self.cfg.attack_alert_junk_per_minute,
                "new_threshold": self.cfg.attack_alert_new_per_minute}

    def history(self, minutes: int = 30) -> list[dict]:
        self._bucket()
        by_minute = {b["minute"]: b for b in self.buckets}
        now_minute = int(time.time() // 60)
        result = []
        for minute in range(now_minute - minutes + 1, now_minute + 1):
            b = by_minute.get(minute)
            result.append({
                "time": time.strftime("%H:%M", time.localtime(minute * 60)),
                "seen": b["seen"] if b else 0,
                "junk": (b["junk"] + b["dropped"] + b["flood"]) if b else 0,
                "accepted": b["accepted"] if b else 0})
        return result

    def top_offenders(self, limit: int = 10) -> list[dict]:
        now = time.monotonic()
        for ip in [k for k, v in self.offenders.items()
                   if now - v["last"] > 600]:
            del self.offenders[ip]
        ranked = sorted(
            self.offenders.items(),
            key=lambda kv: kv[1]["junk"] + kv[1]["dropped"] + kv[1]["flood"],
            reverse=True)[:limit]
        return [{"ip": ip, **rec, "last_seconds_ago": int(now - rec["last"])}
                for ip, rec in ranked
                if rec["junk"] + rec["dropped"] + rec["flood"] > 0]

    def kick_ip(self, ip: str) -> int:
        """Đá mọi kết nối đang online của một IP. Trả số kết nối đã đá."""
        kicked = 0
        for conn in list(self.connections.values()):
            if conn["ip"] == ip:
                conn["writer"].close()
                conn["origin_writer"].close()
                kicked += 1
        if kicked:
            log.warning("Đá %d kết nối của IP %s (panel)", kicked, ip)
        return kicked

    async def read_first_packet(self, reader: asyncio.StreamReader) -> bytes | None:
        """Đọc và kiểm tra gói đầu tiên. None = kết nối rác, cắt luôn."""
        timeout = self.cfg.first_packet_timeout_seconds
        if self.guard.attack_mode and self.cfg.attack_mode_enabled:
            timeout = max(1.5, timeout / 2)
        try:
            head = await asyncio.wait_for(reader.readexactly(3), timeout)
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError):
            return None
        if head == HANDSHAKE:
            return head
        if head == b"DTS":
            # Byte chọn server: DTSV + version 01 + id 01/02, rồi
            # handshake cũ. Sai version/id/handshake = rác.
            try:
                rest = await asyncio.wait_for(reader.readexactly(6), timeout)
            except (asyncio.TimeoutError, asyncio.IncompleteReadError,
                    ConnectionError):
                return None
            if rest[0:1] != b"V" or rest[1] != 1 or rest[2] not in (1, 2) \
                    or rest[3:6] != HANDSHAKE:
                return None
            return head + rest
        if self.cfg.allow_websocket and head == b"GET":
            # WebGL: đọc nốt header HTTP, phải có Upgrade: websocket.
            try:
                rest = await asyncio.wait_for(
                    reader.readuntil(b"\r\n\r\n"), timeout)
            except (asyncio.TimeoutError, asyncio.IncompleteReadError,
                    asyncio.LimitOverrunError, ConnectionError):
                return None
            header = head + rest
            if len(header) > 64 * 1024:
                return None
            if b"upgrade:" in header.lower() and b"websocket" in header.lower():
                # ?sv=1|2 chọn server; không có sv = Server 1; sv sai cắt.
                request_line = header.split(b"\r\n", 1)[0]
                if b"sv=" in request_line:
                    sv = request_line.split(b"sv=", 1)[1].split(b"&")[0] \
                        .split(b" ")[0]
                    if sv not in (b"1", b"2"):
                        return None
                return header
            return None
        if not self.cfg.strict_handshake and head[0] == HANDSHAKE[0]:
            size = int.from_bytes(head[1:3], "big")
            if size > 4096:
                return None
            try:
                data = await asyncio.wait_for(reader.readexactly(size), timeout) if size else b""
            except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError):
                return None
            return head + data
        return None

    def _ensure_origin_pool(self) -> None:
        if self.cfg.origin_pool_size <= 0:
            return
        if self._origin_pool_task is None or self._origin_pool_task.done():
            self._origin_pool_task = asyncio.create_task(
                self._origin_pool_loop())

    async def _origin_pool_loop(self) -> None:
        """Giữ sẵn vài kết nối tới máy gốc chính, bù lại khi bị lấy."""
        host, port = self.cfg.origin_list()[0]
        while True:
            # Bỏ kết nối hồ đã cũ quá 20s hoặc đã đóng phía gốc.
            now = time.monotonic()
            fresh = []
            for reader, writer, created in self._origin_pool:
                if writer.is_closing() or now - created > 20:
                    writer.close()
                else:
                    fresh.append((reader, writer, created))
            self._origin_pool = fresh
            while len(self._origin_pool) < self.cfg.origin_pool_size:
                try:
                    reader, writer = await asyncio.wait_for(
                        asyncio.open_connection(host, port),
                        self.cfg.origin_connect_timeout_seconds)
                    tune_socket(writer)
                    self._origin_pool.append(
                        (reader, writer, time.monotonic()))
                except (OSError, asyncio.TimeoutError):
                    break
            # Bị lấy kết nối là bù ngay, không chờ hết nhịp 2s.
            if self._origin_pool_wake is None:
                self._origin_pool_wake = asyncio.Event()
            try:
                await asyncio.wait_for(self._origin_pool_wake.wait(), 2)
            except asyncio.TimeoutError:
                pass
            self._origin_pool_wake.clear()

    def _take_pooled_origin(self):
        now = time.monotonic()
        while self._origin_pool:
            reader, writer, created = self._origin_pool.pop()
            if writer.is_closing() or now - created > 20:
                writer.close()
                continue
            # Máy gốc có thể đã đóng kết nối hồ đang chờ (idle timeout):
            # liếc thử, thấy đóng hoặc có dữ liệu lạ thì bỏ, lấy cái khác.
            try:
                fd = os.dup(writer.transport.get_extra_info("socket").fileno())
                probe = socket.socket(fileno=fd)
                try:
                    peeked = probe.recv(
                        1, socket.MSG_PEEK | socket.MSG_DONTWAIT)
                finally:
                    probe.close()
                if peeked == b"":
                    writer.close()
                    continue
            except BlockingIOError:
                pass  # Chưa có dữ liệu, kết nối còn sống.
            except (OSError, AttributeError):
                writer.close()
                continue
            else:
                writer.close()
                continue
            self.stats["origin_pool_hit"] += 1
            if self._origin_pool_wake is not None:
                self._origin_pool_wake.set()
            return reader, writer
        return None, None

    async def connect_origin(self, origins=None):
        """Nối VPS gốc, máy chính chết thì thử máy dự phòng theo thứ tự.

        Mỗi gốc thử lại 1 lần sau 0,3s: origin vừa restart hoặc rớt gói
        thoáng qua không làm người chơi thật bị đá oan.
        """
        origins = origins or self.cfg.origin_list()
        if origins == self.cfg.origin_list():
            self._ensure_origin_pool()
            reader, writer = self._take_pooled_origin()
            if writer is not None:
                return reader, writer
        for index, (host, port) in enumerate(origins):
            for attempt in range(2):
                try:
                    reader, writer = await asyncio.wait_for(
                        asyncio.open_connection(host, port),
                        self.cfg.origin_connect_timeout_seconds)
                    tune_socket(writer)
                    if index > 0:
                        self.stats["origin_failover"] += 1
                        log.warning("VPS gốc chính không nối được, "
                                    "kết nối mới chuyển sang dự phòng %s:%d", host, port)
                        self._alert("origin_failover",
                                    "FW Đậu Thần: VPS gốc chính không nối "
                                    "được, đã chuyển kết nối mới sang máy "
                                    "dự phòng.")
                    return reader, writer
                except (OSError, asyncio.TimeoutError):
                    if attempt == 0:
                        await asyncio.sleep(0.3)
                    continue
        return None, None

    async def handle(self, reader: asyncio.StreamReader,
                     writer: asyncio.StreamWriter,
                     route: dict | None = None) -> None:
        peer = writer.get_extra_info("peername") or ("?", 0)
        tune_socket(writer)
        client_ip, client_port = str(peer[0]), int(peer[1])
        self._count("seen")
        try:
            if self.maintenance and not self.guard.is_whitelisted(client_ip):
                # Bảo trì: người đang chơi giữ nguyên, người mới chưa vào.
                self._count("drop_maintenance", client_ip)
                return
            if self.total_active >= -(-self.cfg.max_connections_total
                                       // max(1, self.cfg.workers)):
                self._count("drop_total_cap", client_ip)
                return
            reason = self.guard.check_new_connection(client_ip)
            if reason:
                self._count(f"drop_{reason}", client_ip)
                return
            if not self.guard.is_whitelisted(client_ip) and (
                    self.pending_per_ip[client_ip]
                    >= self.cfg.max_pending_handshakes_per_ip
                    or self.pending_total
                    >= self.cfg.max_pending_handshakes_total):
                self._count("drop_pending_limit", client_ip)
                self.guard.violation(client_ip)
                return
            self.pending_per_ip[client_ip] += 1
            self.pending_total += 1
            try:
                first = await self.read_first_packet(reader)
            finally:
                self.pending_per_ip[client_ip] -= 1
                if self.pending_per_ip[client_ip] <= 0:
                    del self.pending_per_ip[client_ip]
                self.pending_total -= 1
            if first is None:
                self._count("drop_junk", client_ip)
                self.guard.violation(client_ip)
                return
            route_origins = None
            if route:
                route_origins = [(str(route["origin_host"]),
                                  int(route.get("origin_port",
                                                self.cfg.origin_port)))]
            origin_reader, origin_writer = await self.connect_origin(
                route_origins)
            if origin_writer is None:
                self.stats["origin_down"] += 1
                log.error("Không nối được VPS gốc nào trong %s",
                          route_origins or self.cfg.origin_list())
                return
            self.total_active += 1
            self.guard.connected(client_ip)
            self._count("accepted")
            started = time.monotonic()
            self._next_conn_id += 1
            conn_id = self._next_conn_id
            conn = {"ip": client_ip, "port": client_port, "started": started,
                    "writer": writer, "origin_writer": origin_writer,
                    "bytes_up": 0, "bytes_down": 0}
            self.connections[conn_id] = conn
            try:
                if self.cfg.proxy_protocol:
                    local = writer.get_extra_info("sockname") or ("0.0.0.0", self.cfg.listen_port)
                    proto = "TCP6" if ":" in client_ip else "TCP4"
                    origin_writer.write(
                        f"PROXY {proto} {client_ip} {local[0]} {client_port} {local[1]}\r\n"
                        .encode("ascii"))
                origin_writer.write(first)
                await origin_writer.drain()
                reason = await self._relay(reader, writer, origin_reader,
                                           origin_writer, client_ip, conn)
                if reason == "upload_flood":
                    self._count("drop_upload_flood", client_ip)
                    self.guard.violation(client_ip)
                elif reason == "idle":
                    self.stats["drop_idle"] += 1
                elif reason == "slow_read":
                    self.stats["drop_slow_read"] += 1
                elif time.monotonic() - started < self.cfg.short_connection_seconds:
                    # Mở rồi đóng ngay liên tục là dấu hiệu bot phá,
                    # người chơi thật rớt mạng vài lần không sao vì
                    # ngưỡng khóa tính theo số lần trong một phút.
                    self.stats["short_connections"] += 1
                    self.guard.violation(client_ip)
            finally:
                self.connections.pop(conn_id, None)
                self.total_active -= 1
                self.guard.disconnected(client_ip)
                origin_writer.close()
        except (ConnectionError, asyncio.CancelledError):
            pass
        finally:
            writer.close()

    async def _relay(self, client_r, client_w, origin_r, origin_w,
                     client_ip: str, conn: dict | None = None) -> str:
        """Chuyển dữ liệu hai chiều. Trả lý do kết thúc kết nối."""
        last_activity = [time.monotonic()]
        idle_limit = self.cfg.idle_timeout_seconds
        # Token bucket chặn flood gửi lên: client game thật gửi gói nhỏ,
        # gửi vượt tốc độ này sustained là bot phá hoặc client lỗi.
        rate = self.cfg.max_upload_kb_per_second * 1024
        burst = max(self.cfg.upload_burst_kb * 1024, rate)
        bucket = {"tokens": float(burst), "at": time.monotonic()}
        whitelisted = self.guard.is_whitelisted(client_ip)

        def upload_allowed(size: int) -> bool:
            if rate <= 0 or whitelisted:
                return True
            now = time.monotonic()
            bucket["tokens"] = min(burst, bucket["tokens"]
                                    + (now - bucket["at"]) * rate)
            bucket["at"] = now
            if size > bucket["tokens"]:
                return False
            bucket["tokens"] -= size
            return True

        async def copy(src, dst, is_upload: bool) -> str:
            try:
                while True:
                    if idle_limit > 0:
                        try:
                            data = await asyncio.wait_for(
                                src.read(256 * 1024), 5)
                        except asyncio.TimeoutError:
                            if time.monotonic() - last_activity[0] > idle_limit:
                                return "idle"
                            continue
                    else:
                        # Không idle timeout: đọc thẳng, không dựng timer
                        # cho từng gói, gói tới là chuyển ngay.
                        data = await src.read(256 * 1024)
                    if not data:
                        return "closed"
                    last_activity[0] = time.monotonic()
                    if is_upload:
                        if not upload_allowed(len(data)):
                            return "upload_flood"
                        self._count("bytes_up", amount=len(data))
                        if conn is not None:
                            conn["bytes_up"] += len(data)
                    else:
                        self._count("bytes_down", amount=len(data))
                        if conn is not None:
                            conn["bytes_down"] += len(data)
                    dst.write(data)
                    # Chỉ chờ xả khi bộ đệm phình quá 512KB: tải data
                    # (TaiData vài MB) không bị khựng theo từng chunk,
                    # client đọc chậm vẫn bị drain_timeout cắt.
                    if dst.transport.get_write_buffer_size() > 512 * 1024:
                        try:
                            await asyncio.wait_for(
                                dst.drain(), self.cfg.drain_timeout_seconds)
                        except asyncio.TimeoutError:
                            return "slow_read"
            except (ConnectionError, asyncio.CancelledError):
                return "closed"
            finally:
                try:
                    dst.write_eof()
                except (ConnectionError, OSError, RuntimeError):
                    pass

        tasks = [asyncio.create_task(copy(client_r, origin_w, True)),
                 asyncio.create_task(copy(origin_r, client_w, False))]
        done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        reason = done.pop().result() if done else "closed"
        if reason in ("upload_flood", "idle", "slow_read"):
            # Phá hoặc treo: cắt cả hai chiều ngay, không chờ xả dữ liệu.
            for task in pending:
                task.cancel()
            return reason
        # Một chiều đã đóng: cho chiều còn lại tối đa 10s xả nốt dữ liệu
        # (ví dụ gói cuối server gửi trước khi ngắt), rồi cắt hẳn.
        if pending:
            await asyncio.wait(pending, timeout=10)
            for task in pending:
                task.cancel()
        return reason

    # ---------- Lá chắn website ----------
    WEB_BAD_PATHS = ("/.env", "/.git", "/wp-admin", "/wp-login",
                     "/phpmyadmin", "/pma", "/config.php", "/.svn",
                     "/vendor/", "/.aws", "/backup", "/dump.sql")
    WEB_BAD_PATTERNS = ("union select", "union+select", "<script",
                        "onerror=", "javascript:", "../", "..\\",
                        "' or '1'='1", "sleep(", "benchmark(")
    WEB_CACHE_EXT = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".css",
                     ".js", ".ico", ".svg", ".woff", ".woff2")

    def _web_blocked_reason(self, method: str, path: str,
                            headers: dict) -> str | None:
        if method not in ("GET", "POST", "HEAD", "OPTIONS"):
            return "method"
        decoded = urllib.parse.unquote(path).lower()
        if any(decoded.startswith(p) or p in decoded
               for p in self.WEB_BAD_PATHS):
            return "bad_path"
        if any(p in decoded for p in self.WEB_BAD_PATTERNS):
            return "bad_pattern"
        ua = headers.get("user-agent", "")
        if not ua or any(bot in ua.lower() for bot in
                         ("sqlmap", "nikto", "nmap", "masscan", "zgrab",
                          "python-requests", "curl/", "wget/")):
            # Trình duyệt thật luôn có User-Agent; công cụ quét thì chặn.
            # WebGL/API của game đi qua cổng game, không qua đường này.
            if not decoded.startswith("/api/"):
                return "bad_agent"
        return None

    def _web_download_add(self, client_ip: str, nbytes: int) -> None:
        minute = int(time.time() // 60)
        bucket, total = self.web_download.get(client_ip, (minute, 0))
        if bucket != minute:
            bucket, total = minute, 0
        self.web_download[client_ip] = (bucket, total + nbytes)

    def _web_download_over(self, client_ip: str) -> bool:
        cap = self.cfg.web_max_download_mb_per_ip_per_minute
        if cap <= 0:
            return False
        minute = int(time.time() // 60)
        bucket, total = self.web_download.get(client_ip, (minute, 0))
        return bucket == minute and total > cap * 1024 * 1024

    def _check_maintenance_windows(self) -> None:
        """Lịch bảo trì tự động hằng ngày, ví dụ 04:00-04:10."""
        if not self.cfg.maintenance_windows:
            return
        now = time.localtime()
        minutes = now.tm_hour * 60 + now.tm_min
        inside = False
        for window in self.cfg.maintenance_windows:
            try:
                start, end = window.split("-")
                sh, sm = start.split(":")
                eh, em = end.split(":")
                inside = inside or (int(sh) * 60 + int(sm) <= minutes
                                    < int(eh) * 60 + int(em))
            except ValueError:
                continue
        if inside and not self.maintenance:
            self.maintenance = True
            self._maintenance_auto = True
            # Bảo trì theo lịch là việc thường lệ mỗi đêm: chỉ ghi log,
            # không gửi email/Telegram đánh thức admin lúc 3h30 sáng.
            log.warning("Vào giờ bảo trì tự động")
        elif not inside and self._maintenance_auto:
            self.maintenance = False
            self._maintenance_auto = False
            log.warning("Hết giờ bảo trì tự động, mở cửa lại")

    def _check_daily_summary(self) -> None:
        """Qua ngày mới: tổng kết hôm qua, ghi file + báo Telegram."""
        today = time.strftime("%Y-%m-%d")
        if today == self._summary_day:
            return
        diff = {key: value - self._day_start_stats.get(key, 0)
                for key, value in self.stats.items()}
        summary = {"date": self._summary_day,
                   "players_seen": diff.get("seen", 0),
                   "junk_cut": sum(v for k, v in diff.items()
                                   if k.startswith("drop_")),
                   "web_requests": diff.get("web_seen", 0),
                   "web_blocked": sum(v for k, v in diff.items()
                                      if k.startswith("web_drop")),
                   "banned_ips_now": len(self.guard.banned_until)}
        if self.cfg.daily_summary_file:
            try:
                with open(self.cfg.daily_summary_file, "a",
                          encoding="utf-8") as fh:
                    fh.write(json.dumps(summary, ensure_ascii=False) + "\n")
            except OSError:
                log.exception("Không ghi được báo cáo ngày")
        self._alert("daily_summary",
                    f"FW Đậu Thần tổng kết {summary['date']}: "
                    f"{summary['players_seen']} lượt vào game, "
                    f"cắt {summary['junk_cut']} kết nối rác, "
                    f"web {summary['web_requests']} lượt, "
                    f"chặn {summary['web_blocked']} request xấu.")
        self._summary_day = today
        self._day_start_stats = dict(self.stats)
        self.web_offenders.clear()

    def _web_drop(self, name: str, client_ip: str) -> None:
        """Chặn request web xấu: tính luôn vào bộ nhận biết bị đánh,
        web bị spam dồn dập cũng bật chế độ chống đánh cho cả game."""
        self.stats[name] += 1
        self.web_offenders[client_ip] += 1
        self._count("drop_web_blocked", client_ip)

    async def handle_web(self, reader: asyncio.StreamReader,
                         writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("?", 0)
        client_ip = str(peer[0])
        is_tls = writer.get_extra_info("ssl_object") is not None

        def send_simple(code: int, text: str) -> None:
            body = (f"<!DOCTYPE html><html lang=vi><meta charset=utf-8>"
                    f"<title>Đậu Thần Online</title><body style='font-family:"
                    f"sans-serif;text-align:center;padding:40px'>"
                    f"<h1>{text}</h1></body></html>").encode()
            writer.write(f"HTTP/1.1 {code} X\r\nContent-Type: text/html; "
                         f"charset=utf-8\r\nContent-Length: {len(body)}\r\n"
                         "Connection: close\r\n\r\n".encode() + body)

        try:
            self.stats["web_seen"] += 1
            if not self.guard.is_whitelisted(client_ip):
                now = time.monotonic()
                if self.guard.banned_until.get(client_ip, 0) > now or \
                        self.guard.is_blocklisted(client_ip):
                    self._web_drop("web_drop_banned", client_ip)
                    send_simple(403, "IP của bạn đang bị khóa")
                    return
                if self.maintenance:
                    send_simple(503, "Đậu Thần Online đang bảo trì, "
                                     "quay lại sau nhé")
                    return
                window = self.web_requests[client_ip]
                while window and window[0] <= now - 60:
                    window.popleft()
                limit = self.cfg.web_max_requests_per_ip_per_minute
                if self.guard.attack_mode and self.cfg.attack_mode_enabled:
                    limit = max(30, limit // 2)
                if len(window) >= limit:
                    self._web_drop("web_drop_rate", client_ip)
                    self.guard.violation(client_ip)
                    send_simple(429, "Bạn truy cập quá nhanh, "
                                     "chờ một chút rồi thử lại")
                    return
                window.append(now)
                if self._web_download_over(client_ip):
                    self._web_drop("web_drop_download_cap", client_ip)
                    send_simple(429, "Bạn tải quá nhiều, "
                                     "chờ một chút rồi thử lại")
                    return
            try:
                raw = await asyncio.wait_for(
                    reader.readuntil(b"\r\n\r\n"),
                    self.cfg.web_header_timeout_seconds)
            except (asyncio.TimeoutError, asyncio.IncompleteReadError,
                    asyncio.LimitOverrunError, ConnectionError):
                self._web_drop("web_drop_slow", client_ip)
                return
            if len(raw) > 32 * 1024:
                self.stats["web_drop_big_header"] += 1
                send_simple(431, "Yêu cầu không hợp lệ")
                return
            lines = raw.decode("iso-8859-1").split("\r\n")
            parts = lines[0].split(" ")
            if len(parts) < 2:
                send_simple(400, "Yêu cầu không hợp lệ")
                return
            method, path = parts[0].upper(), parts[1]
            headers = {}
            for line in lines[1:]:
                if ":" in line:
                    key, value = line.split(":", 1)
                    headers[key.strip().lower()] = value.strip()
            reason = None if self.guard.is_whitelisted(client_ip) else \
                self._web_blocked_reason(method, path, headers)
            if reason:
                self._web_drop(f"web_drop_{reason}", client_ip)
                self.guard.violation(client_ip)
                send_simple(403, "Yêu cầu bị chặn")
                return
            # Đường nhạy cảm: chống dò mật khẩu/spam đăng ký/nạp.
            sensitive = method == "POST" and any(
                key in path.lower() for key in
                ("login", "register", "forgot", "change-password",
                 "doi-mat-khau", "nap", "deposit", "giftcode"))
            if sensitive and not self.guard.is_whitelisted(client_ip):
                now = time.monotonic()
                window = self.web_sensitive[client_ip]
                while window and window[0] <= now - 60:
                    window.popleft()
                limit = self.cfg.web_sensitive_max_per_ip_per_minute
                if self.guard.attack_mode and self.cfg.attack_mode_enabled:
                    limit = max(5, limit // 2)
                if len(window) >= limit:
                    self._web_drop("web_drop_sensitive_rate", client_ip)
                    self.guard.violation(client_ip)
                    send_simple(429, "Bạn thao tác quá nhanh, "
                                     "chờ một chút rồi thử lại")
                    return
                window.append(now)
            body = b""
            if "transfer-encoding" in headers:
                send_simple(411, "Yêu cầu không hợp lệ")
                return
            length = int(headers.get("content-length", "0") or 0)
            if length > self.cfg.web_max_body_mb * 1024 * 1024:
                self._web_drop("web_drop_big_body", client_ip)
                self.guard.violation(client_ip)
                send_simple(413, "Dữ liệu gửi lên quá lớn")
                return
            if length:
                body = await asyncio.wait_for(
                    reader.readexactly(length), 30)
            # Cache file tĩnh: ảnh/css/js lấy từ RAM FW, đỡ tải gốc.
            cache_key = path.split("?")[0].lower()
            cacheable = method == "GET" and \
                cache_key.endswith(self.WEB_CACHE_EXT)
            if cacheable and self.cfg.web_cache_mb > 0:
                hit = self.web_cache.get(path)
                if hit and hit[0] > time.monotonic():
                    self.stats["web_cache_hit"] += 1
                    self._web_download_add(client_ip, len(hit[2]))
                    writer.write(hit[1] + hit[2])
                    await writer.drain()
                    return
            origin_host = self.cfg.web_origin_host or \
                self.cfg.origin_list()[0][0]
            try:
                o_reader, o_writer = await asyncio.wait_for(
                    asyncio.open_connection(origin_host,
                                            self.cfg.web_origin_port), 5)
            except (OSError, asyncio.TimeoutError):
                self.stats["web_origin_down"] += 1
                send_simple(502, "Máy chủ đang bận, thử lại sau nhé")
                return
            try:
                skip = {"connection", "keep-alive", "proxy-connection",
                        "x-forwarded-for", "x-real-ip", "x-forwarded-proto"}
                out = [f"{method} {path} HTTP/1.1"]
                for key, value in headers.items():
                    if key not in skip:
                        out.append(f"{key}: {value}")
                out.append(f"x-forwarded-for: {client_ip}")
                out.append(f"x-real-ip: {client_ip}")
                out.append("x-forwarded-proto: "
                           + ("https" if is_tls else "http"))
                out.append("connection: close")
                o_writer.write(("\r\n".join(out) + "\r\n\r\n").encode(
                    "iso-8859-1") + body)
                await o_writer.drain()
                if headers.get("upgrade", "").lower() == "websocket":
                    # WebGL chơi trên web: chuyển tiếp hai chiều nguyên vẹn.
                    self.stats["web_websocket"] += 1
                    await self._relay_raw(reader, writer, o_reader, o_writer)
                    return
                resp_head = await asyncio.wait_for(
                    o_reader.readuntil(b"\r\n\r\n"), 15)
                resp_lines = resp_head.decode("iso-8859-1").split("\r\n")
                status_line = resp_lines[0]
                resp_headers = {}
                kept = []
                for line in resp_lines[1:]:
                    if ":" in line:
                        key, value = line.split(":", 1)
                        key = key.strip().lower()
                        resp_headers[key] = value.strip()
                        if key not in ("connection", "server",
                                       "x-powered-by"):
                            kept.append(line)
                kept.append("connection: close")
                kept.append("x-content-type-options: nosniff")
                kept.append("x-frame-options: SAMEORIGIN")
                kept.append("referrer-policy: strict-origin-when-cross-origin")
                if is_tls:
                    kept.append("strict-transport-security: "
                                "max-age=31536000")
                out_head = ("\r\n".join([status_line] + kept)
                            + "\r\n\r\n").encode("iso-8859-1")
                resp_len = int(resp_headers.get("content-length", "-1"))
                ctype = resp_headers.get("content-type", "")
                can_gzip = "gzip" in headers.get("accept-encoding", "") \
                    and "content-encoding" not in resp_headers \
                    and any(t in ctype for t in
                            ("text/", "javascript", "json")) \
                    and 1024 <= resp_len <= 2 * 1024 * 1024
                if can_gzip:
                    data = await asyncio.wait_for(
                        o_reader.readexactly(resp_len), 30)
                    packed = gzip.compress(data, compresslevel=6)
                    kept_gz = [line for line in kept
                               if not line.lower().startswith(
                                   "content-length:")]
                    kept_gz.append("content-encoding: gzip")
                    kept_gz.append(f"content-length: {len(packed)}")
                    writer.write(("\r\n".join([status_line] + kept_gz)
                                  + "\r\n\r\n").encode("iso-8859-1")
                                 + packed)
                    await writer.drain()
                    self._web_download_add(client_ip, len(packed))
                    self.stats["web_gzip"] += 1
                    self.stats["web_ok"] += 1
                    return
                can_cache = cacheable and "200" in status_line and \
                    0 <= resp_len <= 5 * 1024 * 1024 and \
                    "set-cookie" not in resp_headers and \
                    self.cfg.web_cache_mb > 0
                if can_cache:
                    data = await asyncio.wait_for(
                        o_reader.readexactly(resp_len), 30) if resp_len else b""
                    if self.web_cache_bytes + len(data) <= \
                            self.cfg.web_cache_mb * 1024 * 1024:
                        old = self.web_cache.pop(path, None)
                        if old:
                            self.web_cache_bytes -= len(old[2])
                        self.web_cache[path] = (
                            time.monotonic()
                            + self.cfg.web_cache_ttl_seconds,
                            out_head, data)
                        self.web_cache_bytes += len(data)
                    self._web_download_add(client_ip, len(data))
                    writer.write(out_head + data)
                    await writer.drain()
                else:
                    writer.write(out_head)
                    await writer.drain()
                    while True:
                        chunk = await asyncio.wait_for(
                            o_reader.read(64 * 1024), 60)
                        if not chunk:
                            break
                        self._web_download_add(client_ip, len(chunk))
                        writer.write(chunk)
                        await writer.drain()
                self.stats["web_ok"] += 1
            finally:
                o_writer.close()
        except (ConnectionError, asyncio.CancelledError, ValueError,
                asyncio.TimeoutError, asyncio.IncompleteReadError,
                asyncio.LimitOverrunError):
            pass
        finally:
            try:
                await writer.drain()
            except (ConnectionError, RuntimeError):
                pass
            writer.close()

    async def _relay_raw(self, client_r, client_w, origin_r, origin_w):
        async def copy(src, dst):
            try:
                while True:
                    data = await src.read(64 * 1024)
                    if not data:
                        break
                    dst.write(data)
                    await dst.drain()
            except (ConnectionError, asyncio.CancelledError):
                pass
            finally:
                try:
                    dst.write_eof()
                except (ConnectionError, OSError, RuntimeError):
                    pass
        tasks = [asyncio.create_task(copy(client_r, origin_w)),
                 asyncio.create_task(copy(origin_r, client_w))]
        done, pending = await asyncio.wait(
            tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()

    async def handle_web_redirect(self, reader, writer) -> None:
        """Cổng HTTP chỉ chuyển hướng sang HTTPS."""
        try:
            raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
            lines = raw.decode("iso-8859-1").split("\r\n")
            path = lines[0].split(" ")[1] if len(lines[0].split(" ")) > 1 \
                else "/"
            host = ""
            for line in lines[1:]:
                if line.lower().startswith("host:"):
                    host = line.split(":", 1)[1].strip().split(":")[0]
            writer.write(f"HTTP/1.1 301 Moved\r\nLocation: "
                         f"https://{host}{path}\r\nContent-Length: 0\r\n"
                         "Connection: close\r\n\r\n".encode())
            await writer.drain()
        except (asyncio.TimeoutError, asyncio.IncompleteReadError,
                asyncio.LimitOverrunError, ConnectionError):
            pass
        finally:
            writer.close()

    # ---------- Panel quản lý ----------
    def panel_status(self) -> dict:
        """Trạng thái cho panel. Tuyệt đối không chứa IP VPS gốc."""
        now = time.monotonic()
        return {
            "online": self.total_active,
            "uptime_seconds": int(now - self.started_at),
            "stats": dict(self.stats),
            "attack": self.attack_status(),
            "history": self.history(),
            "top_offenders": self.top_offenders(),
            "connections": [
                {"ip": c["ip"], "port": c["port"],
                 "seconds": int(now - c["started"]),
                 "bytes_up": c["bytes_up"], "bytes_down": c["bytes_down"]}
                for c in self.connections.values()],
            "banned": [
                {"ip": ip, "remaining_seconds": int(until - now)}
                for ip, until in sorted(self.guard.banned_until.items())
                if until > now],
            "banned_subnets": [
                {"subnet": sn, "remaining_seconds": int(until - now)}
                for sn, until in sorted(self.guard.banned_subnets.items())
                if until > now],
            "attack_mode": self.guard.attack_mode,
            "maintenance": self.maintenance,
            "origin_health": self.origin_health,
            "web": {k: v for k, v in self.stats.items()
                    if k.startswith("web_")},
            "web_health": self.web_health,
            "web_cache_files": len(self.web_cache),
            "top_web_offenders": [
                {"ip": ip, "blocked": count}
                for ip, count in self.web_offenders.most_common(5)],
            "origin_slow": self.origin_slow,
            "extra_routes": [
                {"name": r.get("name", "route"),
                 "listen_port": int(r.get("listen_port", 0))}
                for r in self.cfg.extra_routes],
        }

    async def handle_panel(self, reader: asyncio.StreamReader,
                           writer: asyncio.StreamWriter) -> None:
        try:
            raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
            if len(raw) > 16 * 1024:
                return
            lines = raw.decode("iso-8859-1").split("\r\n")
            method, path = lines[0].split(" ")[:2]
            headers = {}
            for line in lines[1:]:
                if ":" in line:
                    key, value = line.split(":", 1)
                    headers[key.strip().lower()] = value.strip()
            body = b""
            length = int(headers.get("content-length", "0") or 0)
            if length > 4096:
                return
            if length:
                body = await asyncio.wait_for(reader.readexactly(length), 5)

            def send(code: int, content: bytes, content_type: str) -> None:
                writer.write(
                    f"HTTP/1.1 {code} X\r\nContent-Type: {content_type}\r\n"
                    f"Content-Length: {len(content)}\r\nConnection: close\r\n"
                    "Cache-Control: no-store\r\n"
                    "X-Content-Type-Options: nosniff\r\n\r\n".encode()
                    + content)

            def send_json(code: int, data: dict) -> None:
                send(code, json.dumps(data, ensure_ascii=False).encode(),
                     "application/json; charset=utf-8")

            if method == "GET" and path == "/":
                send(200, PANEL_HTML.encode(), "text/html; charset=utf-8")
                return
            token = headers.get("x-panel-token", "")
            peer = writer.get_extra_info("peername") or ("?", 0)
            peer_ip = str(peer[0])
            now = time.monotonic()
            failures = [t for t in self.panel_failures[peer_ip]
                        if t > now - 300]
            self.panel_failures[peer_ip] = failures
            if len(failures) >= 5:
                send_json(429, {"error": "Sai token nhiều lần, "
                                         "thử lại sau ít phút"})
                return
            if not hmac.compare_digest(token, self.cfg.panel_token):
                failures.append(now)
                send_json(401, {"error": "Sai token panel"})
                return
            self.panel_failures.pop(peer_ip, None)
            if method == "POST" and path == "/api/web_cache_clear":
                cleared = len(self.web_cache)
                self.web_cache.clear()
                self.web_cache_bytes = 0
                send_json(200, {"ok": True, "cleared": cleared})
                return
            if method == "POST" and path == "/api/maintenance":
                data = json.loads(body or b"{}")
                self.maintenance = bool(data.get("on"))
                log.warning("Chế độ bảo trì: %s (panel)",
                            "BẬT" if self.maintenance else "TẮT")
                send_json(200, {"ok": True, "maintenance": self.maintenance})
                return
            if method == "GET" and path == "/api/status":
                send_json(200, self.panel_status())
                return
            if method == "POST" and path == "/api/unban_subnet":
                try:
                    data = json.loads(body or b"{}")
                    subnet = str(ipaddress.ip_network(
                        str(data.get("subnet", "")), strict=False))
                except (ValueError, TypeError):
                    send_json(400, {"error": "Dải mạng không hợp lệ"})
                    return
                send_json(200, {"ok": True, "unbanned_subnet": subnet,
                                "was_banned": self.guard.unban_subnet(subnet)})
                return
            if method == "POST" and path in ("/api/ban", "/api/unban", "/api/kick"):
                try:
                    data = json.loads(body or b"{}")
                    ip = str(ipaddress.ip_address(str(data.get("ip", ""))))
                except (ValueError, TypeError):
                    send_json(400, {"error": "IP không hợp lệ"})
                    return
                if path == "/api/ban":
                    minutes = int(data.get("minutes", 60))
                    if not (1 <= minutes <= 60 * 24 * 30):
                        send_json(400, {"error": "Số phút khóa không hợp lệ"})
                        return
                    self.guard.ban(ip, minutes * 60)
                    kicked = self.kick_ip(ip)
                    send_json(200, {"ok": True, "banned": ip,
                                    "minutes": minutes, "kicked": kicked})
                elif path == "/api/unban":
                    send_json(200, {"ok": True, "unbanned": ip,
                                    "was_banned": self.guard.unban(ip)})
                else:
                    send_json(200, {"ok": True, "kicked": self.kick_ip(ip)})
                return
            send_json(404, {"error": "Không có trang này"})
        except (asyncio.TimeoutError, asyncio.IncompleteReadError,
                asyncio.LimitOverrunError, ConnectionError, ValueError):
            pass
        finally:
            writer.close()

    def write_status(self) -> None:
        if not self.cfg.status_file:
            return
        now = time.monotonic()
        data = {
            "time": time.strftime("%Y-%m-%d %H:%M:%S"),
            "online": self.total_active,
            "stats": dict(self.stats),
            "banned_ips": sorted(ip for ip, until in self.guard.banned_until.items()
                                  if until > now),
            "origins": [f"{h}:{p}" for h, p in self.cfg.origin_list()],
        }
        try:
            tmp = f"{self.cfg.status_file}.tmp{os.getpid()}"
            Path(tmp).write_text(json.dumps(data, ensure_ascii=False, indent=2),
                                 encoding="utf-8")
            os.replace(tmp, self.cfg.status_file)
        except OSError as exc:
            log.warning("Không ghi được file trạng thái: %s", exc)

    def _health_alert(self, pending_attr: str, previous, up: bool,
                      down_event: str, down_text: str,
                      up_event: str, up_text: str) -> None:
        """Báo gốc/website chết-sống lại, trừ lúc đang bảo trì.

        Server bảo trì 03:30 tắt hẳn rồi 03:35 tự bật lại là lịch đã hẹn,
        không phải sự cố: trong giờ bảo trì không báo "chết" rồi "sống
        lại" mỗi đêm. Nhưng hết bảo trì mà vẫn chưa lên thì phải báo
        ngay ở lần kiểm tra đầu tiên sau giờ bảo trì, không im luôn.
        """
        if self.maintenance:
            setattr(self, pending_attr, not up)
            return
        pending = getattr(self, pending_attr)
        if not up and (previous is True or pending):
            self._alert(down_event, down_text)
        elif up and previous is False and not pending:
            self._alert(up_event, up_text)
        setattr(self, pending_attr, False)

    async def check_origin_health(self) -> dict:
        """Kiểm tra VPS gốc chính còn sống không, đo độ trễ kết nối."""
        host, port = self.cfg.origin_list()[0]
        started = time.monotonic()
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), 3)
            writer.close()
            health = {"up": True,
                      "latency_ms": int((time.monotonic() - started) * 1000)}
        except (OSError, asyncio.TimeoutError):
            health = {"up": False, "latency_ms": None}
        previous = self.origin_health.get("up")
        self.origin_health = health
        slow = bool(health["up"] and (health["latency_ms"] or 0) > 300)
        if slow and not self.guard.origin_slow:
            log.warning("VPS gốc phản hồi chậm (%dms), siết người mới",
                        health["latency_ms"])
        self.guard.origin_slow = slow
        self.origin_slow = slow
        self._health_checked_at = time.monotonic()
        self._health_alert(
            "_origin_down_alert_pending", previous, health["up"],
            "origin_down", "FW Đậu Thần: VPS gốc chính KHÔNG nối được!",
            "origin_up", "FW Đậu Thần: VPS gốc chính đã sống lại.")
        if self.cfg.web_enabled:
            await self.check_web_health()
        return health

    async def check_web_health(self) -> dict:
        host = self.cfg.web_origin_host or self.cfg.origin_list()[0][0]
        started = time.monotonic()
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(host, self.cfg.web_origin_port), 3)
            writer.close()
            health = {"up": True,
                      "latency_ms": int((time.monotonic() - started) * 1000)}
        except (OSError, asyncio.TimeoutError):
            health = {"up": False, "latency_ms": None}
        previous = self.web_health.get("up")
        self.web_health = health
        self._health_alert(
            "_web_down_alert_pending", previous, health["up"],
            "web_down", "FW Đậu Thần: website trên VPS gốc KHÔNG nối được!",
            "web_up", "FW Đậu Thần: website đã sống lại.")
        return health

    def reload_config(self) -> list[str]:
        """Nạp lại config không ngắt người đang chơi (SIGHUP)."""
        if not self.config_path:
            return []
        new_cfg = Config.load(self.config_path)
        changed = []
        keep = ("listen_host", "listen_port", "panel_host", "panel_port",
                "peer_listen_host", "peer_listen_port")
        for name in self.cfg.__dataclass_fields__:
            if name in keep:
                continue
            if getattr(self.cfg, name) != getattr(new_cfg, name):
                changed.append(name)
                setattr(self.cfg, name, getattr(new_cfg, name))
        self.guard.whitelist = [ipaddress.ip_network(w, strict=False)
                                for w in self.cfg.whitelist]
        self.guard._blocklist_mtime = 0.0
        self.guard.reload_blocklist()
        if changed:
            log.info("Nạp lại config, thay đổi: %s", ", ".join(changed))
        return changed

    async def stats_loop(self) -> None:
        while True:
            await asyncio.sleep(max(5, self.cfg.status_interval_seconds))
            self.guard.cleanup()
            self.guard.reload_blocklist()
            self._refresh_attack_mode()
            if self.cfg.origin_health_check_seconds > 0 and \
                    time.monotonic() - self._health_checked_at >= \
                    self.cfg.origin_health_check_seconds:
                await self.check_origin_health()
            self.write_status()
            health = self.origin_health or {}
            origin_state = ("chưa kiểm" if health.get("up") is None else
                            f"sống {health.get('latency_ms')}ms"
                            if health.get("up") else "CHẾT")
            log.info("Đang online qua FW: %d | tổng kết nối: %d | qua được: %d | "
                     "rác bị cắt: %d | vượt giới hạn: %d | flood gửi lên: %d | "
                     "IP đang khóa: %d | gốc: %s | tải xuống %.1fMB, gửi lên %.1fMB",
                     self.total_active, self.stats["seen"], self.stats["accepted"],
                     self.stats["drop_junk"],
                     self.stats["drop_too_many_new"] + self.stats["drop_too_many_concurrent"]
                     + self.stats["drop_too_many_subnet_new"]
                     + self.stats["drop_too_many_subnet_concurrent"],
                     self.stats["drop_upload_flood"],
                     len(self.guard.banned_until), origin_state,
                     self.stats.get("bytes_down", 0) / 1048576,
                     self.stats.get("bytes_up", 0) / 1048576)


async def main() -> None:
    parser = argparse.ArgumentParser(description="FW Đậu Thần Online")
    parser.add_argument("--config", help="Đường dẫn fw_config.json")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")
    cfg = Config.load(args.config)
    fw = Firewall(cfg)
    fw.config_path = args.config
    reuse_port = cfg.workers > 1 and hasattr(socket, "SO_REUSEPORT")
    server = await asyncio.start_server(fw.handle, cfg.listen_host, cfg.listen_port,
                                        backlog=4096, reuse_address=True,
                                        reuse_port=reuse_port)
    log.info("FW nghe %s:%d -> VPS gốc %s (PROXY protocol: %s)",
             cfg.listen_host, cfg.listen_port,
             ", ".join(f"{h}:{p}" for h, p in cfg.origin_list()),
             "bật" if cfg.proxy_protocol else "tắt")
    route_servers = []
    for route in cfg.extra_routes:
        def make_handler(r=route):
            async def handler(reader, writer):
                await fw.handle(reader, writer, route=r)
            return handler
        route_server = await asyncio.start_server(
            make_handler(), cfg.listen_host, int(route["listen_port"]),
            backlog=4096, reuse_address=True, reuse_port=reuse_port)
        route_servers.append(route_server)
        log.info("FW đường %s nghe %s:%d -> gốc %s:%d",
                 route.get("name", "route"), cfg.listen_host,
                 int(route["listen_port"]), route["origin_host"],
                 int(route.get("origin_port", cfg.origin_port)))
    stats_task = asyncio.create_task(fw.stats_loop())
    fw._ensure_origin_pool()
    panel_server = None
    if cfg.panel_enabled:
        panel_server = await asyncio.start_server(
            fw.handle_panel, cfg.panel_host, cfg.panel_port, reuse_address=True)
        log.info("Panel quản lý nghe %s:%d (vào qua SSH tunnel)",
                 cfg.panel_host, cfg.panel_port)
        if cfg.panel_host not in ("127.0.0.1", "::1", "localhost"):
            log.warning("Panel đang mở ra ngoài %s — nên để 127.0.0.1 "
                        "và vào qua SSH tunnel cho an toàn", cfg.panel_host)
    peer_server = None
    if cfg.peer_listen_port:
        peer_server = await asyncio.start_server(
            fw.handle_peer, cfg.peer_listen_host, cfg.peer_listen_port,
            reuse_address=True)
        log.info("Cổng đồng bộ FW dự phòng nghe %s:%d",
                 cfg.peer_listen_host, cfg.peer_listen_port)
    web_server = None
    redirect_server = None
    if cfg.web_enabled:
        ssl_ctx = None
        if cfg.web_tls_cert_file:
            ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ssl_ctx.load_cert_chain(cfg.web_tls_cert_file,
                                    cfg.web_tls_key_file)
            ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        web_server = await asyncio.start_server(
            fw.handle_web, cfg.web_listen_host, cfg.web_listen_port,
            backlog=4096, reuse_address=True, ssl=ssl_ctx)
        log.info("Lá chắn website nghe %s:%d (%s) -> web gốc %s:%d",
                 cfg.web_listen_host, cfg.web_listen_port,
                 "HTTPS" if ssl_ctx else "HTTP",
                 cfg.web_origin_host or cfg.origin_list()[0][0],
                 cfg.web_origin_port)
        if cfg.web_http_redirect_port:
            redirect_server = await asyncio.start_server(
                fw.handle_web_redirect, cfg.web_listen_host,
                cfg.web_http_redirect_port, reuse_address=True)
            log.info("Cổng chuyển hướng HTTP->HTTPS nghe %d",
                     cfg.web_http_redirect_port)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:  # Windows
            pass
    if hasattr(signal, "SIGHUP"):
        try:
            loop.add_signal_handler(signal.SIGHUP, fw.reload_config)
        except NotImplementedError:
            pass
    try:
        await stop.wait()
    finally:
        stats_task.cancel()
        for route_server in route_servers:
            route_server.close()
            await route_server.wait_closed()
        if web_server is not None:
            web_server.close()
            await web_server.wait_closed()
        if redirect_server is not None:
            redirect_server.close()
            await redirect_server.wait_closed()
        if peer_server is not None:
            peer_server.close()
            await peer_server.wait_closed()
        if panel_server is not None:
            panel_server.close()
            await panel_server.wait_closed()
        server.close()
        await server.wait_closed()
        log.info("FW đã dừng")


def run_supervisor(workers: int) -> int:
    """Đẻ N tiến trình FW cùng cổng, tiến trình chết thì dựng lại."""
    import subprocess
    env = dict(os.environ, FW_WORKER_CHILD="1")
    children = []
    stopping = False

    def spawn():
        return subprocess.Popen(
            [sys.executable, os.path.abspath(__file__)] + sys.argv[1:],
            env=env)

    def handle_signal(signum, frame):
        nonlocal stopping
        stopping = True
        for child in children:
            if child.poll() is None:
                child.terminate()

    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, handle_signal)
    children = [spawn() for _ in range(workers)]
    print(f"FW chạy {workers} tiến trình cùng cổng", flush=True)
    while not stopping:
        time.sleep(1)
        for i, child in enumerate(children):
            if child.poll() is not None and not stopping:
                print(f"Tiến trình FW {i} chết (mã {child.returncode}), "
                      "dựng lại", flush=True)
                children[i] = spawn()
    for child in children:
        try:
            child.wait(timeout=10)
        except Exception:
            child.kill()
    return 0


if __name__ == "__main__":
    # Đọc trước workers trong config để quyết định đẻ tiến trình con.
    _workers = 1
    if os.environ.get("FW_WORKER_CHILD") != "1" and "--config" in sys.argv:
        try:
            _cfg_path = sys.argv[sys.argv.index("--config") + 1]
            _workers = int(json.loads(
                Path(_cfg_path).read_text(encoding="utf-8")
            ).get("workers", 1))
        except (OSError, ValueError, IndexError):
            _workers = 1
    if _workers > 1:
        sys.exit(run_supervisor(_workers))
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        sys.exit(0)
