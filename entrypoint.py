#!/usr/bin/env python3
"""Entrypoint Docker FW Đậu Thần: sinh config từ biến môi trường rồi exec FW.

Bắt buộc: ORIGIN_HOST (IP/domain server gốc).
Tùy chọn: PORT hoặc LISTEN_PORT (mặc định 14445), ORIGIN_PORT (14445),
PROXY_PROTOCOL (false), MAX_CONNECTIONS_PER_IP (15),
MAX_NEW_CONNECTIONS_PER_IP_PER_MINUTE (20), WHITELIST (IP/CIDR cách nhau
dấu phẩy), MAINTENANCE_WINDOWS (mặc định 03:30-03:35, trống để tắt),
ALERT_WEBHOOK_URL, ALERT_EMAIL_TO/ALERT_SMTP_USER/ALERT_SMTP_PASSWORD,
TELEGRAM_BOT_TOKEN/TELEGRAM_CHAT_ID.
Panel/web tắt vì Altare free chỉ có 1 cổng TCP cho game.
"""
import json
import os
import sys
from pathlib import Path


def env_bool(name, default=False):
    value = os.environ.get(name)
    if value is None or value == "":
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


def env_int(name, default):
    value = os.environ.get(name)
    return int(value) if value not in (None, "") else default


def state_dir():
    for candidate in ("/data", "/tmp"):
        path = Path(candidate)
        try:
            path.mkdir(parents=True, exist_ok=True)
            probe = path / ".fw-write-test"
            probe.write_text("ok", encoding="utf-8")
            probe.unlink()
            return path
        except OSError:
            continue
    return Path("/tmp")


def build_config(origin_host, listen_port, data):
    whitelist = [x.strip() for x in os.environ.get("WHITELIST", "").split(",")
                 if x.strip()]
    maintenance = os.environ.get("MAINTENANCE_WINDOWS", "03:30-03:35")
    return {
        "listen_host": "0.0.0.0",
        "listen_port": listen_port,
        "origin_host": origin_host,
        "origin_port": env_int("ORIGIN_PORT", 14445),
        "proxy_protocol": env_bool("PROXY_PROTOCOL", False),
        "strict_handshake": True,
        "allow_websocket": True,
        # Tran tong 4000 chia 2 worker = 2000/worker (truoc mac dinh 1000
        # chia 2 = 500/worker, nghen quanh 500 nguoi).
        "max_connections_total": env_int("MAX_CONNECTIONS_TOTAL", 4000),
        "max_connections_per_ip": env_int("MAX_CONNECTIONS_PER_IP", 15),
        # 60/phut/IP: client tu ket noi lai 12/phut o man hinh chon
        # server + relog, tran 20 cu khoa nham nguoi choi that.
        "max_new_connections_per_ip_per_minute": env_int(
            "MAX_NEW_CONNECTIONS_PER_IP_PER_MINUTE", 60),
        "violations_to_ban": env_int("VIOLATIONS_TO_BAN", 60),
        "ban_file": str(data / "fw-bans.json"),
        "status_file": str(data / "fw-status.json"),
        "status_interval_seconds": 60,
        # Canh sức khỏe máy gốc mặc định 30s: gốc chết/sống lại là
        # cảnh báo ngay (trừ giờ bảo trì), log mỗi phút hiện độ trễ.
        "origin_health_check_seconds": env_int(
            "ORIGIN_HEALTH_CHECK_SECONDS", 30),
        "origin_pool_size": env_int("ORIGIN_POOL_SIZE", 4),
        "workers": env_int("FW_WORKERS", 2),
        "attack_report_file": str(data / "fw-attack-report.jsonl"),
        "daily_summary_file": str(data / "fw-daily-summary.jsonl"),
        "panel_enabled": False,
        "web_enabled": False,
        "maintenance_windows": [x.strip() for x in maintenance.split(",")
                                if x.strip()],
        "whitelist": whitelist,
        "alert_webhook_url": os.environ.get("ALERT_WEBHOOK_URL", ""),
        "alert_email_to": os.environ.get("ALERT_EMAIL_TO", ""),
        "alert_smtp_user": os.environ.get("ALERT_SMTP_USER", ""),
        "alert_smtp_password": os.environ.get("ALERT_SMTP_PASSWORD", ""),
        "telegram_bot_token": os.environ.get("TELEGRAM_BOT_TOKEN", ""),
        "telegram_chat_id": os.environ.get("TELEGRAM_CHAT_ID", ""),
    }


def main():
    origin_host = os.environ.get("ORIGIN_HOST", "").strip()
    if not origin_host:
        print("THIẾU ORIGIN_HOST: điền IP/domain server gốc trong biến môi trường",
              file=sys.stderr, flush=True)
        return 2

    # Altare (GitHub runtime) tự cấp PORT và chỉ route cổng đó ra ngoài,
    # nên PORT phải thắng LISTEN_PORT cũ còn sót trong biến môi trường.
    listen_port = env_int("PORT", env_int("LISTEN_PORT", 14445))
    data = state_dir()
    cfg = build_config(origin_host, listen_port, data)
    config_path = Path("/tmp/fw_config.json")
    config_path.write_text(json.dumps(cfg, ensure_ascii=False), encoding="utf-8")
    os.chmod(config_path, 0o600)
    print(f"FW Đậu Thần nghe cổng {listen_port}, origin "
          f"{origin_host}:{cfg['origin_port']}, PROXY "
          f"{'bật' if cfg['proxy_protocol'] else 'tắt'}, state {data}",
          flush=True)
    # fw_dau_than.py nằm cùng thư mục entrypoint: /app trong Docker,
    # /home/container trên Altare GitHub runtime. Không hardcode /app.
    fw_path = Path(__file__).resolve().parent / "fw_dau_than.py"
    os.execv(sys.executable,
             [sys.executable, str(fw_path), "--config", str(config_path)])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
