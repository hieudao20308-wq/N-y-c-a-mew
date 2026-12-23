# FW Đậu Thần trên Altare free

- Image: `fw-dau-than:latest` (linux/amd64, user `10001:10001`, không root)
- Start command: Docker để trống/mặc định (`python3 /app/entrypoint.py`);
  Altare GitHub runtime dùng `python3 entrypoint.py` (không cần sed vá
  đường dẫn, entrypoint tự tìm `fw_dau_than.py` cùng thư mục)
- Port: cổng duy nhất cho cả TCP thô và WebSocket WebGL. Altare tự cấp
  `PORT` và entrypoint ưu tiên `PORT` hơn `LISTEN_PORT`
- Volume: `/data` (lưu IP khóa + trạng thái; không có volume vẫn chạy, state ở `/tmp`)
- Panel/web tắt vì chỉ có 1 cổng.

## Biến môi trường

Bắt buộc:

- `ORIGIN_HOST` = IP/domain server gốc

Tùy chọn:

- `ORIGIN_PORT=14445`
- `LISTEN_PORT=14445` (chỉ dùng khi không có `PORT`; Altare tự cấp `PORT`
  thì cổng đó thắng)
- `PROXY_PROTOCOL=false` — chỉ đặt `true` khi server gốc đã bật
  `fw.proxy.enabled=true` và tin IP của FW
- `MAX_CONNECTIONS_PER_IP=15`
- `MAX_NEW_CONNECTIONS_PER_IP_PER_MINUTE=20`
- `WHITELIST=` IP/CIDR admin, cách nhau dấu phẩy
- `ORIGIN_HEALTH_CHECK_SECONDS=30` canh sức khỏe máy gốc (0 để tắt);
  báo cáo đợt đánh + tổng kết ngày tự ghi vào thư mục state
- `MAINTENANCE_WINDOWS=03:30-03:35` (để trống để tắt)
- Cảnh báo: `ALERT_WEBHOOK_URL`, hoặc `ALERT_EMAIL_TO` +
  `ALERT_SMTP_USER` + `ALERT_SMTP_PASSWORD`, hoặc
  `TELEGRAM_BOT_TOKEN` + `TELEGRAM_CHAT_ID`

Lưu ý: client trỏ tới host/port Altare cấp cho app FW; server gốc chỉ nên
nhận kết nối từ IP FW (khi đã có IP cố định) và không công bố IP gốc.
