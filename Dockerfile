# FW Đậu Thần cho Altare free: linux/amd64, không root, 1 cổng TCP game.
FROM --platform=linux/amd64 python:3.12-alpine

RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -S -g 10001 fw \
    && adduser -S -D -H -u 10001 -G fw fw \
    && mkdir -p /app /data \
    && chown -R 10001:10001 /app /data

WORKDIR /app
COPY fw_dau_than.py entrypoint.py /app/
RUN chmod 0555 /app/fw_dau_than.py /app/entrypoint.py

ENV TZ=Asia/Saigon \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    LISTEN_PORT=14445 \
    ORIGIN_PORT=14445 \
    PROXY_PROTOCOL=false

USER 10001:10001
EXPOSE 14445/tcp
VOLUME ["/data"]

# Không mở cổng phụ: kiểm tra tiến trình chính còn sống, tránh tạo
# kết nối rác vào cổng game làm FW tính vi phạm.
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
    CMD python3 -c "import os; os.kill(1, 0)"

ENTRYPOINT ["python3", "/app/entrypoint.py"]
