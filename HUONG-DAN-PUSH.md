# Push FW len registry de Altare keo

Cach 1 (khong can token Docker Hub): tao repo GitHub public `fw-dau-than`,
upload toan bo thu muc nay, Actions tu build + push
`ghcr.io/<github-username>/fw-dau-than:latest`.
Sau lan push dau, vao GitHub > Packages > fw-dau-than > Package settings >
Change visibility > Public. Altare dien image do, port 14445.

Cach 2 (Docker Hub dung ten hieulove): trong repo GitHub,
Settings > Secrets and variables > Actions:
- Secret `DOCKERHUB_TOKEN` = token Read & Write (dan trong GitHub, khong qua chat)
- Variable `PUSH_DOCKERHUB` = `true`
Chay lai workflow, image: `docker.io/hieulove/fw-dau-than:latest` (public mac dinh).

Cach 3 (Altare build tu GitHub): xoa app java-test de trong slot,
tao app moi chon GitHub build tu repo nay, port 14445,
bien ORIGIN_HOST/ORIGIN_PORT=14445/LISTEN_PORT=14445/PROXY_PROTOCOL=false.
