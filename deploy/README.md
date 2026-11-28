# GSM VPN Server 배포

`vpn-server`(Go) 하나를 서비스로 실행한다. `vpn-server`는 Rust Tunnel Core를 자식 프로세스로
실행하고 Gateway에 서버를 등록한다. 기존 WireGuard `vpn-server` 저장소를 대체한다.

> 자체 프로토콜은 독립 보안 검토를 받지 않았다. 검토 전에는 신뢰하는 소수 사용자 범위로 제한한다.

## 호환성

Gateway, VPN Server, Windows 클라이언트를 **함께** 교체해야 한다. WireGuard 구성 요소와는
연결되지 않는다. 터널 대역은 `10.80.0.0/16`, 서버 주소는 `10.80.0.1`이며 IPv4만 전달한다.

## 사전 조건

- Linux, systemd, `/dev/net/tun`, `CAP_NET_ADMIN` (컨테이너 호스팅은 두 항목을 먼저 확인)
- `ip`(iproute2), `iptables`
- Go와 Rust toolchain (빌드 장비)
- UDP 수신 포트와 Gateway가 접속할 TCP 포트

## 빌드와 설치

```bash
cargo build --release --package tunnel-core --bin tunnel-core
go build -o target/release/gsm-vpn-server ./cmd/vpn-server

sudo useradd --system --home-dir /var/lib/gsm-tunnel --create-home --shell /usr/sbin/nologin gsm-tunnel
sudo install -d /usr/local/libexec
sudo install -o root -g root -m 0755 target/release/tunnel-core /usr/local/libexec/gsm-tunnel-core
sudo install -o root -g root -m 0755 target/release/gsm-vpn-server /usr/local/libexec/gsm-vpn-server
sudo install -o root -g root -m 0755 deploy/linux/setup-network.sh /usr/local/libexec/gsm-setup-network
sudo install -d -o root -g gsm-tunnel -m 0750 /etc/gsm-tunnel
sudo install -o root -g root -m 0600 deploy/gsm-tunnel.env.example /etc/gsm-tunnel/gsm-tunnel.env
sudoedit /etc/gsm-tunnel/gsm-tunnel.env
sudo install -o root -g root -m 0644 deploy/systemd/gsm-vpn-server.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now gsm-vpn-server.service
```

기존 WireGuard 서버가 같은 UDP/TCP 포트를 쓰고 있으면 먼저 중지한다
(`sudo systemctl disable --now wg-quick@gsm-vpn`과 기존 Node 서버).

## 확인

```bash
curl http://127.0.0.1:8081/health          # "ok":true, "registered":true
ip addr show gsm0                          # 10.80.0.1/16, mtu 1360
sudo journalctl -u gsm-vpn-server.service --since -5m --no-pager
```

이어서 Windows 클라이언트에서 연결해 외부 IP 변화, DNS와 IPv6 누출, 해제 후 접속 차단,
Gateway 재시작 후 자동 복구를 확인한다. IPv6는 터널로 보내지 않으므로 IPv6가 있는 회선에서는
IPv6 트래픽이 VPN 밖으로 나간다.

## 중지와 되돌리기

```bash
sudo systemctl disable --now gsm-vpn-server.service
sudo /usr/local/libexec/gsm-setup-network remove
```

WireGuard로 되돌릴 때는 Gateway와 클라이언트도 이전 버전으로 함께 되돌린다.
