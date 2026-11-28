# GSM VPN Server 배포

`vpn-server`(Go) 하나를 서비스로 실행한다. `vpn-server`는 Rust Tunnel Core를 자식 프로세스로
실행하고 Gateway에 서버를 등록한다. 기존 WireGuard `vpn-server` 저장소를 대체한다.

> 자체 프로토콜은 독립 보안 검토를 받지 않았다. 검토 전에는 신뢰하는 소수 사용자 범위로 제한한다.

## 호환성

Gateway, VPN Server, Windows 클라이언트를 **함께** 교체해야 한다. WireGuard 구성 요소와는
연결되지 않는다. 터널 대역은 `10.80.0.0/16`, 서버 주소는 `10.80.0.1`이며 인터넷으로는 IPv4만 전달한다.
IPv6 처리와 사이트 차단은 [아래](#ipv6와-사이트-차단)를 본다.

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
Gateway 재시작 후 자동 복구를 확인한다.

## IPv6와 사이트 차단

두 기능은 Tunnel Core가 처리하므로 서버에 추가 설정이 없다. Linux와 Windows에서 같다.

**IPv6.** 전체 터널 클라이언트는 IPv6도 터널로 보낸다. 클라이언트의 IPv6 주소는
`fd80:1234:5678::<IPv4 32비트>`이다. 서버는 IPv6를 인터넷으로 전달하지 않고, TCP에는 RST를,
나머지에는 ICMPv6 no route를 보낸다. 애플리케이션은 IPv4를 사용하며 IPv6 전용 사이트에는 접속할
수 없다. 물리 네트워크의 link-local, 로컬 대역은 터널 밖에 남는다.

**사이트 차단.** Gateway가 `/vpn/info` WebSocket으로 보내는 목록을 적용한다. 변경은 연결 중인
클라이언트에도 바로 적용된다. 도메인은 하위 도메인까지 포함한다.

| 접속 | 서버 동작 |
| --- | --- |
| 차단 도메인의 A 조회 (UDP 53) | `10.80.0.1` 응답. 다른 record type은 빈 응답 |
| 차단 대상의 HTTP (80, 8080) | `404 Not Found` |
| 이미 알고 있는 IP로 보낸 차단 `Host` (80) | `404 Not Found` |
| HTTPS (TLS server name) | 연결 reset. 인증서 없이는 페이지를 보낼 수 없다 |
| 차단 IP·CIDR의 그 밖의 통신 | reset 또는 ICMP prohibited |

도메인이 하나라도 차단되어 있으면 서버가 조회와 server name을 볼 수 있도록 QUIC(UDP 443),
DNS over TLS(853), 주요 DNS over HTTPS 서비스도 거절한다.

한계: 목록에 없는 DNS over HTTPS 서비스와 TLS Encrypted ClientHello를 함께 쓰면 HTTPS 차단을 피할
수 있다. TCP 53 조회, fragment된 packet, 80·443 이외 port의 server name은 검사하지 않는다.

## 중지와 되돌리기

```bash
sudo systemctl disable --now gsm-vpn-server.service
sudo /usr/local/libexec/gsm-setup-network remove
```

WireGuard로 되돌릴 때는 Gateway와 클라이언트도 이전 버전으로 함께 되돌린다.
