# Windows VPN Server 배포

`gsm-vpn-server.exe`가 `tunnel-core.exe`를 실행하고 Gateway에 서버를 등록한다. 패킷은 Wintun
어댑터(`gsm0`, `10.80.0.1/16`)와 Windows NAT를 통해 전달한다. 기존 WireGuard VPN 서버를 대체한다.

> Wintun 어댑터 생성과 NAT 전달은 아직 실제 서버에서 검증하지 않았다. 아래 "확인" 절차를 통과한
> 뒤 사용자에게 배포한다. 자체 프로토콜은 독립 보안 검토를 받지 않았으므로 신뢰하는 소수에게만
> 제공한다.

## 사전 조건

- 64비트 Windows 10/11 Pro 이상 또는 Windows Server, 관리자 권한
- `New-NetNat`이 동작할 것 (`Get-NetNat`이 오류 없이 실행되는지 확인)
- Windows 컨테이너 안에서는 설치할 수 없다 (Wintun driver와 NetNat 필요)

## 1. 빌드 (개발 PC)

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build-windows-server.ps1 -WintunDll C:\path\wintun\bin\amd64\wintun.dll
```

`dist\windows-server` 폴더를 서버로 복사한다. 서버에는 Go, Rust, Node.js가 필요 없다.

## 2. 설정

폴더의 `gsm-vpn.env.example`을 `.env`로 복사해 값을 채운다.

| 변수 | 필수 | 설명 |
| --- | --- | --- |
| `GATEWAY_URL` | 예 | Gateway 공개 주소 |
| `GATEWAY_SHARED_SECRET` | 예 | Gateway와 같은 값 |
| `PUBLIC_SERVER_IP` | 예 | Gateway와 클라이언트가 접속할 공인 IP 또는 도메인 |
| `SERVER_NAME` | | 화면에 표시할 이름 |
| `HTTP_PORT`, `EXTERNAL_HTTP_PORT` | | 관리 API TCP 포트 (내부, 외부). 기본 8081 |
| `INTERNAL_UDP_PORT`, `EXTERNAL_UDP_PORT` | | 터널 UDP 포트 (내부, 외부). 기본 51820 |
| `SERVER_PRIVATE_KEY_FILE` | 둘 중 하나 | 키 파일. 없으면 처음 실행할 때 생성 |
| `SERVER_PRIVATE_KEY` | 둘 중 하나 | 파일 대신 직접 지정 (32바이트 Base64) |
| `HEARTBEAT_INTERVAL_MS` | | 기본 15000 |
| `BIND_HOST` | | 관리 API를 받을 주소. 비우면 전체 |

기존 서버의 `SERVER_IP`도 인식한다. `WG_*`, `PTERODACTYL_*`, `SERVER_ADDRESS`, `PEER_NETWORK`,
`MANAGEMENT_*`, `TUNNEL_NAME`은 사용하지 않는다.

## 3. 기존 WireGuard 서버 중지

기존 Node 서버 프로세스를 종료하고, 관리자 PowerShell에서 터널 서비스를 제거한다.

```powershell
& "C:\Program Files\WireGuard\wireguard.exe" /uninstalltunnelservice gsm-vpn
```

## 4. 설치

관리자 PowerShell에서 복사한 폴더로 이동한 뒤 실행한다.

```powershell
powershell -ExecutionPolicy Bypass -File .\setup-network.ps1 -ReplaceExistingNat
powershell -ExecutionPolicy Bypass -File .\install-service.ps1
```

- `setup-network.ps1`: NAT(`10.80.0.0/16`), forwarding, 방화벽 TCP/UDP 인바운드. 한 번만 실행한다.
  `-ReplaceExistingNat`은 다른 NAT를 모두 제거하므로, Docker나 Hyper-V가 NAT를 쓰는 장비에서는
  먼저 `Get-NetNat`으로 확인한다. IP routing을 처음 켠 경우 재부팅한다.
- `install-service.ps1`: `C:\GSM-VPN`에 설치하고 부팅 때 SYSTEM으로 시작하는 작업을 등록한다.

## 5. 공유기·클라우드 방화벽

서버가 공유기나 클라우드 방화벽 뒤에 있으면 **TCP**(`EXTERNAL_HTTP_PORT` → `HTTP_PORT`)와
**UDP**(`EXTERNAL_UDP_PORT` → `INTERNAL_UDP_PORT`)를 모두 서버로 전달한다.

## 6. 확인

```powershell
Get-Content C:\GSM-VPN\vpn-server.log -Tail 30     # "registered with gateway", "core_running"
Invoke-RestMethod http://127.0.0.1:51002/health    # ok=True, registered=True
Get-NetIPAddress -InterfaceAlias gsm0              # 10.80.0.1
Get-NetNat                                         # gsm-tunnel 10.80.0.0/16
```

이어서 외부 네트워크의 Windows 클라이언트에서 연결해 외부 IP가 서버 IP로 바뀌는지, 해제 후 접속이
끊기는지, Gateway와 서버를 재시작해도 복구되는지 확인한다. Gateway 관리 화면에서 도메인을
차단해 `http://` 접속은 404, `https://` 접속은 연결 실패가 되는지, IPv6 확인 사이트에서 IPv6
주소가 보이지 않는지도 확인한다.

IPv6와 사이트 차단은 Tunnel Core가 처리하며 설정할 것이 없다. 서버는 IPv6를 인터넷으로 전달하지
않고 거절한다 (Windows NAT는 IPv4만 지원한다). 자세한 동작과 한계는 저장소의 `deploy/README.md`를
본다.

## 업데이트와 제거

새 폴더에서 `install-service.ps1`을 다시 실행하면 실행 파일만 교체하고 `.env`와 키는 유지한다.

```powershell
powershell -ExecutionPolicy Bypass -File .\install-service.ps1 -Uninstall
powershell -ExecutionPolicy Bypass -File .\setup-network.ps1 -Remove
```
