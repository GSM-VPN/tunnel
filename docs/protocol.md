# GSM Tunnel 프로토콜

## 연결 수립

`Noise_IK_25519_ChaChaPoly_SHA256`을 사용한다. 클라이언트는 서버 공개키를 Gateway에서 받는다.

1. Handshake Initiation: 헤더의 session ID는 클라이언트가 정한 임의 값이다. payload는 Noise 첫
   메시지이며, 암호화된 내용은 8바이트 Unix millisecond timestamp다.
2. Handshake Response: 헤더는 1의 session ID를 그대로 돌려준다. payload는 Noise 두 번째
   메시지이며, 암호화된 내용은 서버가 정한 4바이트 data session ID다.
3. 두 방향의 data key는 Noise Split 결과다. 클라이언트→서버 방향은 nonce direction 1,
   서버→클라이언트는 2다. key generation은 0이다.
4. 클라이언트는 바로 Keepalive를 보낸다. 서버는 새 session의 인증된 datagram을 받은 뒤에야
   같은 peer의 이전 session을 교체한다. 따라서 재전송된 initiation은 기존 연결을 끊지 못한다.

서버는 승인된 공개키에만 응답한다. timestamp는 서버 시각과 10분 이내여야 하고 같은 키의 이전
값보다 커야 한다. initiation 처리량은 전체 초당 50개, 출발지당 초당 5개로 제한한다.

## 연결 유지

| 항목 | 값 |
| --- | --- |
| initiation 재전송 | 2초 |
| 클라이언트 Keepalive (서버가 같은 종류로 응답) | 10초 |
| 클라이언트의 연결 상실 판단과 재연결 | 35초 |
| 서버의 유휴 session 제거 | 60초 |
| 새 handshake로 key 교체 | 60분 (서버 상한 70분) |

Session Termination은 암호화된 빈 payload다. 클라이언트는 해제할 때, 서버는 승인이 철회·만료되거나
session을 제거할 때 보낸다. 서버는 session의 endpoint를 새로 인증된 datagram의 출발지로만 바꾼다.

## 패킷 형식

프로토콜 식별자는 `gsm-tunnel`, 버전은 `1.0.0`이며 모든 정수는 네트워크 바이트 순서(big endian)를 사용한다. 고정 터널 헤더의 크기는 24바이트다.

| 오프셋 | 크기 | 필드 |
|---:|---:|---|
| 0 | 1 | version major |
| 1 | 1 | version minor |
| 2 | 1 | version patch |
| 3 | 1 | packet type |
| 4 | 2 | flags |
| 6 | 4 | session ID |
| 10 | 8 | sequence number |
| 18 | 2 | key generation |
| 20 | 2 | payload length |
| 22 | 2 | reserved, zero |

초기 외부 패킷 한도는 1,400바이트다. 16바이트 ChaCha20-Poly1305 태그를 고려하면 평문 payload의 최대 크기는 1,360바이트다.

Transport Data와 Keepalive는 동일한 AEAD 경계를 사용한다. 헤더는 추가 인증 데이터이고 payload는 암호화되며 태그는 payload 끝에 있다.
Nonce는 세션, 키 세대, 방향, sequence number로부터 파생한다. 이 프로토콜은 아직 검토가 완료된 Noise 핸드셰이크 구현을 대체하지 않는다.

알 수 없는 버전·패킷 타입, 잘못된 session ID, 0이 아닌 reserved 필드, 크기 초과 패킷, 길이 불일치는 거부한다.

인증된 데이터 경로는 암호화 전과 복호화 후, 터널 장치에 쓰기 전에 내부 패킷을 검증한다. 검증기는 IPv4/IPv6 전체 길이 일치, IPv4 헤더 checksum, 암호화
payload MTU 한도, dual-stack 비활성 시 IPv6 거부를 적용한다. 유효하지 않은 내부 패킷은 sequence number를 할당하거나 평문을 장치에 쓰기 전에
폐기한다.
