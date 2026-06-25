# Psiphon VPN 우회 트래픽 분석 업무 로그

## 1. 개요

- 분석 목적: Psiphon VPN 우회 트래픽의 통신 구조 식별 및 시그니처 개발 가능성 검토
- 분석 방식: PCAP 기반 메타데이터 분석
- 분석 한계: 페이로드는 암호화되어 내용 확인 불가
- 판단 근거: DNS 질의, TLS SNI, STUN 속성, DTLS 흐름, UDP 패킷 크기/방향/타이밍

Psiphon은 검열 우회 목적의 도구로, 단일 프로토콜이 차단될 경우 다른 통신 방식으로 연결을 시도하는 구조를 가진다. 공식 문서에서도 Psiphon 앱이 다양한 보안 프로토콜과 트래픽 위장 방식을 사용하며, 특정 유형의 트래픽이 차단되더라도 다른 프로토콜을 통해 연결을 시도한다고 설명한다.

이번 분석에서도 TCP 기반 위장 채널, STUN/ICE 기반 UDP P2P 터널, DTLS 암호화 채널, DoH 전환이 함께 관측되었으며, 단일 정책 또는 단일 프로토콜 차단만으로는 안정적인 차단이 어렵다고 판단된다.

## 2. 분석 대상

| 구분 | 값 |
| --- | --- |
| 클라이언트 | 172.16.50.205 |
| NAT 공인 IP | 61.36.41.10 |
| 주 통신 대상 | 172.238.224.36 |
| 주 통신 방식 | UDP P2P 릴레이 |
| 예비 통신 대상 | 172.105.122.100 |
| 예비 경로 상태 | DTLS 연결 반복 시도, 응답 없음 |

## 3. 주요 분석 결과

### 3.1 공개 STUN 서버를 이용한 NAT 주소 탐색

- Google, BlackBerry, Nextcloud 등 서비스 성격이 다른 공개 STUN 서버로 Binding Request 다수 전송
- STUN 응답의 XOR-MAPPED-ADDRESS를 통해 클라이언트 공인 IP, 포트, NAT 포트 할당 방식 확인
- 해당 단계의 STUN 요청은 USERNAME 속성이 없는 단순 주소 조회 용도로 판단

이 단계는 터널 수립 전 외부에서 보이는 자신의 네트워크 정보를 확인하기 위한 사전 탐색 단계로 보인다.

### 3.2 DNS 질의와 TLS SNI 불일치

- DNS 질의 대상: b-cdn.net
- DNS 응답 기반 접속 IP: 109.61.83.246
- TLS Client Hello SNI: blackberryrapidso.org
- DNS 질의 도메인과 TLS SNI가 일치하지 않음

해당 흐름은 CDN 또는 정상 서비스처럼 보이는 접속 경로를 사용하면서 TLS SNI는 다른 도메인으로 제시하는 형태다. 문자열 자체는 수시로 변경될 수 있으므로, 특정 도메인 기반 탐지보다는 DNS-SNI 불일치 구조를 상관 분석하는 방식이 적합하다.

### 3.3 WebRTC ICE 방식의 UDP P2P 터널

- STUN Binding Request에 USERNAME 속성 사용
- 관측 예시:
  - AOUHJpeDjnfiJpld:kYWphrHFDJjwXNXK
  - nieNQDTzckeZbLGq:FvsnxuOOgalppWAF
- ufrag 쌍을 양방향에서 역순으로 교환하는 ICE connectivity check 구조 확인
- 경로 수립 이후 동일 UDP 5-tuple 위에서 DTLS 핸드셰이크 수행

이 항목은 이번 분석에서 가장 핵심적인 우회 구조로 판단된다. 단순 STUN 주소 조회와 달리 USERNAME 속성이 포함된 STUN 요청은 ICE 연결성 점검에 해당하며, 이후 동일 흐름에서 DTLS가 이어지는 점이 터널 수립 정황으로 유효하다.

### 3.4 DTLS 기반 암호화 채널 구성

- STUN/ICE 경로 확인 이후 동일 UDP 5-tuple에서 DTLS 핸드셰이크 진행
- 서버 측 Certificate Request 관측
- 브라우저 일반 WebRTC DataChannel 대비 드문 패턴으로 보이며, 보조 탐지 지표로 활용 가능

DTLS 수립 이후 실제 우회 트래픽은 암호화되어 페이로드 내용을 확인할 수 없었다. 따라서 본 분석은 DTLS 이전/초기 단계의 제어 정보와 세션 흐름을 중심으로 판단했다.

### 3.5 UDP 페이로드 크기 반복 패턴

- DTLS 수립 후 UDP Len=1194 패킷이 대량 반복 관측
- 단, 고정 길이로 단정할 수 없음
- MTU, 네트워크 상태, 구현 방식에 따라 크기 분포가 달라질 수 있음

패킷 크기 반복은 터널 활성화 정황으로는 의미가 있으나, 단독 시그니처 조건으로 사용하기에는 안정성이 낮다.

### 3.6 DNS-over-HTTPS 전환

- 초반에는 8.8.8.8:53 기반 평문 DNS 사용
- 중반 이후 dns.google:443 TLS 연결 관측
- 이후 DNS 질의 내용 은닉 가능성 존재

초기 연결 과정에서 필요한 일부 도메인만 평문 DNS로 노출되고, 이후에는 DoH로 전환하여 추가 도메인 해석을 숨기는 흐름으로 판단된다.

## 4. 다중 경로 운용 특성

- TCP 위장 채널과 UDP P2P 터널을 동시에 수립 및 유지
- 성공 경로에는 트래픽 집중
- 실패 또는 예비 경로는 연결 시도 상태로 유지
- 단일 경로 차단 시 다른 경로를 사용할 수 있도록 가용성을 확보하는 구조로 추정

이번 PCAP에서는 172.238.224.36 대상 UDP P2P 릴레이가 주 경로로 사용되었고, 172.105.122.100 대상 경로는 DTLS 연결을 반복 시도했으나 응답이 없어 실제 데이터 경로로 사용되지는 않은 것으로 보인다.

## 5. 탐지 후보 정리

| 우선순위 | 탐지 후보 | 판단 |
| --- | --- | --- |
| 강 | STUN USERNAME ufrag 구조 | 가장 핵심적인 후보. ICE 구조 및 Psiphon 구현 지문 가능성 존재 |
| 중상 | DNS-SNI 불일치 | 단일 패킷 탐지는 어려우며 DNS/TLS 상관 분석 필요 |
| 중 | STUN 이후 동일 5-tuple DTLS 전환 | 정상 WebRTC와 유사하므로 단독 탐지는 부적합 |
| 중 | DTLS Certificate Request | 보조 지표로 활용 가능 |
| 약 | DTLS 이후 UDP 크기 반복 | 터널 활성화 정황 확인용 |
| 약 | 다수 공개 STUN 서버 순회 | 행위 기반 분석 또는 상관 엔진에서 활용 가능 |

## 6. STUN USERNAME 기반 시그니처 검토

관측된 STUN USERNAME 속성은 다음 특성을 보였다.

- 형식: `{ufrag}:{ufrag}`
- 각 ufrag 길이: 16자
- 문자셋: 영문 대소문자
- 방향성: 양방향에서 ufrag 쌍이 역순으로 교환됨

PCRE 후보:

```regex
[A-Za-z]{16}:[A-Za-z]{16}
```

주의 사항:

- 현재 PCAP 샘플만으로 항상 16자 또는 항상 영문자만 사용한다고 단정할 수 없음
- 추가 세션에서 USERNAME 길이와 문자셋 분포 검증 필요
- 숫자가 포함될 경우 `[A-Za-z0-9]`로 확장 필요
- 길이가 흔들릴 경우 `{N,M}` 범위 조건으로 조정 필요
- 정상 WebRTC 트래픽과의 오탐 가능성 검토 필요

## 7. 차단 정책 검토

QUIC 단독 차단만으로는 Psiphon 차단이 불가능하다고 판단된다.

사유:

- Psiphon은 단일 프로토콜에 고정되지 않고 여러 경로를 동시에 시도
- TCP 위장 채널, UDP P2P 터널, DTLS, DoH 등 복수 우회 기법 관측
- QUIC 차단 후에도 다른 터널 방식으로 연결 가능
- Fortinet 문서에서도 Psiphon 차단에는 QUIC 시그니처와 프록시 범주 설정, 일부 버전에서는 SSL Deep Inspection이 필요하다고 안내

따라서 차단 정책은 단일 프로토콜 차단이 아니라 DPI 기반 애플리케이션 제어, 프록시/VPN 범주 제어, DNS/TLS 상관 분석, STUN/DTLS 행위 탐지를 조합하는 방식이 필요하다.

## 8. 최종 판단

이번 PCAP에서 확인된 Psiphon 트래픽은 단순 VPN 터널이 아니라, 검열 회피를 목적으로 여러 통신 방식을 병렬 운용하는 구조로 보인다. 초기에는 공개 STUN 서버를 통해 NAT 정보를 확인하고, 이후 ICE 방식의 UDP P2P 경로를 구성한 뒤 DTLS로 암호화 채널을 수립한다. 동시에 TCP 기반 위장 채널과 DoH 전환도 관측되어, 도메인·프로토콜·포트 기반 단일 차단 정책으로는 대응이 어렵다.

시그니처 개발 관점에서는 STUN USERNAME의 ufrag 구조와 동일 UDP 5-tuple 내 STUN-DTLS 연속성이 가장 유의미한 후보로 보인다. 다만 현재 샘플만으로 안정적인 정규식 조건을 확정하기는 어렵고, 추가 PCAP에서 길이·문자셋·방향성·정상 WebRTC 오탐 여부를 검증해야 한다.

## 9. 후속 작업

- 추가 Psiphon 세션 PCAP 확보
- STUN USERNAME 속성 일괄 추출
- ufrag 길이 및 문자셋 분포 검증
- 정상 WebRTC 트래픽과 비교 분석
- DNS-SNI 불일치 상관 분석 가능 여부 검토
- STUN 이후 DTLS 전환 패턴의 오탐률 검증
- FortiGate 등 보안 장비 정책 적용 시 QUIC 단독 차단이 아닌 애플리케이션 제어 및 DPI 조합 검토

## 10. 참고 자료

- Psiphon 공식 작동 방식 문서: https://psiphon.ca/ko/psiphon-guide.html#psiphonguide_section1
- FortiGuard Application Control - Psiphon: https://fortiguard.fortinet.com/appcontrol/32642
- Fortinet Technical Tip - Block Psiphon application using FortiGate: https://community.fortinet.com/fortigate-3/technical-tip-block-psiphon-application-using-the-fortigate-134588
- Fortinet 참고 영상: https://www.youtube.com/watch?v=E2Z_JvPveIk
