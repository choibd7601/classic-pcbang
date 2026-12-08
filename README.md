# classic pcbang · WireGuard 피어 관제

미크로틱 라우터 2대(14.56.44.252, 14.56.44.251)의 WireGuard 서버(wg0)에 RouterOS API로 접속해
피어를 조회하고 시작(enable)·정지(disable)하는 관리 페이지입니다.
라우터와는 **RouterOS API(기본 8728 포트)** 로 통신합니다.

| 회선 | 라우터 | 보여주는 피어 (allowed-address IP) |
| --- | --- | --- |
| A 회선 | 14.56.44.252 | 172.16.10.61 ~ 172.16.10.100 (40개) |
| B 회선 | 14.56.44.251 | 172.16.10.151 ~ 172.16.10.200 (50개) |

피어는 `allowed-address` 의 IP 로 고릅니다 (예: `172.16.10.61/32` → A 회선, `172.16.10.151/32` → B 회선). 환경변수 `RANGE_BY=name` 이면 피어 이름의 `peerN` 번호로 고릅니다.

## 1. 라우터 설정 (두 대 모두)

```
# API 전용 계정 (관리자 계정과 분리)
/user/group/add name=wg-api policy=read,write,api,!ftp,!reboot,!policy,!sensitive,!ssh,!telnet,!winbox,!web,!rest-api
/user/add name=api-wg group=wg-api password="길고-무작위-비밀번호"

# API 서비스 켜기 (8728)
/ip/service/set api port=8728 disabled=no
```

**주의: 8728(api)은 암호화가 없습니다.** 로그인 비밀번호와 명령이 인터넷 구간에서 그대로 보입니다.
Vercel 서버는 접속 IP가 계속 바뀌어서 `available-from` 으로 막기도 어렵습니다.
가능하면 암호화되는 **api-ssl(8729)** 을 쓰세요. 코드는 둘 다 지원합니다.

```
# (권장) api-ssl 8729 로 쓰려면
/certificate/add name=api common-name=14.56.44.252 days-valid=3650
/certificate/sign api
/ip/service/set api-ssl certificate=api port=8729 disabled=no
/ip/service/set api disabled=yes
```

## 2. Vercel 환경변수

프로젝트 → Settings → Environment Variables 에 넣고 Redeploy 합니다. Storage 탭에서 **Upstash Redis** 도 연결하세요.

| 환경변수 | 예시 | 설명 |
| --- | --- | --- |
| `ADMIN_PASSWORD` | (비밀) | 관리 페이지 비밀번호 |
| `ROUTER_A_HOST` | `14.56.44.252` | A 라우터 주소 |
| `ROUTER_A_PORT` | `8728` | 선택. 기본 8728 (api-ssl 이면 8729) |
| `ROUTER_A_USER` / `ROUTER_A_PASS` | `api-wg` / (비밀) | API 전용 계정 |
| `ROUTER_B_HOST` | `14.56.44.251` | B 라우터 주소 |
| `ROUTER_B_PORT` / `ROUTER_B_USER` / `ROUTER_B_PASS` | | B 라우터 |
| `ROUTER_A_TLS` / `ROUTER_B_TLS` | `1` | 선택. api-ssl(8729) 로 접속 |
| `ROUTER_A_FINGERPRINT` / `ROUTER_B_FINGERPRINT` | `AD:1D:…` | api-ssl 일 때 인증서 지문 (연결 상태 메뉴에 표시됨) |
| `ROUTER_A_RANGE` / `ROUTER_B_RANGE` | `172.16.10.61-100` / `172.16.10.151-200` | 선택. 보여줄 IP 대역 (기본값이 이 값) |
| `ROUTER_A_IFACE` / `ROUTER_B_IFACE` | `wg0` | 선택. 기본 wg0 |
| `ROUTER_A_NAME` / `ROUTER_B_NAME` | `A 회선` | 선택. 메뉴에 보일 이름 |
| `WG_ENABLE_FIX` | `0` | 선택. 시작할 때 responder 토글 보정 끄기 (기본 켜짐) |
| `AUTO_EXPIRE_STOP` | `1` | 선택. 매일 01:00 만료일 지난 피어 자동 정지 |
| `CRON_SECRET` | (무작위) | `AUTO_EXPIRE_STOP=1` 일 때 필요 |

api-ssl 을 쓸 때는 지문을 비워 두고 배포한 뒤 **연결 상태** 메뉴에 나온 지문을 `ROUTER_X_FINGERPRINT` 에 넣고 다시 배포하세요.
지문이 맞는 라우터에만 계정 정보를 보냅니다.

## RouterOS 7.24 주의

7.24 계열에서 피어를 정지했다가 다시 시작하면, 활성으로 보이지만 통신이 안 되는 문제가 보고되어 있습니다
([미크로틱 포럼](https://forum.mikrotik.com/t/v7-24-wireguard-peer-is-never-reinstalled-into-the-data-plane-after-disable-enable/272439)).
그래서 "시작" 때 피어의 `responder` 값을 한 번 바꿨다 되돌리는 보정을 기본으로 넣었습니다.
처음에는 시험용 피어 하나로 정지 → 시작 → 핸드셰이크가 다시 잡히는지 확인하세요.

## API

| 경로 | 설명 |
| --- | --- |
| `GET /api/peers` | 두 라우터 피어 목록 + 사용자 정보 |
| `POST /api/peer` | `{router, id, action: "enable" | "disable"}` |
| `POST /api/bulk` | `{items: [{router, id}], action}` |
| `POST /api/meta` | `{router, name, meta}` 사용자·전화·입금자·이용료·만료일·체크박스 |
| `GET /api/logs` | 작업 기록 (최근 1,000건) |
| `GET /api/health` | 라우터 연결·버전·인증서 지문 확인 |
| `GET /api/cron` | Vercel Cron 전용 (만료 자동 정지) |

모든 API는 `x-admin-key` 헤더의 관리자 비밀번호를 확인합니다. 라우터 계정은 서버 환경변수에만 있습니다.
라우터 쪽 명령은 `/interface/wireguard/peers/print`, `/interface/wireguard/peers/set =disabled=yes|no`, `/system/resource/print` 만 씁니다.
