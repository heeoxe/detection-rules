# detection-rules

![test](https://github.com/heeoxe/detection-rules/actions/workflows/test.yml/badge.svg)

[sec-archive](https://heeoxe.github.io/sec-archive/)에서 우선순위가 높게 잡힌 CVE를 분석하고, 그 결과로 나온 **탐지 아이디어를 Sigma 룰로 옮겨 가짜 로그로 검증**하는 저장소입니다.

수집 → 판단 → **탐지** → 대응 흐름에서 "탐지" 단계를 맡습니다.

## 룰

| 룰 | 레벨 | ATT&CK | 출발점 |
|---|---|---|---|
| [외부 주소로 전달하는 받은편지함 규칙](rules/exchange/exchange_inbox_rule_external_forward.yml) | high | T1114.003 | [CVE-2026-145693 노트](https://heeoxe.github.io/sec-archive/notes.html?id=CVE-2026-145693) |
| [사서함 전달을 외부 주소로 설정](rules/exchange/exchange_mailbox_forwarding_external.yml) | high | T1114.003 | 〃 |
| [메일을 숨기는 받은편지함 규칙](rules/exchange/exchange_inbox_rule_hide_messages.yml) | medium | T1564.008 | 〃 |

CVE-2026-145693은 공개된 IoC가 없어서, 취약점 자체가 아니라 **악용 이후 공격자가 하는 행위**(메일 빼내기, 흔적 숨기기)를 탐지합니다. 같은 룰이 계정 탈취·BEC에도 그대로 적용됩니다.

## 구조

```
rules/<제품>/<룰>.yml          Sigma 룰
tests/<룰>/match.jsonl         반드시 탐지돼야 하는 가짜 이벤트
tests/<룰>/nomatch.jsonl       탐지되면 안 되는 가짜 이벤트 (오탐 방지)
tests/run_tests.py             메타데이터 점검 + 매칭 테스트
tools/sigma_eval.py            pySigma로 파싱한 조건 트리를 JSON 이벤트에 직접 평가
docs/schema.md                 룰이 가정하는 로그 필드와 원본 로그 대응
```

## 실행

```
pip install -r requirements.txt
sigma check rules/            # 문법·모범사례 점검
python tests/run_tests.py     # 가짜 로그 테스트
```

push·PR마다 GitHub Actions에서 두 단계가 자동으로 돌고, 하나라도 실패하면 배지가 빨갛게 바뀝니다.

## 테스트 원칙

- 룰마다 **탐지 케이스와 오탐 케이스를 함께** 둡니다. 오탐 케이스가 없는 룰은 테스트에서 실패 처리됩니다.
- 경계 사례를 일부러 넣습니다. 예: 내부 도메인을 흉내 낸 외부 도메인(`corp.example.attacker.io`), 대소문자가 다른 작업명, 표시명으로만 지정된 내부 수신자.
- 룰을 고쳤을 때 기존 케이스가 깨지면 바로 드러나도록, 케이스는 지우지 않고 추가만 합니다.

## 적용 시 바꿀 것 · 한계

- 룰의 `corp.example`을 조직의 수락 도메인으로 바꿔야 합니다.
- 전달 주소가 여러 개(`a;b`)일 때 **마지막 주소가 내부면 외부 주소가 섞여 있어도 놓칩니다.** Sigma 공용 정규식은 부정 전방탐색을 지원하지 않아서 생긴 제약입니다. 수집 단계에서 주소를 배열로 나누면 해결됩니다.
- 로그 필드명은 [docs/schema.md](docs/schema.md) 기준입니다. 실제 SIEM에서는 파서나 pySigma 파이프라인으로 필드명을 맞춰야 합니다.
- `tools/sigma_eval.py`는 테스트용 평가기입니다. 실제 SIEM 쿼리 성능이나 백엔드별 차이는 검증하지 않습니다.

## 다음 룰 후보

- OWA 세션에서 외부 발신 메일 수신 직후 규칙 생성 (Sigma correlation, temporal)
- 평소와 다른 OWA 외부 발송량 (사용자 기준선 대비)
