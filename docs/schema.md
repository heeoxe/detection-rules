# 로그 스키마 (exchange / mailbox-audit)

룰은 아래처럼 **평탄화된 감사 이벤트 한 건**을 가정합니다. 실제 환경에서는 수집 단계(SIEM 파서)에서 이 필드명으로 맞추거나, pySigma 파이프라인으로 필드명을 바꿔서 씁니다.

| 필드 | 예시 | 설명 |
|---|---|---|
| `EventTime` | `2026-12-08T02:11:00Z` | 이벤트 시각 (UTC) |
| `Operation` | `New-InboxRule`, `Set-InboxRule`, `UpdateInboxRules`, `Set-Mailbox` | 실행된 cmdlet 또는 사서함 감사 작업명 |
| `UserId` | `kim@corp.example` | 작업 주체 |
| `ClientInfoString` | `Client=OWA;...` | 작업이 들어온 클라이언트 (OWA 여부 판단) |
| `Parameters.<이름>` | `Parameters.ForwardTo` | cmdlet 매개변수. 중첩 객체 또는 `"Parameters.ForwardTo"` 평탄화 키 모두 허용 |

## 원본 로그와의 대응

| 원본 | 수집 포인트 | 비고 |
|---|---|---|
| Exchange 관리자 감사 로그 | `Search-AdminAuditLog` / 관리자 감사 로그 사서함 | `Set-Mailbox` 등 cmdlet과 매개변수 기록 |
| 사서함 감사 로그 | `Search-MailboxAuditLog` | 소유자 작업 `UpdateInboxRules` — OWA에서 사용자가 만든 규칙 |
| Microsoft 365 통합 감사 로그 | Purview / Management Activity API | `Operation`, `Parameters[{Name,Value}]` 배열 → 평탄화 필요 |

`Parameters`가 `[{Name, Value}]` 배열로 오는 경우 수집 시 `{Name: Value}` 객체로 바꿔 주면 됩니다.
