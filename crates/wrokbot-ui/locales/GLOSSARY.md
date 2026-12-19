# UI terminology (`en` / `zh-CN` / `ja` / `ko`)

Brand name: **Wrok Bot**. Keep terminology consistent across all four locales (`en`, `zh-CN`, `ja`, `ko`).

Language switcher labels in all four locale files must always stay as exact autonyms:
- `shell.language_english`: `English`
- `shell.language_simplified_chinese`: `简体中文`
- `shell.language_japanese`: `日本語`
- `shell.language_korean`: `한국어`

Proper nouns kept verbatim across locales: `Wrok Bot`, `OpenMyBot`, `SAML`, `OIDC`, `MCP`, `AG-UI`, `Touch ID`, `API`, `SDK`, `Google Drive`, `URL`, `OAuth`.

| en | zh-CN | ja | ko | Notes |
| --- | --- | --- | --- | --- |
| Wrok Bot | Wrok Bot（不译） | Wrok Bot（不訳） | Wrok Bot(번역 안 함) | Product name; never translated |
| Assistant | 助手 | アシスタント | 어시스턴트 | Managed assistant entity; never coworker/bot/agent |
| Channel | 频道 | チャンネル | 채널 | Collaborative space |
| Thread | 会话 | スレッド | 스레드 | Conversation inside a channel or with an assistant |
| Run | 运行 | 実行 | 실행 | One tool/skill execution turn |
| Tool | 工具 | ツール | 도구 | Callable capability unit |
| Skill | 技能 | スキル | 스킬 | User-editable work instructions assigned to assistants |
| Plugin | 插件 | プラグイン | 플러그인 | Extension package |
| Connector | 连接器 | コネクタ | 커넥터 | External service integration (e.g. Google Drive) |
| Computer | 电脑 | コンピュータ | 컴퓨터 | Machine an assistant can observe/control |
| Deployment | 部署 | デプロイ | 배포 | Deployment boundary |
| Boundary | 边界 | 境界 | 경계 | Tool permission / data boundary |
| Credential | 凭据 | 認証情報 | 자격 증명 | Secret/auth credential |
| Identity provider | 身份提供方 | ID プロバイダ | ID 공급자 | Enterprise SSO provider |
| People | 成员 | メンバー | 멤버 | Admin member directory |
| Grant | 授权 | 権限付与 | 권한 부여 | Capability/access grant |
| Approval / Needs attention | 审批 / 需要处理 | 承認 / 要確認 | 승인 / 확인 필요 | `/approvals` entry is Needs attention / 需要处理 / 要確認 / 확인 필요 |
| Audit | 审计 | 監査 | 감사 | Audit log |
| Component | 组件 | コンポーネント | 컴포넌트 | Assistant-rendered UI component |
| Gallery | 组件库 | コンポーネントライブラリ | 컴포넌트 라이브러리 | Component gallery |
| Memory | 记忆 | メモリ | 메모리 | Persistent assistant memory |
| Tenant package | 租户包 | テナントパッケージ | 테넌트 패키지 | Export/import tenant bundle |
| Account bridge | 账户桥 | アカウントブリッジ | 계정 브리지 | Local subscription account bridge |
| SDK Gateway | SDK 网关 | SDK ゲートウェイ | SDK 게이트웨이 | Hosted SDK Gateway connection |
| Artifact | 产物 | アーティファクト | 아티팩트 | Saved output artifact |
| Local confirmation | 本机确认 | ローカル確認 | 로컬 확인 | OS-level local verification |

`en.json`, `zh-CN.json`, `ja.json`, and `ko.json` must contain identical leaf keys, interpolation parameters, non-empty values, and exact autonyms. Run `cargo xtask i18n-check` after editing locale files.
