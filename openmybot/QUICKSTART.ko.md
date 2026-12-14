# OpenMyBot 시작하기

[English](README.md) · [简体中文](README.zh-CN.md) · [日本語](QUICKSTART.ja.md) · [Español (Latinoamérica)](QUICKSTART.es-419.md) · [Português (Brasil)](QUICKSTART.pt-BR.md)

이 안내서는 OpenMyBot 로컬 서비스와 채널의 시스템 메시지, CLI 처리 결과를 다룹니다. Wrok Bot 화면이나 모델 응답 언어는 바뀌지 않습니다.

## 1. 로컬 환경 준비

[호환성이 확인된 버전](compat/README.md)의 wrok Code와 PostgreSQL 17을 준비하세요. 소스에서 빌드하려면 xmlsec1, libxml2, OpenSSL도 필요합니다. 저장소 루트에서 다음 명령을 실행하세요. `--all-features`는 사용하지 마세요.

```sh
cargo build --release -p omb-cli -p omb-channels
export PATH="$PWD/target/release:$PATH"
openmybot init --pg-bin-dir /absolute/path/to/postgresql/bin
```

마지막 줄은 처음에만 실행하세요. 경로를 `postgres`와 `initdb`가 있는 실제 절대 경로로 바꾸세요. 데이터 디렉터리는 `--data-dir`, `OPENMYBOT_DATA_DIR`, `$HOME/Library/Application Support/OpenMyBot` 순으로 결정됩니다.

생성된 `config.toml`에서 최상위 `workspace_roots`에 허용할 작업 디렉터리를 지정하고 `[hosts.crabcode]`의 `binary`에 wrok Code 실행 파일의 절대 경로를 지정하세요. 다른 설정은 유지하고 기존 키를 중복해서 추가하지 마세요.

## 2. 채널 연결

`openmybot daemon`을 포그라운드로 실행하고 다른 터미널에서 같은 데이터 디렉터리를 사용하세요. 소스에서 빌드했다면 새 터미널에서 저장소의 루트 디렉터리로 이동한 뒤 아래 첫 번째 줄을 실행해 `PATH`를 다시 설정하세요. CLI가 이미 설치되어 있다면 첫 번째 줄은 건너뛰세요. 다음은 Telegram 예시입니다.

```sh
export PATH="$PWD/target/release:$PATH"
openmybot plugins add --built-in telegram
openmybot bindings receiver telegram
openmybot bindings list
```

인증 정보는 터미널에 입력하라는 메시지가 표시될 때만 입력하세요. 명령줄 인수나 채팅에 붙여넣지 마세요. `binding_kind`가 `receiver`인 행의 `binding_id`를 확인하세요.

## 3. 한국어 설정

데몬을 중지하고 `config.toml`에 아래 표를 추가하세요. 예시 UUID를 실제 수신 바인딩 ID로 바꾸세요. 설정을 변경한 후 데몬을 다시 시작하세요.

```toml
[binding_locales]
"00000000-0000-4000-8000-000000000001" = "ko"
```

```sh
openmybot pair telegram --workspace /absolute/path/to/workspace
```

허용된 디렉터리의 실제 경로를 사용하세요. 발급된 코드를 넣어 봇과의 개인 채팅에 `/pair <code>`를 보내세요. `/help`와 `/status`를 보내 한국어로 안내되는지 확인하세요. `/cancel`은 진행 중인 작업의 취소를 요청합니다.

- `sender`에 지정한 언어가 `receiver`의 언어보다 우선합니다. 둘 다 설정하지 않으면 기존과 같이 중국어 간체를 사용합니다. 지원값은 `zh-CN`, `en`, `ja`, `ko`, `es-419`, `pt-BR`입니다.
- 터미널에서 `export OPENMYBOT_LOCALE=ko`를 설정하면 `approve`와 `deny` 처리 결과의 항목명이 한국어로 표시됩니다. `--json` 출력과 오류 코드는 바뀌지 않습니다. 권한 요청 알림은 기존 중국어로 유지됩니다. 채팅 답장으로는 승인할 수 없습니다.
- 승인하기 전에 로컬에서 `openmybot --json status --run <run-id>`를 실행해 요청을 확인하세요. `<run-id>`에는 전체 실행 ID를 입력해야 합니다. 권한 요청 알림에는 앞 8자만 표시됩니다. 축약된 ID만 알고 있거나 요청 내용을 직접 확인할 수 없다면 승인하지 마세요.
- 새 언어는 설정을 바꾼 후 대기열에 추가된 알림에 적용됩니다. 기존 알림과 재시도 언어는 그대로 유지됩니다. 이전 버전으로 돌아가려면 대기열이 비워진 후 추가한 설정 표를 삭제하세요. 이전 버전에서는 아직 보내지 않은 실행 결과가 중국어로 표시됩니다.
