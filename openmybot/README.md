# OpenMyBot

**Quickstart guides (translations only):** [日本語](#quickstart-ja) · [한국어](#quickstart-ko) · [Español (Latinoamérica)](#quickstart-es-419) · [Português (Brasil)](#quickstart-pt-br)

OpenMyBot manages agent tasks through a local daemon, CLI and MCP interface. It shares a Rust engine with Wrok Bot.

**wrok Code (formerly CrabCode)** is the supported host. The [official release repository](https://github.com/acosmi/wrokcode) lists [all releases](https://github.com/acosmi/wrokcode/releases). For a new OpenMyBot installation, download the [v1.1.32 terminal build](https://github.com/acosmi/wrokcode/releases/tag/v1.1.32).

**Host compatibility** is tracked in the [verification records](compat/README.md). OpenMyBot currently accepts only 1.1.27 and 1.1.32. Both passed real-machine checks. The DeepSeek Harness and Google Antigravity drivers have no accepted versions. References to third parties imply no affiliation, certification or endorsement.

The basic commands are `openmybot init --pg-bin-dir <absolute-directory>`, `openmybot daemon`, `openmybot status [--run <run-id>]`, `openmybot pair <channel> --workspace <absolute-directory> [--run-deadline <seconds>] [--host <host>]`, `openmybot bindings list`, `openmybot bindings revoke <binding-id>`, `openmybot bindings reconfirm <binding-id>`, `openmybot bindings reset-thread <binding-id> --ack-unknown <run-id>`, `openmybot bindings receiver <channel>` (reads one line of standard input per credential field the channel's plugin declares), `openmybot bindings host <host> --workspace <absolute-directory> [--run-deadline <seconds>]`, `openmybot approve <permission-id> [--expect-sha256 <hex-prefix>]`, `openmybot deny <permission-id>`, `openmybot cancel <run-id>`, `openmybot plugins list`, `openmybot plugins add <absolute-directory>`, `openmybot plugins add --built-in <telegram|feishu>` (installs a first-party channel plugin from the binaries shipped beside `openmybot`), `openmybot plugins remove <name>` and `openmybot mcp [--host <host>]`.

The default host is wrok Code. Use `--host wrokcode` to select it explicitly. The CLI also accepts `wrok` and `crabcode`. In the configuration file, keep `[hosts.crabcode]` and set `binary` to the absolute path of the installed executable. Other host identifiers are `dsh` (DeepSeek Harness) and `agy` (Google Antigravity, also accepted as `antigravity`).

Every command except `openmybot mcp` accepts `--data-dir <absolute-directory>` and `--json`; `openmybot mcp` is started by a host, serves five MCP tools on standard input and output, and accepts `--data-dir <absolute-directory>` and `--host <host>` but not `--json`. Data directory selection uses that argument, then `OPENMYBOT_DATA_DIR`, then `$HOME/Library/Application Support/OpenMyBot`.

Before approving, use `openmybot --json status --run <run-id>` to review a permission's tool, input summary and full `input_sha256`. To confirm that request, pass 4 to 64 lowercase hexadecimal digits from the start of the fingerprint to `openmybot approve <permission-id> --expect-sha256 <hex-prefix>`. A mismatch returns `permission_hash_mismatch` (exit 4) and leaves the request pending. An invalid prefix exits 2. On success, `approve` and `deny` display the tool, input summary and first 12 digits of the fingerprint. With `--json`, both commands return `permission_id`, `decision`, `tool_name`, `input_summary`, `input_sha256` and `expires_at`.

Provide PostgreSQL 17 binaries, including `postgres` and `initdb`, in the explicit binary directory. Building the shared server dependencies also requires xmlsec1, libxml2 and OpenSSL. Build a release with `cargo build --release -p omb-cli -p omb-channels` and without `--all-features`, which would add test-only options to the channel plugin binaries. Initialization creates an independent private PostgreSQL cluster and random local keys. The daemon runs in the foreground, supervises that cluster, and exposes a Unix socket protected by the current user's identity and a token rotated at every start. Stop it with SIGINT or SIGTERM.

The data directory's `config.toml` lists the allowed workspace directories in a top-level `workspace_roots` array and configures each host in its own `[hosts.<host>]` section, whose `binary` is the absolute path of that host's executable. A host without a `binary` refuses every start of its runs with `spawn_failed`, and `pair --host` and `bindings host` for it answer `host_not_configured`. The earlier layout with `workspace_roots` inside `[hosts.crabcode]` is refused with `config_invalid`.

Status reports process, PostgreSQL, version, deployment and authentication-failure facts, a channel segment and the installed channel plugins. Channels run as out-of-process channel plugins that `openmybot plugins add` installs into the data directory; the daemon supervises their processes. The dispatcher, outcome delivery through the channel plugins, the host driver for wrok Code, DeepSeek Harness (`dsh`, over ACP stdio with a compiled-in gate) and Google Antigravity (`agy`, over ACP stdio with isolated `HOME` and pre-spawn settings/hooks enforcement), `openmybot mcp` and the plugin configuration for wrok Code are delivered. Each host runs only the versions its compatibility window accepts; the DeepSeek Harness and Google Antigravity windows are empty until a real-machine recheck is recorded. The embedded composition package does not establish model availability.

## Timers

Timers send a prompt through an active sender binding. Get the binding ID from `openmybot bindings list` and create a timer while the daemon is running.

```sh
openmybot timers add --binding <uuid> --name <name> (--cron <expr> | --at <rfc3339>) \
  [--tz <iana>] [--notify <always|on_signal|silent>] [--misfire <coalesce_latest|skip>] \
  [--max-runs <n>] --prompt <text>
openmybot timers list
openmybot timers pause <timer-id>
openmybot timers resume <timer-id>
openmybot timers remove <timer-id>
```

Use `--at` for a one-time RFC 3339 timestamp with an offset, or quote a five-field numeric Cron expression of up to 4,096 UTF-8 bytes for `--cron`. For example, `'0 9 * * 1-5'` runs at 09:00 on weekdays in the chosen IANA zone. The defaults are `--tz UTC`, `--notify on_signal` and `--misfire coalesce_latest`. Cron skips missing local times during a forward clock change and uses the first occurrence of a repeated local time.

`openmybot timers list` automatically reads all pages and returns one list.

After downtime or a pause, `coalesce_latest` runs at most the most recent due slot. If the stored due time is more than 60 seconds late, `skip` advances past the missed slots. Use `--max-runs` to cap a recurring timer's total executions.

Choose `--notify always` to receive every successful timer result, or `--notify silent` to suppress successful results. The default, `--notify on_signal`, sends actionable results and suppresses a blank summary, the exact summary `NO_SIGNAL`, or a summary containing `[OMB_NO_SIGNAL]`. For a periodic check, tell the host to return `[OMB_NO_SIGNAL]` when it finds nothing actionable.

## Quiet hours and notification spacing

Get the ID of an active sender binding with `openmybot bindings list` and use it as `binding_id` below. Set a quiet window in 24-hour local time with an IANA time zone. This example spans midnight and spaces successful results at least 900 seconds after the most recent run result sent to that binding.

```sh
openmybot bindings notify-policy "$binding_id" --quiet-hours 22:00-07:00 \
  --tz America/Los_Angeles --min-interval 900
openmybot bindings notify-policy "$binding_id" --clear-quiet-hours --clear-min-interval
```

You can set or clear either setting independently. The minimum interval accepts 1 to 86,400 seconds. A successful result due during quiet hours or the minimum interval waits until both allow delivery. Failures, results that require reconciliation, and approval requests remain eligible for immediate delivery.

## Connectors

To make an existing connectors account available to a supported host, add a top-level section to the OpenMyBot data directory's `config.toml` and restart the daemon. Use absolute paths to the connectors binary, its configuration file, and its LocalVault state directory.

```toml
[connectors]
binary = "/opt/connectors/bin/connectors"
config = "/Users/me/connectors/config.toml"
state_dir = "/Users/me/connectors/state"
accounts = ["work", "archive"]
```

For one account, use `account = "work"` in place of `accounts`. Each configured account appears as a stdio MCP server named `omb_conn_<account>`. Use account IDs that stay distinct when dots are replaced with underscores, since wrok Code applies that normalization to MCP tool names. OpenMyBot passes paths and account names to the hosts. The connectors process uses its vault to access credentials. Tool calls require approval before execution.

## macOS LaunchAgent

After initializing the data directory, run `openmybot service install` to configure automatic startup at sign-in. `openmybot service status` reports whether the file is installed, and `openmybot service uninstall` removes it. All three commands accept `--launch-agents-dir <dir>`. The default file is `$HOME/Library/LaunchAgents/com.acosmi.openmybot.plist`. Run `openmybot status` for daemon health. The service logs go to `logs/launchd.out.log` and `logs/launchd.err.log` under the data directory.

See [中文说明](README.zh-CN.md), [compatibility evidence](compat/README.md), and [host package](plugin/README.md). This development surface has not completed product release validation.

<a name="quickstart-ja"></a>

## 日本語 · OpenMyBot を使い始める

> **このページはガイドの翻訳です。日本語・韓国語・中南米スペイン語・ブラジルポルトガル語での応答機能はまだリリースされていません。現在の `main` は `[binding_locales]` に対応していません。起動できなくなるおそれがあるため、`config.toml` に追加しないでください。**

### 1. ローカル環境を準備する

[検証済みのバージョン](compat/README.md)の wrok Code と PostgreSQL 17 を用意します。ソースからビルドするときは xmlsec1、libxml2、OpenSSL も必要です。リポジトリのルートで以下を実行します。`--all-features` は使わないでください。

```sh
cargo build --release -p omb-cli -p omb-channels
export PATH="$PWD/target/release:$PATH"
openmybot init --pg-bin-dir /absolute/path/to/postgresql/bin
```

最後の行は初回のみ実行します。パスは `postgres` と `initdb` がある実際の絶対パスに置き換えてください。データディレクトリは `--data-dir`、`OPENMYBOT_DATA_DIR`、`$HOME/Library/Application Support/OpenMyBot` の順で決まります。

生成された `config.toml` で、トップレベルの `workspace_roots` に許可する作業ディレクトリを指定し、`[hosts.crabcode]` の `binary` に wrok Code の実行ファイルの絶対パスを指定します。既存の設定を重複させたり消したりしないでください。

`workspace_roots` には既存のディレクトリを絶対パスで指定します。シンボリックリンクを解決した実際のパスが `$HOME` の配下にあり、`$HOME` 自体でも `$HOME/Library` やその配下でもないことを確認してください。

### 2. チャネルに接続する

`openmybot daemon` をフォアグラウンドで実行し、別のターミナルで同じデータディレクトリを使います。ソースからビルドした場合は、新しいターミナルでリポジトリのルートに移動し、次のコマンドの 1 行目で `PATH` を再設定します。CLI をインストール済みなら 1 行目は不要です。以下は Telegram の例です。

```sh
export PATH="$PWD/target/release:$PATH"
openmybot plugins add --built-in telegram
openmybot bindings receiver telegram
```

認証情報は端末で入力を求められたときだけ入力します。コマンドの引数やチャットには貼り付けないでください。入力が終わったら `openmybot bindings list` を実行し、`binding_kind` が `receiver` の行を確認します。

### 3. ペアリングして接続を確認する

次のパスは、`workspace_roots` で許可した作業ディレクトリの絶対パスに置き換えてください。

```sh
openmybot pair telegram --workspace /absolute/path/to/workspace
```

発行されたコードを使い、ボットとの個別チャットで `/pair <code>` を送信します。`/help` と `/status` に応答があれば接続を確認できます。これは表示言語のテストではありません。`/cancel` は実行中のタスクのキャンセルを要求します。

チャットへの返信では権限を承認できません。承認前にローカルで `openmybot --json status --run <run-id>` を実行して内容を確認してください。`<run-id>` には完全な実行 ID が必要です。権限通知に表示されるのは先頭 8 文字だけです。短縮 ID しかない場合や、要求内容を自分で確認できない場合は、承認しないでください。

<a name="quickstart-ko"></a>

## 한국어 · OpenMyBot 시작하기

> **이 문서는 번역된 안내서입니다. 일본어, 한국어, 중남미 스페인어, 브라질 포르투갈어 응답 기능은 아직 출시되지 않았습니다. 현재 `main`은 `[binding_locales]`를 지원하지 않습니다. 데몬이 시작되지 않을 수 있으므로 `config.toml`에 추가하지 마세요.**

### 1. 로컬 환경 준비

[호환성이 확인된 버전](compat/README.md)의 wrok Code와 PostgreSQL 17을 준비하세요. 소스에서 빌드하려면 xmlsec1, libxml2, OpenSSL도 필요합니다. 저장소 루트에서 다음 명령을 실행하세요. `--all-features`는 사용하지 마세요.

```sh
cargo build --release -p omb-cli -p omb-channels
export PATH="$PWD/target/release:$PATH"
openmybot init --pg-bin-dir /absolute/path/to/postgresql/bin
```

마지막 줄은 처음에만 실행하세요. 경로를 `postgres`와 `initdb`가 있는 실제 절대 경로로 바꾸세요. 데이터 디렉터리는 `--data-dir`, `OPENMYBOT_DATA_DIR`, `$HOME/Library/Application Support/OpenMyBot` 순으로 결정됩니다.

생성된 `config.toml`에서 최상위 `workspace_roots`에 허용할 작업 디렉터리를 지정하고 `[hosts.crabcode]`의 `binary`에 wrok Code 실행 파일의 절대 경로를 지정하세요. 다른 설정은 유지하고 기존 키를 중복해서 추가하지 마세요.

`workspace_roots`에는 이미 있는 디렉터리의 절대 경로를 지정하세요. 심볼릭 링크를 해석한 실제 경로는 `$HOME`의 하위 디렉터리여야 하며, `$HOME` 자체와 `$HOME/Library` 및 그 하위 경로는 사용할 수 없습니다.

### 2. 채널 연결

`openmybot daemon`을 포그라운드로 실행하고 다른 터미널에서 같은 데이터 디렉터리를 사용하세요. 소스에서 빌드했다면 새 터미널에서 저장소의 루트 디렉터리로 이동한 뒤 아래 첫 번째 줄을 실행해 `PATH`를 다시 설정하세요. CLI가 이미 설치되어 있다면 첫 번째 줄은 건너뛰세요. 다음은 Telegram 예시입니다.

```sh
export PATH="$PWD/target/release:$PATH"
openmybot plugins add --built-in telegram
openmybot bindings receiver telegram
```

인증 정보는 터미널에 입력하라는 메시지가 표시될 때만 입력하세요. 명령줄 인수나 채팅에 붙여넣지 마세요. 입력을 마치면 `openmybot bindings list`를 실행하여 `binding_kind`가 `receiver`인 행을 확인하세요.

### 3. 페어링 및 연결 확인

아래 경로를 `workspace_roots`에서 허용한 작업 디렉터리의 절대 경로로 바꾸세요.

```sh
openmybot pair telegram --workspace /absolute/path/to/workspace
```

발급받은 코드를 넣어 봇과의 개인 채팅에서 `/pair <code>`를 보내세요. `/help`와 `/status`에 응답이 오면 연결된 것입니다. 응답 언어를 확인하는 절차는 아닙니다. `/cancel`은 진행 중인 작업의 취소를 요청합니다.

채팅 답장으로는 권한을 승인할 수 없습니다. 승인하기 전에 로컬에서 `openmybot --json status --run <run-id>`를 실행해 요청을 확인하세요. `<run-id>`에는 전체 실행 ID를 입력해야 합니다. 권한 요청 알림에는 앞 8자만 표시됩니다. 축약된 ID만 알고 있거나 요청 내용을 직접 확인할 수 없다면 승인하지 마세요.

<a name="quickstart-es-419"></a>

## Español (Latinoamérica) · Inicio rápido de OpenMyBot

> **Esta guía es una traducción. Las respuestas en japonés, coreano, español de Latinoamérica y portugués de Brasil aún no están disponibles. La rama `main` actual no admite `[binding_locales]`. No agregues esa sección a `config.toml`: el servicio podría no iniciarse.**

### 1. Prepara el entorno local

Instala una [versión compatible](compat/README.md) de wrok Code y PostgreSQL 17. Para compilar el proyecto también necesitas xmlsec1, libxml2 y OpenSSL. Desde la raíz del repositorio, ejecuta lo siguiente sin agregar `--all-features`:

```sh
cargo build --release -p omb-cli -p omb-channels
export PATH="$PWD/target/release:$PATH"
openmybot init --pg-bin-dir /absolute/path/to/postgresql/bin
```

Ejecuta la última línea solo la primera vez. Sustituye la ruta por la ruta absoluta de la carpeta que contiene `postgres` e `initdb`. El directorio de datos se determina en este orden: `--data-dir`, `OPENMYBOT_DATA_DIR` y `$HOME/Library/Application Support/OpenMyBot`.

En el archivo `config.toml` generado, especifica las carpetas autorizadas en `workspace_roots`, en el nivel superior. En `[hosts.crabcode]`, define `binary` con la ruta absoluta del ejecutable de wrok Code. Conserva las demás opciones y evita duplicar claves.

Usa rutas absolutas de directorios existentes en `workspace_roots`. Una vez resueltos los enlaces simbólicos, cada ruta debe quedar dentro de `$HOME`. No puede ser el propio `$HOME`, ni `$HOME/Library`, ni ninguna de sus subcarpetas.

### 2. Conecta un canal

Inicia `openmybot daemon` en primer plano y abre otra terminal con el mismo directorio de datos. Si compilaste desde el código fuente, ve a la raíz del repositorio en la nueva terminal y vuelve a configurar `PATH` con la primera línea del ejemplo. Si ya instalaste la CLI, omite esa línea. Este ejemplo usa Telegram:

```sh
export PATH="$PWD/target/release:$PATH"
openmybot plugins add --built-in telegram
openmybot bindings receiver telegram
```

Ingresa las credenciales solo cuando la terminal te las pida. No las incluyas en los argumentos ni las pegues en el chat. Cuando termines, ejecuta `openmybot bindings list` y busca la fila cuyo `binding_kind` sea `receiver`.

### 3. Vincula el bot y verifica la conexión

Reemplaza la ruta del ejemplo por la ruta absoluta de un directorio autorizado en `workspace_roots`.

```sh
openmybot pair telegram --workspace /absolute/path/to/workspace
```

En el chat privado con el bot, envía `/pair <code>` con el código que recibiste. Envía `/help` y `/status` para verificar que el canal responda, no para comprobar el idioma. Usa `/cancel` para solicitar la cancelación de la tarea actual.

Responder por chat no otorga permisos. Antes de aprobar, revisa la solicitud en tu equipo con `openmybot --json status --run <run-id>`. Usa el ID de ejecución completo en `<run-id>`. El aviso de permiso solo muestra los primeros 8 caracteres. Si solo tienes el ID abreviado o no puedes verificar la solicitud por tu cuenta, no la apruebes.

<a name="quickstart-pt-br"></a>

## Português (Brasil) · Guia de início rápido do OpenMyBot

> **Este guia é uma tradução. As respostas em japonês, coreano, espanhol da América Latina e português do Brasil ainda não estão disponíveis. A versão atual da branch `main` não aceita `[binding_locales]`. Não adicione essa seção ao `config.toml`: ela pode impedir a inicialização do serviço.**

### 1. Prepare o ambiente local

Instale uma [versão compatível](compat/README.md) do wrok Code e o PostgreSQL 17. Para compilar o projeto, você também precisa de xmlsec1, libxml2 e OpenSSL. Na raiz do repositório, execute os comandos abaixo sem adicionar `--all-features`:

```sh
cargo build --release -p omb-cli -p omb-channels
export PATH="$PWD/target/release:$PATH"
openmybot init --pg-bin-dir /absolute/path/to/postgresql/bin
```

Execute a última linha apenas na primeira vez. Substitua o caminho pelo caminho absoluto da pasta que contém `postgres` e `initdb`. O diretório de dados é definido nesta ordem: `--data-dir`, `OPENMYBOT_DATA_DIR` e `$HOME/Library/Application Support/OpenMyBot`.

No arquivo `config.toml` gerado, indique as pastas permitidas em `workspace_roots`, no nível superior. Em `[hosts.crabcode]`, defina `binary` com o caminho absoluto do executável do wrok Code. Mantenha as outras configurações e não duplique chaves.

Em `workspace_roots`, use caminhos absolutos de pastas existentes. Depois de resolver os links simbólicos, cada pasta precisa estar dentro de `$HOME`. Não use o próprio `$HOME`, a pasta `$HOME/Library` nem as subpastas dela.

### 2. Conecte um canal

Execute `openmybot daemon` em primeiro plano e abra outro terminal com o mesmo diretório de dados. Se você compilou a partir do código-fonte, acesse a raiz do repositório no novo terminal e configure `PATH` novamente com a primeira linha do exemplo. Se a CLI já estiver instalada, pule essa linha. O exemplo a seguir usa o Telegram:

```sh
export PATH="$PWD/target/release:$PATH"
openmybot plugins add --built-in telegram
openmybot bindings receiver telegram
```

Informe as credenciais somente quando o terminal solicitar. Não as inclua nos argumentos dos comandos nem as cole no chat. Ao terminar, execute `openmybot bindings list` e procure a linha em que `binding_kind` seja `receiver`.

### 3. Faça o pareamento e verifique a conexão

Substitua o caminho do exemplo pelo caminho absoluto de uma pasta autorizada em `workspace_roots`.

```sh
openmybot pair telegram --workspace /absolute/path/to/workspace
```

Na conversa privada com o bot, envie `/pair <code>` com o código gerado. Envie `/help` e `/status` para verificar se o canal responde, não para conferir o idioma. O comando `/cancel` solicita o cancelamento da tarefa atual.

Uma resposta pelo chat não concede permissões. Antes de aprovar, confira a solicitação localmente com `openmybot --json status --run <run-id>`. Informe o ID completo da execução em `<run-id>`. O aviso de permissão mostra apenas os 8 primeiros caracteres. Se você só tiver o ID abreviado ou não puder verificar a solicitação por conta própria, não a aprove.
