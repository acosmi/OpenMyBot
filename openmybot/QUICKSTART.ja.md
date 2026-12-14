# OpenMyBot を使い始める

[English](README.md) · [简体中文](README.zh-CN.md) · [한국어](QUICKSTART.ko.md) · [Español (Latinoamérica)](QUICKSTART.es-419.md) · [Português (Brasil)](QUICKSTART.pt-BR.md)

このガイドは OpenMyBot のローカルサービス、チャネルの定型メッセージ、CLI の操作結果が対象です。Wrok Bot の画面やモデルの回答言語は変更しません。

## 1. ローカル環境を準備する

[検証済みのバージョン](compat/README.md)の wrok Code と PostgreSQL 17 を用意します。ソースからビルドするときは xmlsec1、libxml2、OpenSSL も必要です。リポジトリのルートで以下を実行します。`--all-features` は使わないでください。

```sh
cargo build --release -p omb-cli -p omb-channels
export PATH="$PWD/target/release:$PATH"
openmybot init --pg-bin-dir /absolute/path/to/postgresql/bin
```

最後の行は初回のみ実行します。パスは `postgres` と `initdb` がある実際の絶対パスに置き換えてください。データディレクトリは `--data-dir`、`OPENMYBOT_DATA_DIR`、`$HOME/Library/Application Support/OpenMyBot` の順で決まります。

生成された `config.toml` で、トップレベルの `workspace_roots` に許可する作業ディレクトリを指定し、`[hosts.crabcode]` の `binary` に wrok Code の実行ファイルの絶対パスを指定します。既存の設定を重複させたり消したりしないでください。

## 2. チャネルと連携する

`openmybot daemon` をフォアグラウンドで実行し、別のターミナルで同じデータディレクトリを使います。ソースからビルドした場合は、新しいターミナルでリポジトリのルートに移動し、次のコマンドの 1 行目で `PATH` を再設定します。CLI をインストール済みなら 1 行目は不要です。以下は Telegram の例です。

```sh
export PATH="$PWD/target/release:$PATH"
openmybot plugins add --built-in telegram
openmybot bindings receiver telegram
openmybot bindings list
```

認証情報は端末の入力欄にのみ入力します。コマンド引数やチャットには貼り付けないでください。`binding_kind` が `receiver` の行の `binding_id` を控えます。

## 3. 日本語を設定する

デーモンを停止し、`config.toml` に次の表を追加します。例の UUID は実際の受信側の ID に置き換えます。設定変更後はデーモンを再起動してください。

```toml
[binding_locales]
"00000000-0000-4000-8000-000000000001" = "ja"
```

```sh
openmybot pair telegram --workspace /absolute/path/to/workspace
```

許可済みのディレクトリに置き換え、発行されたコードを使ってボットとの個別チャットで `/pair <code>` を送信します。`/help` と `/status` が日本語で表示されることを確認してください。`/cancel` は実行中のタスクのキャンセルを要求します。

- `sender` の明示設定が `receiver` の設定より優先されます。未設定なら従来の簡体字中国語です。指定できる値は `zh-CN`、`en`、`ja`、`ko`、`es-419`、`pt-BR` です。
- CLI で `export OPENMYBOT_LOCALE=ja` を設定すると、`approve` と `deny` の実行後に表示される見出しが日本語になります。`--json` の出力やエラーコードは変わりません。権限通知は従来の中国語のままです。チャットの返信では承認できません。
- 承認前にローカルで `openmybot --json status --run <run-id>` を実行して内容を確認してください。`<run-id>` には完全な実行 ID が必要です。権限通知に表示されるのは先頭 8 文字だけです。短縮 ID しかない場合や、要求内容を自分で確認できない場合は、承認しないでください。
- 設定の変更は新たにキューに入る通知に適用されます。既存の通知や再試行時の言語は変わりません。旧版に戻す場合は、先にキューの処理を終え、追加した設定表を削除してください。旧版は未送信の実行結果を中国語で表示します。
