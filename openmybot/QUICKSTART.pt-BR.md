# Guia de início rápido do OpenMyBot

[English](README.md) · [简体中文](README.zh-CN.md) · [日本語](QUICKSTART.ja.md) · [한국어](QUICKSTART.ko.md) · [Español (Latinoamérica)](QUICKSTART.es-419.md)

Este guia abrange o serviço local do OpenMyBot, as mensagens do sistema nos canais e os comprovantes da CLI. O idioma da interface do Wrok Bot e o das respostas do modelo não mudam.

## 1. Prepare o ambiente local

Instale uma [versão compatível](compat/README.md) do wrok Code e o PostgreSQL 17. Para compilar o projeto, você também precisa de xmlsec1, libxml2 e OpenSSL. Na raiz do repositório, execute os comandos abaixo sem adicionar `--all-features`:

```sh
cargo build --release -p omb-cli -p omb-channels
export PATH="$PWD/target/release:$PATH"
openmybot init --pg-bin-dir /absolute/path/to/postgresql/bin
```

Execute a última linha apenas na primeira vez. Substitua o caminho pelo caminho absoluto da pasta que contém `postgres` e `initdb`. O diretório de dados é definido nesta ordem: `--data-dir`, `OPENMYBOT_DATA_DIR` e `$HOME/Library/Application Support/OpenMyBot`.

No arquivo `config.toml` gerado, indique as pastas permitidas em `workspace_roots`, no nível superior. Em `[hosts.crabcode]`, defina `binary` com o caminho absoluto do executável do wrok Code. Mantenha as outras configurações e não duplique chaves.

## 2. Conecte um canal

Execute `openmybot daemon` em primeiro plano e abra outro terminal com o mesmo diretório de dados. Se você compilou a partir do código-fonte, acesse a raiz do repositório no novo terminal e configure `PATH` novamente com a primeira linha do exemplo. Se a CLI já estiver instalada, pule essa linha. O exemplo a seguir usa o Telegram:

```sh
export PATH="$PWD/target/release:$PATH"
openmybot plugins add --built-in telegram
openmybot bindings receiver telegram
openmybot bindings list
```

Informe as credenciais somente quando o terminal solicitar. Não as inclua nos argumentos dos comandos nem as cole no chat. Copie o `binding_id` da linha cujo `binding_kind` seja `receiver`.

## 3. Selecione português do Brasil

Pare o serviço e adicione a tabela abaixo ao `config.toml`. Substitua o UUID do exemplo pelo identificador real do receptor. Reinicie o serviço após alterar a configuração.

```toml
[binding_locales]
"00000000-0000-4000-8000-000000000001" = "pt-BR"
```

```sh
openmybot pair telegram --workspace /absolute/path/to/workspace
```

Use o caminho de um espaço de trabalho autorizado. Na conversa privada com o bot, envie `/pair <code>` com o código gerado. Envie `/help` e `/status` para verificar se as respostas aparecem em português. O comando `/cancel` solicita o cancelamento da tarefa atual.

- O idioma de `sender` tem prioridade sobre o de `receiver`. Se nenhum estiver configurado, o sistema mantém o chinês simplificado. Valores aceitos: `zh-CN`, `en`, `ja`, `ko`, `es-419` e `pt-BR`.
- No terminal, use `export OPENMYBOT_LOCALE=pt-BR` para exibir em português os rótulos dos comprovantes de `approve` e `deny`. A saída de `--json` e os códigos de erro não mudam. Os avisos de permissão continuam em chinês. Uma resposta pelo chat não concede permissão.
- Antes de aprovar, confira a solicitação localmente com `openmybot --json status --run <run-id>`. Informe o ID completo da execução em `<run-id>`. O aviso de permissão mostra apenas os 8 primeiros caracteres. Se você só tiver o ID abreviado ou não puder verificar a solicitação por conta própria, não a aprove.
- A mudança vale para novas notificações. As que já estão na fila mantêm o idioma, inclusive em novas tentativas de envio. Antes de voltar a uma versão anterior, aguarde até que a fila esteja vazia e remova a tabela de configuração adicionada. A versão anterior vai exibir em chinês os resultados de execuções que ainda não foram enviados.
