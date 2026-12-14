# Inicio rápido de OpenMyBot

[English](README.md) · [简体中文](README.zh-CN.md) · [日本語](QUICKSTART.ja.md) · [한국어](QUICKSTART.ko.md) · [Português (Brasil)](QUICKSTART.pt-BR.md)

Esta guía cubre el servicio local de OpenMyBot, los mensajes del sistema en los canales y los comprobantes de la CLI. No cambia la interfaz de Wrok Bot ni el idioma de las respuestas del modelo.

## 1. Prepara el entorno local

Instala una [versión compatible](compat/README.md) de wrok Code y PostgreSQL 17. Para compilar el proyecto también necesitas xmlsec1, libxml2 y OpenSSL. Desde la raíz del repositorio, ejecuta lo siguiente sin agregar `--all-features`:

```sh
cargo build --release -p omb-cli -p omb-channels
export PATH="$PWD/target/release:$PATH"
openmybot init --pg-bin-dir /absolute/path/to/postgresql/bin
```

Ejecuta la última línea solo la primera vez. Sustituye la ruta por la ruta absoluta de la carpeta que contiene `postgres` e `initdb`. El directorio de datos se determina en este orden: `--data-dir`, `OPENMYBOT_DATA_DIR` y `$HOME/Library/Application Support/OpenMyBot`.

En el archivo `config.toml` generado, especifica las carpetas autorizadas en `workspace_roots`, en el nivel superior. En `[hosts.crabcode]`, define `binary` con la ruta absoluta del ejecutable de wrok Code. Conserva las demás opciones y evita duplicar claves.

## 2. Conecta un canal

Inicia `openmybot daemon` en primer plano y abre otra terminal con el mismo directorio de datos. Si compilaste desde el código fuente, ve a la raíz del repositorio en la nueva terminal y vuelve a configurar `PATH` con la primera línea del ejemplo. Si ya instalaste la CLI, omite esa línea. Este ejemplo usa Telegram:

```sh
export PATH="$PWD/target/release:$PATH"
openmybot plugins add --built-in telegram
openmybot bindings receiver telegram
openmybot bindings list
```

Ingresa las credenciales solo cuando la terminal te las pida. No las incluyas en los argumentos ni las pegues en el chat. Copia el `binding_id` de la fila cuyo `binding_kind` sea `receiver`.

## 3. Selecciona español de Latinoamérica

Detén el servicio y agrega esta tabla al archivo `config.toml`. Sustituye el UUID de ejemplo por el identificador real del receptor. Reinicia el servicio después de cambiar la configuración.

```toml
[binding_locales]
"00000000-0000-4000-8000-000000000001" = "es-419"
```

```sh
openmybot pair telegram --workspace /absolute/path/to/workspace
```

Usa la ruta de un espacio de trabajo autorizado. En el chat privado con el bot, envía `/pair <code>` con el código que recibiste. Envía `/help` y `/status` para comprobar que las respuestas estén en español. `/cancel` solicita la cancelación de la tarea actual.

- El idioma de `sender` tiene prioridad sobre el de `receiver`. Si no especificas ninguno, se conserva el chino simplificado. Valores válidos: `zh-CN`, `en`, `ja`, `ko`, `es-419` y `pt-BR`.
- En la terminal, usa `export OPENMYBOT_LOCALE=es-419` para mostrar en español las etiquetas de los comprobantes de `approve` y `deny`. Ni la salida de `--json` ni los códigos de error cambian. Los avisos de permisos siguen en chino. Responder por chat no otorga permisos.
- Antes de aprobar, revisa la solicitud en tu equipo con `openmybot --json status --run <run-id>`. Usa el ID de ejecución completo en `<run-id>`. El aviso de permiso solo muestra los primeros 8 caracteres. Si solo tienes el ID abreviado o no puedes verificar la solicitud por tu cuenta, no la apruebes.
- El cambio se aplica a las notificaciones nuevas. Las que ya están en la cola conservan su idioma, incluso en los reintentos. Antes de volver a una versión anterior, espera a que se vacíe la cola y elimina la tabla de configuración que agregaste. Una versión anterior mostrará en chino los resultados de ejecuciones que sigan pendientes de envío.
