use omb_cli::{Command, SecretLine, exit_code, manage_service, parse_args};
use omb_daemon::{
    CallOptions, DaemonError, DaemonOptions, DataDirectoryInput, InitOptions, StatusOptions,
    resolve_data_dir,
};
use std::{ffi::OsString, io::IsTerminal, path::PathBuf, process::ExitCode};
#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let invocation = match parse_args(&args) {
        Ok(value) => value,
        Err(_) => {
            output_error("invalid_arguments", args.iter().any(|s| s == "--json"));
            return ExitCode::from(2);
        }
    };
    let json = invocation.json;
    let serving = matches!(invocation.command, Command::Mcp { .. });
    let permission_decision = matches!(
        invocation.command,
        Command::Approve { .. } | Command::Deny { .. }
    );
    // Read once at start: a host-driver child's MCP server refuses every tool call.
    let nested = std::env::var_os("OPENMYBOT_HOST_DRIVER_CHILD").is_some_and(|value| value == "1");
    let result: Result<serde_json::Value, DaemonError> = async {
        let data_directory = DataDirectoryInput {
            explicit: invocation.data_dir,
            environment: std::env::var_os("OPENMYBOT_DATA_DIR").map(PathBuf::from),
            home: std::env::var_os("HOME").map(PathBuf::from),
        };
        if let Command::Service {
            action,
            launch_agents_dir,
        } = invocation.command
        {
            return manage_service(action, launch_agents_dir, data_directory);
        }
        let data_dir = resolve_data_dir(data_directory)?;
        match invocation.command {
            Command::Init { pg_bin_dir } => serde_json::to_value(
                omb_daemon::init(InitOptions {
                    data_dir,
                    pg_bin_dir,
                })
                .await?,
            )
            .map_err(|_| DaemonError::InternalError),
            Command::Daemon => {
                omb_daemon::daemon(DaemonOptions { data_dir }).await?;
                Ok(serde_json::json!({}))
            }
            Command::Status { run: None } => {
                serde_json::to_value(omb_daemon::status(StatusOptions { data_dir }).await?)
                    .map_err(|_| DaemonError::InternalError)
            }
            Command::Mcp { host } => {
                omb_mcp::serve(omb_mcp::McpOptions {
                    data_dir,
                    host,
                    nested,
                })
                .await?;
                Ok(serde_json::Value::Null)
            }
            Command::BindingsReceiver { channel } => {
                let listed = omb_daemon::call(CallOptions {
                    data_dir: data_dir.clone(),
                    op: "plugins_list".into(),
                    args: serde_json::json!({}),
                })
                .await?;
                let declared = listed["plugins"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .flat_map(|plugin| plugin["channels"].as_array().into_iter().flatten())
                    .find(|entry| entry["channel_kind"] == channel.as_str())
                    .ok_or(DaemonError::PluginNotInstalled)?["credential_fields"]
                    .clone();
                // One line per declared field, a secret without echo; values never travel in argv
                // or the environment.
                let mut fields = serde_json::Map::new();
                let stdin = std::io::stdin();
                let terminal = stdin.is_terminal();
                let mut input = stdin.lock();
                for field in declared.as_array().into_iter().flatten() {
                    let (Some(name), Some(secret)) =
                        (field["name"].as_str(), field["secret"].as_bool())
                    else {
                        return Err(DaemonError::InternalError);
                    };
                    if terminal {
                        eprint!("{name}: ");
                    }
                    let value = SecretLine::read(&mut input, terminal && secret)
                        .map_err(|_| DaemonError::InvalidArguments)?;
                    fields.insert(name.to_owned(), value.expose().into());
                }
                drop(input);
                omb_daemon::call(CallOptions {
                    data_dir,
                    op: "bindings_receiver".into(),
                    args: serde_json::json!({"channel": channel, "fields": fields}),
                })
                .await
            }
            command => {
                let (op, mut args) = command
                    .control_request()
                    .ok_or(DaemonError::InternalError)?;
                if matches!(command, Command::TimersList) {
                    let mut timers = Vec::new();
                    loop {
                        let mut page = omb_daemon::call(CallOptions {
                            data_dir: data_dir.clone(),
                            op: op.into(),
                            args,
                        })
                        .await?;
                        let entries = page
                            .get_mut("timers")
                            .and_then(serde_json::Value::as_array_mut)
                            .ok_or(DaemonError::InternalError)?;
                        timers.append(entries);
                        let Some(after) = page.get("next_after") else {
                            return Ok(serde_json::json!({"timers": timers}));
                        };
                        let after = after.as_str().ok_or(DaemonError::InternalError)?;
                        args = serde_json::json!({"after": after});
                    }
                }
                omb_daemon::call(CallOptions {
                    data_dir,
                    op: op.into(),
                    args,
                })
                .await
            }
        }
    }
    .await;
    match result {
        // stdout carries only MCP frames.
        Ok(_) if serving => ExitCode::SUCCESS,
        Ok(data) => {
            if json {
                println!("{}", serde_json::json!({"ok":true,"data":data}));
            } else if permission_decision {
                let language = std::env::var("OPENMYBOT_LOCALE").ok();
                println!("{}", permission_receipt(&data, language.as_deref()));
            } else {
                println!("{data}");
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            output_error(error.code(), json);
            ExitCode::from(exit_code(&error))
        }
    }
}
fn output_error(code: &str, json: bool) {
    if json {
        println!("{}", serde_json::json!({"ok":false,"code":code}));
    } else {
        eprintln!("{code}");
    }
}

/// Only the existing human-readable receipt is localized. Raw values keep exactly the same
/// JSON quoting, decision, tool, input and digest prefix. Machine output bypasses this code.
fn permission_receipt(data: &serde_json::Value, language: Option<&str>) -> String {
    use omb_daemon::ChannelLocale;
    let [permission, tool, input, digest_label] = match language.and_then(ChannelLocale::parse) {
        Some(ChannelLocale::ZhCn) => ["权限请求", "工具", "输入", "输入 SHA-256"],
        Some(ChannelLocale::Ja) => ["権限リクエスト", "ツール", "入力", "入力の SHA-256"],
        Some(ChannelLocale::Ko) => ["권한 요청", "도구", "입력", "입력 SHA-256"],
        Some(ChannelLocale::Es419) => [
            "Solicitud de permiso",
            "Herramienta",
            "Entrada",
            "SHA-256 de la entrada",
        ],
        Some(ChannelLocale::PtBr) => [
            "Solicitação de permissão",
            "Ferramenta",
            "Entrada",
            "SHA-256 da entrada",
        ],
        Some(ChannelLocale::En) | None => ["Permission", "Tool", "Input", "Input SHA-256"],
    };
    let digest = data["input_sha256"].as_str().unwrap_or_default();
    format!(
        "{permission} {}: {}\n{tool}: {}\n{input}: {}\n{digest_label}: {digest:.12}",
        data["permission_id"], data["decision"], data["tool_name"], data["input_summary"]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn localized_receipt_keeps_permission_id_decision_and_input_intact() {
        let data = serde_json::json!({"permission_id":"p-23", "decision":"denied", "tool_name":"Read",
            "input_summary":"test: 資料/{input}", "input_sha256":"abcdef123456abcd"});
        let original = data.clone();
        let legacy = "Permission \"p-23\": \"denied\"\nTool: \"Read\"\nInput: \"test: 資料/{input}\"\nInput SHA-256: abcdef123456";
        for lang in [None, Some("en"), Some("es"), Some("invalid")] {
            assert_eq!(permission_receipt(&data, lang), legacy);
        }
        for (tag, label) in [
            ("zh-CN", "权限请求"),
            ("ja", "権限リクエスト"),
            ("ko", "권한 요청"),
            ("es-419", "Solicitud de permiso"),
            ("pt-BR", "Solicitação de permissão"),
        ] {
            let line = permission_receipt(&data, Some(tag));
            assert!(line.starts_with(&format!("{label} \"p-23\": \"denied\"\n")));
            assert!(line.contains(": \"Read\"\n"));
            assert!(line.contains(": \"test: 資料/{input}\"\n"));
            assert!(line.ends_with(": abcdef123456"));
        }
        assert_eq!(data, original);
    }
}
