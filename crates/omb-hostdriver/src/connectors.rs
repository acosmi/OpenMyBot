use serde_json::{Map, Value, json};
use std::{collections::HashSet, path::Path};

/// Validated paths and account IDs for deployment-wide connector mounts.
pub struct ConnectorsConfig {
    binary: String,
    config: String,
    state_dir: String,
    accounts: Vec<String>,
}

impl ConnectorsConfig {
    pub fn new(
        binary: String,
        config: String,
        state_dir: String,
        accounts: Vec<String>,
    ) -> Option<Self> {
        // Match conn/src/config.rs AccountId. Calling mcp-stdio without an account would
        // expose all accounts configured by the gateway.
        let mut seen = HashSet::new();
        if ![&binary, &config, &state_dir]
            .into_iter()
            .all(|path| Path::new(path).is_absolute() && !path.contains('\0'))
            || accounts.is_empty()
            || !accounts.iter().all(|account| {
                account.len() <= 64
                    && account
                        .as_bytes()
                        .first()
                        .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
                    && account.bytes().all(|byte| {
                        byte.is_ascii_lowercase()
                            || byte.is_ascii_digit()
                            || matches!(byte, b'-' | b'_' | b'.')
                    })
                    && seen.insert(account.replace('.', "_"))
            })
        {
            return None;
        }
        Some(Self {
            binary,
            config,
            state_dir,
            accounts,
        })
    }

    pub fn state_dir(&self) -> &Path {
        Path::new(&self.state_dir)
    }

    fn servers(&self) -> impl Iterator<Item = (String, [&str; 7])> {
        self.accounts.iter().map(|account| {
            (
                format!("omb_conn_{account}"),
                [
                    "mcp-stdio",
                    "--config",
                    self.config.as_str(),
                    "--state-dir",
                    self.state_dir.as_str(),
                    "--account",
                    account.as_str(),
                ],
            )
        })
    }

    pub(crate) fn acp_servers(&self) -> Vec<Value> {
        self.servers()
            .map(|(name, args)| json!({"name": name, "command": self.binary, "args": args, "env": []}))
            .collect()
    }

    pub(crate) fn sdk_args(&self, extra_args: &[String]) -> Option<Vec<String>> {
        let mut args = extra_args.to_vec();
        let settings_at = args.iter().position(|arg| arg == "--settings");
        let mut settings: Value = match settings_at {
            Some(index) => serde_json::from_str(args.get(index + 1)?).ok()?,
            None => json!({}),
        };
        let ask = settings
            .as_object_mut()?
            .entry("permissions")
            .or_insert_with(|| json!({}))
            .as_object_mut()?
            .entry("ask")
            .or_insert_with(|| json!([]))
            .as_array_mut()?;
        let mut servers = Map::new();
        for (name, argv) in self.servers() {
            // SDK tool names normalize dots in server names. Ask on every tool in the
            // server namespace, including read-only connector tools.
            ask.push(json!(format!("mcp__{}__*", name.replace('.', "_"))));
            servers.insert(
                name,
                json!({"type": "stdio", "command": self.binary, "args": argv, "env": {}}),
            );
        }
        let settings = settings.to_string();
        match settings_at {
            Some(index) => args[index + 1] = settings,
            None => args.extend(["--settings".to_owned(), settings]),
        }
        args.extend([
            "--mcp-config".to_owned(),
            json!({"mcpServers": servers}).to_string(),
        ]);
        Some(args)
    }
}
