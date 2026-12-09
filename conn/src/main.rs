mod approvals;
mod config;
mod connectors;
mod gateway;
mod local;
mod mail;
mod net;
mod vault;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::io::{self, BufRead as _, IsTerminal as _, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow};
use clap::{Parser, Subcommand, ValueEnum};
use rmcp::model::{
    CallToolRequestParams, ClientCapabilities, ClientInfo, Implementation, JsonObject,
    ProtocolVersion,
};
use rmcp::transport::StreamableHttpClientTransport;
use rmcp::transport::common::client_side_sse::NeverRetry;
use rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig;
use rmcp::{ClientLifecycleMode, ClientServiceExt as _, RoleClient, ServiceExt as _};
use serde_json::json;
use uuid::Uuid;
use zeroize::Zeroizing;

use approvals::Decision;
use config::{
    Access, AccountId, AppConfig, ApprovalMode, BearerRegistry, BearerSecret, ProviderKind,
    SessionScope, validate_allowed_host,
};
use connectors::aliyun::AliyunConnector;
use connectors::feishu::FeishuConnector;
use connectors::fetch::FetchConnector;
use connectors::notion::NotionConnector;
use gateway::{AdminCommand, DEFAULT_TOOL_PAGE_SIZE, Gateway, MailServer};
use local::{ADMIN_SOCKET, CERT_NAME, LEDGER, StateDir, TlsSource};
use mail::gmail::GmailRestMailbox;
use mail::imap_smtp::{ImapSmtpMailbox, SecretSource, TlsTrust};
use mail::ms_graph::MsGraphMailbox;
use mail::{Mailbox, SyntheticMailbox};
use vault::{LocalVault, VaultKey};

type Client = rmcp::service::RunningService<RoleClient, ClientInfo>;

#[derive(Parser)]
#[command(
    version,
    about = "Standalone MCP connector gateway (Streamable HTTP + stdio)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Serve Streamable HTTP MCP over HTTPS. Reads bearer tokens from piped stdin.
    Serve {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long, default_value = ".state")]
        state_dir: PathBuf,
        #[arg(long, default_value_t = 0)]
        port: u16,
        #[arg(long)]
        tls_cert: Option<PathBuf>,
        #[arg(long)]
        tls_key: Option<PathBuf>,
        #[arg(long = "allowed-host")]
        allowed_hosts: Vec<String>,
        #[arg(long)]
        dev_self_signed: bool,
    },
    /// Serve MCP over stdio using the same ServerHandler (no listening ports or TLS).
    McpStdio {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long, default_value = ".state")]
        state_dir: PathBuf,
        #[arg(long = "account")]
        accounts: Vec<AccountId>,
        #[arg(long)]
        read_only: bool,
        #[arg(long, value_enum)]
        approval_mode: Option<ApprovalMode>,
    },
    /// Manage encrypted account credentials in LocalVault.
    Account {
        #[command(subcommand)]
        command: AccountCommand,
    },
    /// Check local gateway state, configuration, and vault/ledger health.
    Doctor {
        #[arg(long, default_value = ".state")]
        state_dir: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        account_id: Option<AccountId>,
    },
    /// Check discovery, pagination and a read call. Read the bearer from stdin.
    McpTest {
        #[command(flatten)]
        endpoint: Endpoint,
    },
    /// Read the bearer on the first stdin line and the JSON object on the remaining lines.
    Call {
        #[command(flatten)]
        endpoint: Endpoint,
        tool: String,
    },
    /// Inspect or decide a send through the private local socket.
    Approvals {
        #[arg(long, default_value = ".state", global = true)]
        state_dir: PathBuf,
        #[arg(long, global = true)]
        account: Option<AccountId>,
        #[command(subcommand)]
        command: ApprovalsCommand,
    },
}

#[derive(Subcommand)]
enum AccountCommand {
    /// Store an account credential from piped stdin into the 0600 AEAD LocalVault.
    SetSecret {
        account_id: AccountId,
        #[arg(long, default_value = ".state")]
        state_dir: PathBuf,
        /// Read a base64 or 64-hex 32-byte master key from stdin line 1 before the secret.
        #[arg(long)]
        key_stdin: bool,
    },
}

#[derive(clap::Args)]
struct Endpoint {
    #[arg(long)]
    url: String,
    #[arg(long)]
    ca: PathBuf,
    #[arg(long)]
    protocol: Protocol,
}

#[derive(Clone, Copy, ValueEnum)]
enum Protocol {
    #[value(name = "2025-11-25")]
    Legacy,
    #[value(name = "2026-07-28")]
    Modern,
}

impl Protocol {
    fn version(self) -> ProtocolVersion {
        match self {
            Self::Legacy => ProtocolVersion::V_2025_11_25,
            Self::Modern => ProtocolVersion::V_2026_07_28,
        }
    }
}

#[derive(Subcommand)]
enum ApprovalsCommand {
    List,
    Preview { operation_id: Uuid },
    Approve { operation_id: Uuid },
    Deny { operation_id: Uuid },
    Receipt { operation_id: Uuid },
}

fn approvals_to_admin(command: ApprovalsCommand, account: Option<AccountId>) -> AdminCommand {
    match command {
        ApprovalsCommand::List => AdminCommand::List { account },
        ApprovalsCommand::Preview { operation_id } => AdminCommand::Preview {
            operation_id,
            account,
        },
        ApprovalsCommand::Approve { operation_id } => AdminCommand::Decide {
            operation_id,
            decision: Decision::Approve,
            account,
        },
        ApprovalsCommand::Deny { operation_id } => AdminCommand::Decide {
            operation_id,
            decision: Decision::Deny,
            account,
        },
        ApprovalsCommand::Receipt { operation_id } => AdminCommand::Receipt {
            operation_id,
            account,
        },
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Serve {
            config,
            state_dir,
            port,
            tls_cert,
            tls_key,
            allowed_hosts,
            dev_self_signed,
        } => {
            let app_config = match config {
                Some(path) => AppConfig::load(&path)?,
                None => AppConfig::synthetic_default(ApprovalMode::GatewayEnforced),
            };
            let (tls_source, effective_hosts) = resolve_tls_and_hosts(
                tls_cert,
                tls_key,
                dev_self_signed,
                &allowed_hosts,
                &app_config,
            )?;
            let bearers = read_bearers_from_stdin(&app_config)?;
            serve(
                state_dir,
                port,
                app_config,
                bearers,
                tls_source,
                effective_hosts,
            )
            .await?;
        }
        Command::McpStdio {
            config,
            state_dir,
            accounts,
            read_only,
            approval_mode,
        } => {
            let app_config = match config {
                Some(path) => {
                    anyhow::ensure!(
                        approval_mode.is_none(),
                        "--approval-mode cannot be combined with --config; set approval_mode per account in config"
                    );
                    AppConfig::load(&path)?
                }
                None => AppConfig::synthetic_default(
                    approval_mode.unwrap_or(ApprovalMode::HostDelegated),
                ),
            };
            let all_ids = app_config.account_ids();
            let allowed_accounts = if accounts.is_empty() {
                all_ids
            } else {
                for id in &accounts {
                    anyhow::ensure!(all_ids.contains(id), "unknown account_id: {id}");
                }
                accounts
            };
            let access = if read_only {
                Access::Read
            } else {
                Access::Write
            };
            let scope = if app_config.fetch_enabled() {
                SessionScope::new_allowing_empty(access, allowed_accounts)?
            } else {
                SessionScope::new(access, allowed_accounts)?
            };
            let dir = local::ensure_private_dir(&state_dir)?;
            let gateway = build_gateway(&app_config, &dir, DEFAULT_TOOL_PAGE_SIZE, false)?;
            let server = MailServer::new(gateway, scope);
            let running = server
                .serve(rmcp::transport::io::stdio())
                .await
                .map_err(|error| anyhow!("stdio MCP handshake failed: {error}"))?;
            running
                .waiting()
                .await
                .map_err(|error| anyhow!("stdio MCP task failed: {error}"))?;
        }
        Command::Account { command } => match command {
            AccountCommand::SetSecret {
                account_id,
                state_dir,
                key_stdin,
            } => {
                let mut input = piped_input()?;
                let vault = if key_stdin {
                    let key_line = read_secret_line(&mut input, 256)?;
                    let key =
                        VaultKey::from_encoded(key_line).map_err(|error| anyhow!("{error}"))?;
                    LocalVault::open_with_key(&state_dir, key)
                        .map_err(|error| anyhow!("{error}"))?
                } else {
                    LocalVault::open(&state_dir).map_err(|error| anyhow!("{error}"))?
                };
                let secret = read_secret_line(&mut input, 4098)?;
                vault
                    .set_secret(account_id.as_str(), secret)
                    .map_err(|error| anyhow!("{error}"))?;
                println!(
                    "{}",
                    json!({"account_id": account_id, "status": "secret_stored"})
                );
            }
        },
        Command::Doctor {
            state_dir,
            config,
            account_id,
        } => {
            if config.is_none() && account_id.is_none() && state_dir.join(ADMIN_SOCKET).exists() {
                let result = local::admin_request(&state_dir, AdminCommand::Doctor).await?;
                println!("{}", serde_json::to_string_pretty(&result)?);
            } else {
                let app_config = match config {
                    Some(path) => AppConfig::load(&path)?,
                    None => AppConfig::synthetic_default(ApprovalMode::GatewayEnforced),
                };
                let result = doctor_direct(&state_dir, &app_config, account_id.as_ref()).await?;
                println!("{}", serde_json::to_string_pretty(&result)?);
            }
        }
        Command::McpTest { endpoint } => {
            let bearer = BearerSecret::read_line(&mut piped_input()?)?;
            let mut client = connect(&endpoint, &bearer).await?;
            let count = client
                .list_all_tools()
                .await
                .context("list MCP tools")?
                .len();
            anyhow::ensure!(count >= 3, "expected all three read tools");
            let result = client
                .call_tool(CallToolRequestParams::new("list_folders"))
                .await?;
            anyhow::ensure!(result.is_error != Some(true), "folder listing failed");
            client.close_with_timeout(Duration::from_secs(2)).await?;
            println!(
                "{}",
                json!({"protocol":endpoint.protocol.version(),"tools":count,"read":"ok"})
            );
        }
        Command::Call { endpoint, tool } => {
            let (bearer, arguments) = {
                let mut input = piped_input()?;
                let bearer = BearerSecret::read_line(&mut input)?;
                let mut body = Zeroizing::new(Vec::new());
                input.take(256 * 1024 + 1).read_to_end(&mut body)?;
                anyhow::ensure!(body.len() <= 256 * 1024, "arguments exceed 256 KiB");
                let arguments: JsonObject = if body.iter().all(u8::is_ascii_whitespace) {
                    JsonObject::new()
                } else {
                    serde_json::from_slice(&body)
                        .map_err(|_| anyhow!("expected a JSON argument object"))?
                };
                (bearer, arguments)
            };
            let mut client = connect(&endpoint, &bearer).await?;
            let result = client
                .call_tool(CallToolRequestParams::new(tool).with_arguments(arguments))
                .await?;
            client.close_with_timeout(Duration::from_secs(2)).await?;
            println!("{}", serde_json::to_string(&result)?);
            anyhow::ensure!(result.is_error != Some(true), "tool returned an error");
        }
        Command::Approvals {
            state_dir,
            account,
            command,
        } => {
            let result =
                local::admin_request(&state_dir, approvals_to_admin(command, account)).await?;
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
    }
    Ok(())
}

fn resolve_tls_and_hosts(
    tls_cert: Option<PathBuf>,
    tls_key: Option<PathBuf>,
    dev_self_signed: bool,
    cli_hosts: &[String],
    app_config: &AppConfig,
) -> Result<(TlsSource, Vec<String>)> {
    let mut hosts: Vec<String> = app_config.server.allowed_hosts.clone();
    for host in cli_hosts {
        let validated = validate_allowed_host(host)?;
        if !hosts.contains(&validated) {
            hosts.push(validated);
        }
    }
    match (tls_cert, tls_key) {
        (Some(cert_path), Some(key_path)) => {
            anyhow::ensure!(
                !dev_self_signed,
                "--dev-self-signed cannot be combined with --tls-cert/--tls-key"
            );
            anyhow::ensure!(
                !hosts.is_empty(),
                "external TLS requires at least one --allowed-host (or server.allowed_hosts in config)"
            );
            Ok((
                TlsSource::External {
                    cert_path,
                    key_path,
                },
                hosts,
            ))
        }
        (None, None) => {
            for default_host in ["127.0.0.1", "localhost"] {
                if !hosts.iter().any(|h| h == default_host) {
                    hosts.push(default_host.to_owned());
                }
            }
            Ok((TlsSource::DevSelfSigned, hosts))
        }
        _ => anyhow::bail!("--tls-cert and --tls-key must be provided together"),
    }
}

fn read_bearers_from_stdin(app_config: &AppConfig) -> Result<BearerRegistry> {
    let mut input = piped_input()?;
    let allow_empty = app_config.fetch_enabled();
    if app_config.bearers.is_empty() {
        let read = BearerSecret::read_line(&mut input)?;
        let write = BearerSecret::read_line(&mut input)?;
        let allowed = app_config.account_ids();
        if allow_empty {
            BearerRegistry::from_pairs(vec![
                (
                    read,
                    SessionScope::new_allowing_empty(Access::Read, allowed.clone())?,
                ),
                (
                    write,
                    SessionScope::new_allowing_empty(Access::Write, allowed)?,
                ),
            ])
        } else {
            BearerRegistry::read_write_pair(read, write, allowed)
        }
    } else {
        let mut pairs = Vec::with_capacity(app_config.bearers.len());
        for binding in &app_config.bearers {
            let secret = BearerSecret::read_line(&mut input)?;
            let scope = if allow_empty {
                SessionScope::new_allowing_empty(binding.access, binding.allowed_accounts.clone())?
            } else {
                SessionScope::new(binding.access, binding.allowed_accounts.clone())?
            };
            pairs.push((secret, scope));
        }
        BearerRegistry::from_pairs(pairs)
    }
}

async fn doctor_direct(
    state_dir: &Path,
    app_config: &AppConfig,
    account_id: Option<&AccountId>,
) -> Result<serde_json::Value> {
    let dir = local::ensure_private_dir(state_dir)?;
    let has_data = dir.join(vault::VAULT_DATA_NAME).exists();
    let has_key = dir.join(vault::VAULT_KEY_NAME).exists();
    let (vault_status, vault) = match (has_data, has_key) {
        (true, true) => (
            "ready",
            Some(std::sync::Arc::new(
                LocalVault::open(&dir).map_err(|error| anyhow!("{error}"))?,
            )),
        ),
        (true, false) => ("key_stdin_required", None),
        (false, _) => ("ready", None),
    };
    let mut selected = Vec::new();
    for account in &app_config.accounts {
        if let Some(target) = account_id
            && &account.account_id != target
        {
            continue;
        }
        let secret_configured = match (&vault, vault_status) {
            (Some(v), _) => json!(
                v.has_secret(account.account_id.as_str())
                    .map_err(|error| anyhow!("{error}"))?
            ),
            (None, "key_stdin_required") => serde_json::Value::Null,
            (None, _) => json!(false),
        };
        let mut entry = json!({
            "account_id": account.account_id,
            "provider": account.provider,
            "email": account.email,
            "approval_mode": account.approval_mode,
            "secret_configured": secret_configured,
        });
        if account.provider != ProviderKind::Synthetic
            && let Some(v) = &vault
            && secret_configured == json!(true)
        {
            entry["probe"] = match account.provider {
                ProviderKind::GmailApi => {
                    let mailbox = GmailRestMailbox::new(
                        account.clone(),
                        std::sync::Arc::clone(v),
                        TlsTrust::WebPki,
                    )?;
                    mailbox.doctor_probe().await
                }
                ProviderKind::MicrosoftGraph => {
                    let mailbox = MsGraphMailbox::new(
                        account.clone(),
                        std::sync::Arc::clone(v),
                        TlsTrust::WebPki,
                    )?;
                    mailbox.doctor_probe().await
                }
                _ => {
                    let mailbox = ImapSmtpMailbox::new(
                        account.clone(),
                        SecretSource::Vault(std::sync::Arc::clone(v)),
                        TlsTrust::WebPki,
                    )?;
                    mailbox.doctor_probe().await
                }
            };
        }
        selected.push(entry);
    }
    for feishu in &app_config.feishu {
        if let Some(target) = account_id
            && &feishu.account_id != target
        {
            continue;
        }
        let secret_configured = match (&vault, vault_status) {
            (Some(v), _) => json!(
                v.has_secret(feishu.account_id.as_str())
                    .map_err(|error| anyhow!("{error}"))?
            ),
            (None, "key_stdin_required") => serde_json::Value::Null,
            (None, _) => json!(false),
        };
        selected.push(json!({
            "account_id": feishu.account_id,
            "provider": "feishu",
            "app_id": feishu.app_id,
            "secret_configured": secret_configured,
        }));
    }
    for notion in &app_config.notion {
        if let Some(target) = account_id
            && &notion.account_id != target
        {
            continue;
        }
        let secret_configured = match (&vault, vault_status) {
            (Some(v), _) => json!(
                v.has_secret(notion.account_id.as_str())
                    .map_err(|error| anyhow!("{error}"))?
            ),
            (None, "key_stdin_required") => serde_json::Value::Null,
            (None, _) => json!(false),
        };
        selected.push(json!({
            "account_id": notion.account_id,
            "provider": "notion",
            "secret_configured": secret_configured,
        }));
    }
    for aliyun in &app_config.aliyun {
        if let Some(target) = account_id
            && &aliyun.account_id != target
        {
            continue;
        }
        let secret_configured = match (&vault, vault_status) {
            (Some(v), _) => json!(
                v.has_secret(aliyun.account_id.as_str())
                    .map_err(|error| anyhow!("{error}"))?
            ),
            (None, "key_stdin_required") => serde_json::Value::Null,
            (None, _) => json!(false),
        };
        selected.push(json!({
            "account_id": aliyun.account_id,
            "provider": "aliyun",
            "allowed_regions": aliyun.allowed_regions,
            "allowed_namespaces": aliyun.allowed_namespaces,
            "secret_configured": secret_configured,
        }));
    }
    anyhow::ensure!(
        !selected.is_empty() || (account_id.is_none() && app_config.fetch_enabled()),
        "unknown account_id in doctor check"
    );
    Ok(json!({
        "mode": "direct",
        "accounts": selected,
        "fetch_enabled": app_config.fetch_enabled(),
        "protocols": ["2025-11-25", "2026-07-28"],
        "vault": vault_status,
    }))
}

fn build_gateway(
    app_config: &AppConfig,
    state_dir: &Path,
    tool_page_size: usize,
    recover_in_flight: bool,
) -> Result<std::sync::Arc<Gateway>> {
    let needs_vault = app_config
        .accounts
        .iter()
        .any(|a| a.provider != ProviderKind::Synthetic)
        || !app_config.feishu.is_empty()
        || !app_config.notion.is_empty()
        || !app_config.aliyun.is_empty();
    let vault = if needs_vault {
        Some(std::sync::Arc::new(
            LocalVault::open(state_dir).map_err(|error| anyhow!("{error}"))?,
        ))
    } else {
        None
    };

    let mut accounts: Vec<(config::AccountProfile, Box<dyn Mailbox>)> =
        Vec::with_capacity(app_config.accounts.len());
    for profile in &app_config.accounts {
        let mailbox: Box<dyn Mailbox> = match profile.provider {
            ProviderKind::Synthetic => Box::new(SyntheticMailbox::for_account(
                profile.account_id.clone(),
                profile.email.clone(),
            )),
            ProviderKind::GmailApi => {
                let v = vault
                    .as_ref()
                    .expect("vault initialized for non-synthetic accounts");
                Box::new(GmailRestMailbox::new(
                    profile.clone(),
                    std::sync::Arc::clone(v),
                    TlsTrust::WebPki,
                )?)
            }
            ProviderKind::MicrosoftGraph => {
                let v = vault
                    .as_ref()
                    .expect("vault initialized for non-synthetic accounts");
                Box::new(MsGraphMailbox::new(
                    profile.clone(),
                    std::sync::Arc::clone(v),
                    TlsTrust::WebPki,
                )?)
            }
            _ => {
                let v = vault
                    .as_ref()
                    .expect("vault initialized for non-synthetic accounts");
                Box::new(ImapSmtpMailbox::new(
                    profile.clone(),
                    SecretSource::Vault(std::sync::Arc::clone(v)),
                    TlsTrust::WebPki,
                )?)
            }
        };
        accounts.push((profile.clone(), mailbox));
    }

    let fetch = match &app_config.fetch {
        Some(cfg) if cfg.enabled => Some(FetchConnector::new(cfg, TlsTrust::WebPki)?),
        _ => None,
    };

    let mut feishu = BTreeMap::new();
    for cfg in &app_config.feishu {
        let v = vault
            .as_ref()
            .expect("vault initialized for Feishu connector");
        let id = cfg.account_id.clone();
        feishu.insert(
            id,
            FeishuConnector::new(cfg.clone(), std::sync::Arc::clone(v), TlsTrust::WebPki)?,
        );
    }

    let mut notion = BTreeMap::new();
    for cfg in &app_config.notion {
        let v = vault
            .as_ref()
            .expect("vault initialized for Notion connector");
        let id = cfg.account_id.clone();
        notion.insert(
            id,
            NotionConnector::new(cfg.clone(), std::sync::Arc::clone(v), TlsTrust::WebPki)?,
        );
    }

    let mut aliyun = BTreeMap::new();
    for cfg in &app_config.aliyun {
        let v = vault
            .as_ref()
            .expect("vault initialized for Aliyun connector");
        let id = cfg.account_id.clone();
        aliyun.insert(
            id,
            AliyunConnector::new(cfg.clone(), std::sync::Arc::clone(v), TlsTrust::WebPki)?,
        );
    }

    Gateway::open_with_connectors(
        accounts,
        fetch,
        feishu,
        notion,
        aliyun,
        &state_dir.join(LEDGER),
        tool_page_size,
        recover_in_flight,
    )
}

fn piped_input() -> Result<io::StdinLock<'static>> {
    let stdin = io::stdin();
    anyhow::ensure!(
        !stdin.is_terminal(),
        "provide secrets over stdin using a pipe"
    );
    Ok(stdin.lock())
}

fn read_secret_line(input: &mut impl io::BufRead, max_bytes: u64) -> Result<Zeroizing<String>> {
    let mut line = Zeroizing::new(String::new());
    io::Read::take(input, max_bytes).read_line(&mut line)?;
    let last = line.trim_end_matches(['\n', '\r']).len();
    line.truncate(last);
    anyhow::ensure!(!line.is_empty(), "secret input is empty");
    Ok(line)
}

async fn serve(
    state_dir: PathBuf,
    port: u16,
    app_config: AppConfig,
    bearers: BearerRegistry,
    tls_source: TlsSource,
    allowed_hosts: Vec<String>,
) -> Result<()> {
    let (state, control) = StateDir::open(&state_dir)?;
    let gateway = build_gateway(&app_config, state.path(), DEFAULT_TOOL_PAGE_SIZE, true)?;
    let tls = local::tls(state.path(), &tls_source)?;
    let listener = local::bind_https(port).await?;
    let address = listener.local_addr()?;
    let mut admin = local::spawn_admin(control, gateway.clone());

    let ready = match &tls_source {
        TlsSource::DevSelfSigned => json!({
            "url": format!("https://{address}/mcp"),
            "ca": state.path().join(CERT_NAME),
            "tls": "dev_self_signed",
            "allowed_hosts": allowed_hosts,
            "mode": "synthetic"
        }),
        TlsSource::External { .. } => json!({
            "url": format!("https://{address}/mcp"),
            "tls": "external",
            "allowed_hosts": allowed_hosts,
            "mode": "synthetic"
        }),
    };
    println!("{ready}");
    io::stdout().flush()?;

    let finished = tokio::select! {
        result = local::https(listener, tls, gateway::router(gateway, bearers, allowed_hosts)) => result.map_err(Into::into),
        result = &mut admin => result?,
        result = tokio::signal::ctrl_c() => result.map_err(Into::into),
    };
    admin.abort();
    finished
}

async fn connect(endpoint: &Endpoint, bearer: &BearerSecret) -> Result<Client> {
    let url = reqwest::Url::parse(&endpoint.url).context("invalid MCP URL")?;
    anyhow::ensure!(
        url.scheme() == "https"
            && url.host_str().is_some()
            && url.path() == "/mcp"
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "MCP URL must be https://<host>[:<port>]/mcp"
    );
    let http = http_client(&endpoint.ca)?;
    let mut config = StreamableHttpClientTransportConfig::with_uri(url.as_str().to_owned())
        .auth_header(bearer.as_str());
    config.retry_config = std::sync::Arc::new(NeverRetry::default());
    config.reinit_on_expired_session = false;
    let transport = StreamableHttpClientTransport::with_client(http, config);
    let lifecycle = match endpoint.protocol {
        Protocol::Legacy => ClientLifecycleMode::Initialize,
        Protocol::Modern => ClientLifecycleMode::Discover {
            preferred_versions: vec![endpoint.protocol.version()],
        },
    };
    let client = ClientInfo::new(
        ClientCapabilities::default(),
        Implementation::new("connectors-cli", env!("CARGO_PKG_VERSION")),
    )
    .with_protocol_version(endpoint.protocol.version());
    tokio::time::timeout(
        Duration::from_secs(10),
        client.serve_with_lifecycle(transport, lifecycle),
    )
    .await
    .context("MCP handshake deadline")?
    .map_err(|_| anyhow!("MCP handshake failed"))
}

fn http_client(ca: &Path) -> Result<reqwest::Client> {
    use rustls::pki_types::{CertificateDer, pem::PemObject as _};

    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(ca)? {
        roots.add(cert?)?;
    }
    let tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .tls_backend_preconfigured(tls)
        .timeout(Duration::from_secs(60))
        .build()?)
}
