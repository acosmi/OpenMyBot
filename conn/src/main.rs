mod approvals;
mod gateway;
mod local;
mod mail;

#[cfg(test)]
mod tests;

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
use rmcp::{ClientLifecycleMode, ClientServiceExt as _, RoleClient};
use serde_json::json;
use uuid::Uuid;
use zeroize::Zeroizing;

use approvals::Decision;
use gateway::{AdminCommand, Bearers, Gateway};
use local::{CERT_NAME, LEDGER, StateDir};
use mail::SyntheticMailbox;

type Client = rmcp::service::RunningService<RoleClient, ClientInfo>;

#[derive(Parser)]
#[command(version, about = "Local MCP gateway with a synthetic mailbox")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Read the read and write bearer tokens from two lines on stdin.
    Serve {
        #[arg(long, default_value = ".m0")]
        state_dir: PathBuf,
        #[arg(long, default_value_t = 0)]
        port: u16,
    },
    /// Check the local synthetic gateway and receipt store.
    Doctor {
        #[arg(long, default_value = ".m0")]
        state_dir: PathBuf,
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
        #[arg(long, default_value = ".m0", global = true)]
        state_dir: PathBuf,
        #[command(subcommand)]
        command: ApprovalsCommand,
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

impl From<ApprovalsCommand> for AdminCommand {
    fn from(command: ApprovalsCommand) -> Self {
        match command {
            ApprovalsCommand::List => Self::List,
            ApprovalsCommand::Preview { operation_id } => Self::Preview { operation_id },
            ApprovalsCommand::Approve { operation_id } => Self::Decide {
                operation_id,
                decision: Decision::Approve,
            },
            ApprovalsCommand::Deny { operation_id } => Self::Decide {
                operation_id,
                decision: Decision::Deny,
            },
            ApprovalsCommand::Receipt { operation_id } => Self::Receipt { operation_id },
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Serve { state_dir, port } => {
            let bearers = {
                let mut input = piped_input()?;
                let read = token(&mut input)?;
                let write = token(&mut input)?;
                Bearers::new(&read, &write)?
            };
            serve(state_dir, port, bearers).await?;
        }
        Command::Doctor { state_dir } => {
            let result = local::admin_request(&state_dir, AdminCommand::Doctor).await?;
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
        Command::McpTest { endpoint } => {
            let bearer = token(&mut piped_input()?)?;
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
                let bearer = token(&mut input)?;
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
        Command::Approvals { state_dir, command } => {
            let result = local::admin_request(&state_dir, command.into()).await?;
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
    }
    Ok(())
}

fn piped_input() -> Result<io::StdinLock<'static>> {
    let stdin = io::stdin();
    anyhow::ensure!(
        !stdin.is_terminal(),
        "provide secrets over stdin using a pipe"
    );
    Ok(stdin.lock())
}

fn token(input: &mut impl io::BufRead) -> Result<Zeroizing<String>> {
    let mut data = Zeroizing::new(String::new());
    input.take(515).read_line(&mut data)?;
    let last = data.trim_end_matches(['\n', '\r']).len();
    data.truncate(last);
    anyhow::ensure!(
        !data.is_empty() && data.len() <= 512,
        "missing or invalid bearer token"
    );
    Ok(data)
}

async fn serve(state_dir: PathBuf, port: u16, bearers: Bearers) -> Result<()> {
    let (state, control) = StateDir::open(&state_dir)?;
    let gateway = Gateway::open(SyntheticMailbox::new(), &state.path().join(LEDGER))?;
    let tls = local::tls(state.path())?;
    let listener = local::bind_https(port).await?;
    let address = listener.local_addr()?;
    let mut admin = local::spawn_admin(control, gateway.clone());
    println!(
        "{}",
        json!({
            "url":format!("https://{address}/mcp"),
            "ca":state.path().join(CERT_NAME),
            "mode":"synthetic"
        })
    );
    io::stdout().flush()?;

    let finished = tokio::select! {
        result = local::https(listener, tls, gateway::router(gateway, bearers)) => result.map_err(Into::into),
        result = &mut admin => result?,
        result = tokio::signal::ctrl_c() => result.map_err(Into::into),
    };
    admin.abort();
    finished
}

async fn connect(endpoint: &Endpoint, bearer: &str) -> Result<Client> {
    let url = reqwest::Url::parse(&endpoint.url).context("invalid MCP URL")?;
    anyhow::ensure!(
        url.scheme() == "https"
            && url.host_str() == Some("127.0.0.1")
            && url.path() == "/mcp"
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "local MCP URL must be https://127.0.0.1:<port>/mcp"
    );
    let http = http_client(&endpoint.ca)?;
    let mut config =
        StreamableHttpClientTransportConfig::with_uri(url.as_str().to_owned()).auth_header(bearer);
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
    roots.add(CertificateDer::from_pem_file(ca)?)?;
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
