mod dingtalk;
mod frame;
mod protocol;

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

use dingtalk::{
    CHANNEL_KIND, DingTalkConfig, DingTalkPlugin, Outbox, PLUGIN_NAME, PLUGIN_VERSION, SendOutcome,
};
use frame::{FrameError, decode, encode, read_frame, write_frame};
use protocol::{FromPlugin, PROTOCOL, ToPlugin};

#[derive(Debug, thiserror::Error)]
enum RuntimeError {
    #[error("frame")]
    Frame(#[from] FrameError),
    #[error("handshake")]
    Handshake,
}

async fn run_plugin_io<R, W>(
    mut plugin: DingTalkPlugin,
    mut reader: R,
    mut writer: W,
) -> Result<(), RuntimeError>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let Some(first) = read_frame(&mut reader).await? else {
        return Err(RuntimeError::Handshake);
    };
    let ToPlugin::Hello {
        protocol,
        channel_kind,
        limits,
    } = decode(&first)?
    else {
        return Err(RuntimeError::Handshake);
    };
    if protocol != PROTOCOL || channel_kind != CHANNEL_KIND {
        return Err(RuntimeError::Handshake);
    }

    let hello_ok = FromPlugin::HelloOk {
        plugin_name: PLUGIN_NAME.to_owned(),
        plugin_version: PLUGIN_VERSION.to_owned(),
        channel_kind: CHANNEL_KIND.to_owned(),
    };
    write_frame(&mut writer, &encode(&hello_ok)?).await?;

    let (frames_tx, mut frames_rx) = mpsc::channel::<FromPlugin>(64);
    let writer_task = tokio::spawn(async move {
        while let Some(msg) = frames_rx.recv().await {
            let Ok(payload) = encode(&msg) else {
                break;
            };
            if write_frame(&mut writer, &payload).await.is_err() {
                break;
            }
        }
    });

    let waiters: Arc<Mutex<HashMap<String, oneshot::Sender<()>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let (commands_tx, mut commands_rx) = mpsc::channel::<ToPlugin>(64);
    let reader_task = tokio::spawn({
        let waiters = Arc::clone(&waiters);
        async move {
            while let Some(payload) = read_frame(&mut reader).await? {
                match decode::<ToPlugin>(&payload)? {
                    ToPlugin::Accepted { event_key } => {
                        if let Some(waiter) = waiters
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&event_key)
                        {
                            let _ = waiter.send(());
                        }
                    }
                    command => {
                        if commands_tx.send(command).await.is_err() {
                            break;
                        }
                    }
                }
            }
            Ok::<(), FrameError>(())
        }
    });

    let outbox = Outbox::new(
        frames_tx.clone(),
        waiters,
        Duration::from_millis(limits.ack_timeout_ms),
    );
    let send_timeout = Duration::from_millis(limits.send_timeout_ms);

    let mut loop_error: Option<RuntimeError> = None;
    while let Some(command) = commands_rx.recv().await {
        let reply = match command {
            ToPlugin::Verify {
                credential,
                source_key,
            } => match plugin.verify(Zeroizing::new(credential), source_key).await {
                Ok(source_key) => FromPlugin::Verified { source_key },
                Err(code) => FromPlugin::VerifyFailed { code },
            },
            ToPlugin::Start {
                source_key,
                credential,
                last_event_key: _,
                last_accepted_at: _,
            } => {
                plugin
                    .start(source_key, Zeroizing::new(credential), outbox.clone())
                    .await;
                continue;
            }
            ToPlugin::Stop {} => {
                plugin.stop().await;
                continue;
            }
            ToPlugin::Send {
                delivery_id,
                chat_key,
                body,
                idempotency_key,
            } => match plugin
                .send(chat_key, body, idempotency_key, send_timeout)
                .await
            {
                SendOutcome::Sent {
                    platform_message_id,
                } => FromPlugin::Sent {
                    delivery_id,
                    platform_message_id,
                },
                SendOutcome::Failed {
                    class,
                    code,
                    retry_after_ms,
                } => FromPlugin::SendFailed {
                    delivery_id,
                    class,
                    code,
                    retry_after_ms,
                },
            },
            ToPlugin::Hello { .. } | ToPlugin::Accepted { .. } => {
                loop_error = Some(RuntimeError::Handshake);
                break;
            }
        };
        if frames_tx.send(reply).await.is_err() {
            break;
        }
    }

    plugin.stop().await;
    drop(outbox);
    drop(frames_tx);
    let _ = writer_task.await;
    if let Some(err) = loop_error {
        reader_task.abort();
        return Err(err);
    }
    reader_task.await.map_err(|_| RuntimeError::Handshake)??;
    Ok(())
}

fn build_config_from_args() -> Result<DingTalkConfig, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    #[cfg(not(any(test, feature = "testkit")))]
    {
        if !args.is_empty() {
            return Err("unexpected_cli_arguments".to_owned());
        }
        Ok(DingTalkConfig::production())
    }
    #[cfg(any(test, feature = "testkit"))]
    {
        use rustls::pki_types::CertificateDer;
        use rustls::pki_types::pem::PemObject as _;

        let mut cfg = DingTalkConfig::production();
        let mut idx = 0;
        while idx < args.len() {
            match args[idx].as_str() {
                "--api-base" => {
                    let val = args
                        .get(idx + 1)
                        .ok_or_else(|| "missing_api_base".to_owned())?;
                    let parsed = url::Url::parse(val).map_err(|_| "invalid_api_base".to_owned())?;
                    if parsed.scheme() != "https" {
                        return Err("api_base_must_be_https".to_owned());
                    }
                    cfg.api_base = val.clone();
                    cfg.initial_backoff = Duration::from_millis(20);
                    cfg.max_backoff = Duration::from_millis(100);
                    idx += 2;
                }
                "--ca-pem" => {
                    let path = args
                        .get(idx + 1)
                        .ok_or_else(|| "missing_ca_pem".to_owned())?;
                    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(path)
                        .map_err(|_| "invalid_ca_pem".to_owned())?
                        .collect::<Result<_, _>>()
                        .map_err(|_| "invalid_ca_pem".to_owned())?;
                    cfg.tls_trust = dingtalk::TlsTrust::CustomRoots(certs);
                    idx += 2;
                }
                _ => return Err("unexpected_cli_arguments".to_owned()),
            }
        }
        Ok(cfg)
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let config = match build_config_from_args() {
        Ok(cfg) => cfg,
        Err(code) => {
            eprintln!("{code}");
            return ExitCode::FAILURE;
        }
    };
    let plugin = match DingTalkPlugin::new(config) {
        Ok(p) => p,
        Err(code) => {
            eprintln!("{code}");
            return ExitCode::FAILURE;
        }
    };
    match run_plugin_io(plugin, tokio::io::stdin(), tokio::io::stdout()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{err}");
            ExitCode::FAILURE
        }
    }
}
