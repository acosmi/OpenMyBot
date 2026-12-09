use std::fs::{DirBuilder, File, OpenOptions};
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::unix::fs::{DirBuilderExt as _, FileTypeExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};
use axum::Router;
use hyper::server::conn::http1;
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use rcgen::CertifiedKey;
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, UnixListener, UnixStream};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

use crate::gateway::{AdminCommand, Gateway};

pub(crate) const CERT_NAME: &str = "ca.pem";
pub(crate) const CERT_DER_NAME: &str = "ca.der";
pub(crate) const ADMIN_SOCKET: &str = "approvals.sock";
pub(crate) const LEDGER: &str = "receipts.sqlite3";

pub(crate) fn ensure_private_dir(path: &Path) -> Result<PathBuf> {
    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error).context("create private state directory"),
    }
    let metadata = std::fs::symlink_metadata(path)?;
    anyhow::ensure!(
        metadata.is_dir() && metadata.permissions().mode() & 0o077 == 0,
        "state directory must be a private directory with mode 0700"
    );
    Ok(path.canonicalize()?)
}

pub(crate) struct StateDir {
    directory: PathBuf,
    _lock: File,
}

impl StateDir {
    pub fn open(path: &Path) -> Result<(Self, UnixListener)> {
        let directory = ensure_private_dir(path)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(directory.join("serve.lock"))?;
        lock.try_lock()
            .context("state directory is already in use")?;

        let socket = directory.join(ADMIN_SOCKET);
        match std::fs::symlink_metadata(&socket) {
            Ok(meta) if meta.file_type().is_socket() => std::fs::remove_file(&socket)?,
            Ok(_) => anyhow::bail!("approval socket path is occupied"),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("inspect previous approval socket"),
        }
        let state = Self {
            directory,
            _lock: lock,
        };
        let listener = UnixListener::bind(&socket).context("bind private approval socket")?;
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))?;
        Ok((state, listener))
    }

    pub fn path(&self) -> &Path {
        &self.directory
    }
}

impl Drop for StateDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.directory.join(ADMIN_SOCKET));
    }
}

pub(crate) enum TlsSource {
    DevSelfSigned,
    External {
        cert_path: PathBuf,
        key_path: PathBuf,
    },
}

pub(crate) fn tls(state_dir: &Path, source: &TlsSource) -> Result<TlsAcceptor> {
    match source {
        TlsSource::DevSelfSigned => {
            let CertifiedKey { cert, signing_key } = rcgen::generate_simple_self_signed(vec![
                "127.0.0.1".to_owned(),
                "localhost".to_owned(),
            ])?;
            let config = ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.der().clone()],
                    PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
                )?;
            std::fs::write(state_dir.join(CERT_NAME), cert.pem())?;
            std::fs::write(state_dir.join(CERT_DER_NAME), cert.der().as_ref())?;
            Ok(TlsAcceptor::from(Arc::new(config)))
        }
        TlsSource::External {
            cert_path,
            key_path,
        } => {
            let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
                .context("read TLS certificate PEM file")?
                .collect::<Result<_, _>>()
                .context("parse TLS certificate chain")?;
            anyhow::ensure!(!certs.is_empty(), "TLS certificate PEM file is empty");
            let key =
                PrivateKeyDer::from_pem_file(key_path).context("read TLS private key PEM file")?;
            let config = ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .context("configure external TLS certificate and key")?;
            Ok(TlsAcceptor::from(Arc::new(config)))
        }
    }
}

pub(crate) async fn bind_https(port: u16) -> io::Result<TcpListener> {
    TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)).await
}

pub(crate) async fn https(
    listener: TcpListener,
    tls: TlsAcceptor,
    router: Router,
) -> io::Result<()> {
    let mut connections = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            result = listener.accept() => {
                let (socket, _) = result?;
                let tls = tls.clone();
                let service = TowerToHyperService::new(router.clone());
                connections.spawn(async move {
                    if let Ok(Ok(stream)) = tokio::time::timeout(Duration::from_secs(5), tls.accept(socket)).await {
                        let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), service).await;
                    }
                });
            }
            _ = connections.join_next(), if !connections.is_empty() => {}
        }
    }
}

pub(crate) fn spawn_admin(listener: UnixListener, gateway: Arc<Gateway>) -> JoinHandle<Result<()>> {
    tokio::spawn(async move {
        let mut sweep = tokio::time::interval(Duration::from_secs(1));
        let mut connections = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                result = listener.accept() => {
                    let (socket, _) = result?;
                    let gateway = Arc::clone(&gateway);
                    connections.spawn(async move {
                        let _ = tokio::time::timeout(Duration::from_secs(5), admin_exchange(socket, gateway)).await;
                    });
                }
                _ = connections.join_next(), if !connections.is_empty() => {}
                _ = sweep.tick() => gateway.expire()?,
            }
        }
    })
}

async fn admin_exchange(mut socket: UnixStream, gateway: Arc<Gateway>) -> Result<()> {
    let mut line = Vec::new();
    BufReader::new((&mut socket).take(4 * 1024))
        .read_until(b'\n', &mut line)
        .await?;
    let response = match serde_json::from_slice(&line) {
        Ok(command) => match gateway.admin(command) {
            Ok(value) => json!({"ok":true,"result":value}),
            Err(error) => json!({"ok":false,"error":error.to_string()}),
        },
        Err(_) => json!({"ok":false,"error":"invalid_control_request"}),
    };
    socket.write_all(&serde_json::to_vec(&response)?).await?;
    Ok(())
}

pub(crate) async fn admin_request(path: &Path, command: AdminCommand) -> Result<Value> {
    let mut socket = UnixStream::connect(path.join(ADMIN_SOCKET))
        .await
        .context("connect to local approval socket")?;
    let mut bytes = serde_json::to_vec(&command)?;
    bytes.push(b'\n');
    socket.write_all(&bytes).await?;
    let mut response = Vec::new();
    socket.take(512 * 1024).read_to_end(&mut response).await?;
    let mut response: Value = serde_json::from_slice(&response)?;
    anyhow::ensure!(
        response["ok"].as_bool() == Some(true),
        "{}",
        response["error"]
            .as_str()
            .unwrap_or("control_request_failed")
    );
    Ok(response["result"].take())
}
