//! Desktop loopback binary WebSocket screen transport (`spec revision R487`; §11.2b, §12.4 R189).
//!
//! Binds `127.0.0.1:0` before the first UI response so the host can inject the exact loopback
//! port into CSP (`connect-src 'self' ws://127.0.0.1:<port>`) and `POST /api/screen/sessions`
//! (`wsUrl`). Consumes one-time tickets before writing `101 Switching Protocols`, selects only
//! `openbot.screen.v1`, streams latest-frame binary payloads under the R189 per-connection budget,
//! rejects all inbound application messages with `1008 screen_input_not_enabled`, and closes
//! viewers immediately with `1008 screen_revoked` when the bound main window unbinds.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt as _, StreamExt as _};
use http::header::{HOST, ORIGIN};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, Version};
use openmybot_computer::screen::{
    SCREEN_VIEWER_MAX_BINARY_BYTES, SCREEN_VIEWER_PROTOCOL, ScreenHub, ScreenHubError,
    ScreenViewer, ScreenViewerBinding, ScreenViewerFrame,
};
use openmybot_contracts::auth::AuthContext;
use openmybot_contracts::recovery::RecoveryAdmissionLease;
use openmybot_contracts::request_binding::VerifiedHostRequestBinding;
use time::OffsetDateTime;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep_until, timeout};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::create_response;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Role, WebSocketConfig};

use crate::cancel::CancellationToken;
use crate::tauri_host::{
    DesktopScreenUnbindHook, DesktopTauriProtocol, TauriHostError, desktop_main_webview_origin,
};

const SCREEN_PATH: &str = "/api/screen";
const MAX_HANDSHAKE_BYTES: usize = 8192;
const MAX_HANDSHAKE_HEADERS: usize = 64;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const SCREEN_WS_INPUT_LIMIT: usize = 1024;
const CLOSE_TIMEOUT: Duration = Duration::from_millis(100);
const SEC_WEBSOCKET_PROTOCOL: &str = "sec-websocket-protocol";

/// Failure starting or attaching the Desktop loopback screen transport.
#[derive(Debug, thiserror::Error)]
pub enum DesktopScreenTransportError {
    /// Scheme or main window label failed validation.
    #[error("desktop_screen_transport_invalid_config")]
    InvalidConfig,
    /// Loopback TCP bind failed.
    #[error("desktop_screen_transport_bind_failed")]
    BindFailed,
    /// Protocol rejected attachment (already attached or window already bound).
    #[error(transparent)]
    Host(#[from] TauriHostError),
}

#[derive(Clone, Copy)]
struct SocketLimits {
    bytes_per_second: u64,
    burst_bytes: u64,
    ping_interval: Duration,
    idle: Duration,
    write: Duration,
}

const SOCKET_LIMITS: SocketLimits = SocketLimits {
    bytes_per_second: 8 * 1024 * 1024,
    burst_bytes: SCREEN_VIEWER_MAX_BINARY_BYTES as u64,
    ping_interval: Duration::from_secs(10),
    idle: Duration::from_secs(30),
    write: Duration::from_secs(1),
};

/// Integer nanosecond token bucket matching the R189 Server per-connection delivery budget.
struct Bucket {
    credits: u128,
    capacity: u128,
    rate: u64,
    at: Instant,
}

impl Bucket {
    fn new(capacity: u64, rate: u64, at: Instant) -> Self {
        let capacity = u128::from(capacity) * 1_000_000_000;
        Self {
            credits: capacity,
            capacity,
            rate,
            at,
        }
    }

    fn take(&mut self, units: u64, now: Instant) -> bool {
        let Some(elapsed) = now.checked_duration_since(self.at) else {
            return false;
        };
        self.credits = self
            .credits
            .saturating_add(elapsed.as_nanos().saturating_mul(u128::from(self.rate)))
            .min(self.capacity);
        self.at = now;
        let charge = u128::from(units) * 1_000_000_000;
        if charge > self.credits {
            return false;
        }
        self.credits -= charge;
        true
    }
}

struct DeliveryBudget {
    outbound: Bucket,
    inbound: Bucket,
    limits: SocketLimits,
    idle_at: Instant,
    ping_at: Instant,
    challenge: u64,
    pending_pong: Option<[u8; 8]>,
}

impl DeliveryBudget {
    fn new(limits: SocketLimits, now: Instant) -> Self {
        Self {
            outbound: Bucket::new(limits.burst_bytes, limits.bytes_per_second, now),
            inbound: Bucket::new(20, 10, now),
            limits,
            idle_at: now + limits.idle,
            ping_at: now + limits.ping_interval,
            challenge: 0,
            pending_pong: None,
        }
    }

    fn frame(&mut self, bytes: usize, now: Instant) -> bool {
        bytes <= SCREEN_VIEWER_MAX_BINARY_BYTES
            && u64::try_from(bytes).is_ok_and(|bytes| self.outbound.take(bytes, now))
    }

    fn incoming(&mut self, now: Instant) -> bool {
        self.inbound.take(1, now)
    }

    fn idle(&self, now: Instant) -> bool {
        now >= self.idle_at
    }

    fn wake_at(&self) -> Instant {
        if self.pending_pong.is_some() {
            self.idle_at
        } else {
            self.ping_at.min(self.idle_at)
        }
    }

    fn ping(&mut self, now: Instant) -> Option<[u8; 8]> {
        if now < self.ping_at || self.pending_pong.is_some() || self.idle(now) {
            return None;
        }
        let Some(challenge) = self.challenge.checked_add(1) else {
            self.idle_at = now;
            return None;
        };
        self.challenge = challenge;
        let payload = self.challenge.to_be_bytes();
        self.pending_pong = Some(payload);
        Some(payload)
    }

    fn pong(&mut self, payload: &[u8], now: Instant) {
        if !self.idle(now)
            && self
                .pending_pong
                .as_ref()
                .is_some_and(|sent| sent == payload)
        {
            self.pending_pong = None;
            self.idle_at = now + self.limits.idle;
            self.ping_at = now + self.limits.ping_interval;
        }
    }
}

#[derive(Clone)]
struct ScreenTransportContext {
    protocol: Arc<DesktopTauriProtocol>,
    hub: ScreenHub,
    allowed_origin: Arc<str>,
    expected_host: Arc<str>,
    main_window_label: Arc<str>,
    limits: SocketLimits,
    shutdown: CancellationToken,
}

/// Owned loopback WebSocket listener for Desktop screen streaming (`127.0.0.1:0`).
pub struct DesktopScreenTransport {
    addr: SocketAddr,
    allowed_origin: Arc<str>,
    shutdown: CancellationToken,
    accept_task: Option<JoinHandle<()>>,
}

impl DesktopScreenTransport {
    /// Bind an ephemeral `127.0.0.1:0` listener, attach its exact port and host-minted WebView
    /// origin to `protocol` (must happen before any window is bound or UI is served), and spawn
    /// the accept loop.
    pub async fn bind(
        protocol: Arc<DesktopTauriProtocol>,
        hub: ScreenHub,
        scheme: &str,
        main_window_label: impl Into<String>,
        on_window_unbound: Option<DesktopScreenUnbindHook>,
    ) -> Result<Self, DesktopScreenTransportError> {
        let main_window_label = main_window_label.into();
        if main_window_label.is_empty()
            || main_window_label.len() > 256
            || main_window_label.bytes().any(|b| b.is_ascii_control())
        {
            return Err(DesktopScreenTransportError::InvalidConfig);
        }
        let allowed_origin = desktop_main_webview_origin(scheme)?;
        let listener = TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
            .await
            .map_err(|_| DesktopScreenTransportError::BindFailed)?;
        let addr = listener
            .local_addr()
            .map_err(|_| DesktopScreenTransportError::BindFailed)?;
        let port = addr.port();
        if port == 0 {
            return Err(DesktopScreenTransportError::BindFailed);
        }
        protocol.attach_screen_transport_endpoint(scheme, port, on_window_unbound)?;

        let shutdown = CancellationToken::new();
        let context = ScreenTransportContext {
            protocol,
            hub,
            allowed_origin: Arc::from(allowed_origin.as_str()),
            expected_host: Arc::from(format!("127.0.0.1:{port}")),
            main_window_label: Arc::from(main_window_label),
            limits: SOCKET_LIMITS,
            shutdown: shutdown.clone(),
        };
        let accept_shutdown = shutdown.clone();
        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    () = accept_shutdown.cancelled() => break,
                    accepted = listener.accept() => match accepted {
                        Ok((stream, _peer)) => {
                            let _ = stream.set_nodelay(true);
                            let conn_ctx = context.clone();
                            tokio::spawn(async move {
                                accept_and_serve_stream(
                                    stream,
                                    conn_ctx,
                                    OffsetDateTime::now_utc(),
                                )
                                .await;
                            });
                        }
                        Err(error) => {
                            tracing::debug!(error = %error, "desktop screen accept error");
                            tokio::time::sleep(Duration::from_millis(25)).await;
                        }
                    }
                }
            }
        });

        Ok(Self {
            addr,
            allowed_origin: Arc::from(allowed_origin),
            shutdown,
            accept_task: Some(accept_task),
        })
    }

    /// Actual bound loopback socket address (`127.0.0.1:<port>`).
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Actual bound loopback port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.addr.port()
    }

    /// Exact loopback WebSocket URL advertised by `POST /api/screen/sessions`.
    #[must_use]
    pub fn ws_url(&self) -> String {
        format!("ws://127.0.0.1:{}{SCREEN_PATH}", self.addr.port())
    }

    /// Exact host-minted WebView origin required on handshakes.
    #[must_use]
    pub fn allowed_origin(&self) -> &str {
        &self.allowed_origin
    }

    /// Stop accepting new connections and close all active viewers with `1008 screen_revoked`.
    pub async fn shutdown(mut self) {
        self.shutdown.cancel();
        if let Some(task) = self.accept_task.take() {
            let _ = timeout(Duration::from_secs(2), task).await;
        }
    }
}

impl Drop for DesktopScreenTransport {
    fn drop(&mut self) {
        self.shutdown.cancel();
        if let Some(task) = self.accept_task.take() {
            task.abort();
        }
    }
}

async fn accept_and_serve_stream<S>(
    mut stream: S,
    ctx: ScreenTransportContext,
    now_utc: OffsetDateTime,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if ctx.shutdown.is_cancelled() {
        let _ = write_http_error(
            &mut stream,
            StatusCode::SERVICE_UNAVAILABLE,
            ctx.limits.write,
        )
        .await;
        return;
    }

    let raw_request = match timeout(HANDSHAKE_TIMEOUT, read_http_upgrade_request(&mut stream)).await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(status)) => {
            let _ = write_http_error(&mut stream, status, ctx.limits.write).await;
            return;
        }
        Err(_) => {
            let _ =
                write_http_error(&mut stream, StatusCode::REQUEST_TIMEOUT, ctx.limits.write).await;
            return;
        }
    };

    let (req, ticket_protocol) =
        match parse_and_validate_handshake(&raw_request, &ctx.expected_host, &ctx.allowed_origin) {
            Ok(parsed) => parsed,
            Err(status) => {
                let _ = write_http_error(&mut stream, status, ctx.limits.write).await;
                return;
            }
        };

    // Validate RFC 6455 upgrade headers and build the 101 response before burning the ticket.
    let mut response = match create_response(&req) {
        Ok(resp) => resp,
        Err(_) => {
            let _ = write_http_error(&mut stream, StatusCode::BAD_REQUEST, ctx.limits.write).await;
            return;
        }
    };
    let Ok(base_proto_value) = HeaderValue::from_str(SCREEN_VIEWER_PROTOCOL) else {
        let _ = write_http_error(
            &mut stream,
            StatusCode::INTERNAL_SERVER_ERROR,
            ctx.limits.write,
        )
        .await;
        return;
    };
    response.headers_mut().insert(
        HeaderName::from_static(SEC_WEBSOCKET_PROTOCOL),
        base_proto_value,
    );

    // Resolve the live main window's verified authority before consuming the ticket.
    let (auth, binding_id, window_closed) =
        match ctx.protocol.screen_window_authority(&ctx.main_window_label) {
            Ok(Some(parts)) => parts,
            Ok(None) => {
                let _ =
                    write_http_error(&mut stream, StatusCode::UNAUTHORIZED, ctx.limits.write).await;
                return;
            }
            Err(_) => {
                let _ = write_http_error(
                    &mut stream,
                    StatusCode::SERVICE_UNAVAILABLE,
                    ctx.limits.write,
                )
                .await;
                return;
            }
        };
    if window_closed.is_cancelled() || ctx.shutdown.is_cancelled() {
        let _ = write_http_error(&mut stream, StatusCode::UNAUTHORIZED, ctx.limits.write).await;
        return;
    }

    let Some(host_binding) = auth.request_binding() else {
        let _ = write_http_error(&mut stream, StatusCode::UNAUTHORIZED, ctx.limits.write).await;
        return;
    };
    let mut admission = None;
    if !admitted(&mut admission, host_binding, &auth).await {
        let _ = write_http_error(
            &mut stream,
            StatusCode::SERVICE_UNAVAILABLE,
            ctx.limits.write,
        )
        .await;
        return;
    }

    let binding = match ScreenViewerBinding::verified_desktop(
        ctx.allowed_origin.as_ref(),
        ctx.main_window_label.as_ref(),
        binding_id,
    ) {
        Ok(binding) => binding,
        Err(_) => {
            let _ = write_http_error(&mut stream, StatusCode::BAD_REQUEST, ctx.limits.write).await;
            return;
        }
    };

    let mut viewer = match ctx
        .hub
        .consume_ticket(&auth, &binding, &ticket_protocol, now_utc)
        .await
    {
        Ok(viewer) => viewer,
        Err(error) => {
            let _ =
                write_http_error(&mut stream, screen_error_status(error), ctx.limits.write).await;
            return;
        }
    };
    let first = match viewer.current() {
        Ok(frame) => frame,
        Err(error) => {
            let _ =
                write_http_error(&mut stream, screen_error_status(error), ctx.limits.write).await;
            return;
        }
    };

    // Re-check liveness right before emitting 101 so a concurrent unbind never upgrades.
    if window_closed.is_cancelled()
        || ctx.shutdown.is_cancelled()
        || !ctx.protocol.screen_window_binding_current(
            &ctx.main_window_label,
            binding_id,
            &window_closed,
        )
    {
        drop(viewer);
        let _ = write_http_error(&mut stream, StatusCode::UNAUTHORIZED, ctx.limits.write).await;
        return;
    }

    if write_switching_protocols(&mut stream, &response, ctx.limits.write)
        .await
        .is_err()
    {
        return;
    }

    let mut ws_config = WebSocketConfig::default();
    ws_config.max_message_size = Some(SCREEN_WS_INPUT_LIMIT);
    ws_config.max_frame_size = Some(SCREEN_WS_INPUT_LIMIT);
    ws_config.write_buffer_size = 0;
    ws_config.max_write_buffer_size = SCREEN_VIEWER_MAX_BINARY_BYTES + SCREEN_WS_INPUT_LIMIT;

    let socket = WebSocketStream::from_raw_socket(stream, Role::Server, Some(ws_config)).await;
    drive_screen_socket(
        socket,
        viewer,
        first,
        ctx.limits,
        &auth,
        admission,
        window_closed,
        ctx.shutdown,
    )
    .await;
}

async fn read_http_upgrade_request<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<Vec<u8>, StatusCode> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0_u8; 1024];
    loop {
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        if n == 0 {
            return Err(StatusCode::BAD_REQUEST);
        }
        if buf.len().saturating_add(n) > MAX_HANDSHAKE_BYTES {
            return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_header_end(&buf) {
            let header_end = pos + 4;
            // Reject pipelined trailing bytes to prevent smuggling or lost frames.
            if buf.len() != header_end {
                return Err(StatusCode::BAD_REQUEST);
            }
            return Ok(buf);
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|window| window == b"\r\n\r\n")
}

fn parse_and_validate_handshake(
    raw: &[u8],
    expected_host: &str,
    allowed_origin: &str,
) -> Result<(Request<()>, String), StatusCode> {
    let header_block = raw
        .strip_suffix(b"\r\n\r\n")
        .ok_or(StatusCode::BAD_REQUEST)?;
    let text = std::str::from_utf8(header_block).map_err(|_| StatusCode::BAD_REQUEST)?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next().ok_or(StatusCode::BAD_REQUEST)?;
    let mut parts = request_line.split(' ');
    let method_str = parts.next().ok_or(StatusCode::BAD_REQUEST)?;
    let target = parts.next().ok_or(StatusCode::BAD_REQUEST)?;
    let version_str = parts.next().ok_or(StatusCode::BAD_REQUEST)?;
    if parts.next().is_some() || version_str != "HTTP/1.1" {
        return Err(StatusCode::BAD_REQUEST);
    }
    let method = Method::from_bytes(method_str.as_bytes()).map_err(|_| StatusCode::BAD_REQUEST)?;
    if method != Method::GET {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    if target.contains('?') {
        return Err(StatusCode::BAD_REQUEST);
    }
    if target != SCREEN_PATH {
        return Err(StatusCode::NOT_FOUND);
    }

    let mut headers = HeaderMap::new();
    let mut header_count = 0usize;
    for line in lines {
        header_count += 1;
        if header_count > MAX_HANDSHAKE_HEADERS || line.is_empty() {
            return Err(StatusCode::BAD_REQUEST);
        }
        // Reject obs-fold (leading whitespace).
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(StatusCode::BAD_REQUEST);
        }
        let (name_raw, value_raw) = line.split_once(':').ok_or(StatusCode::BAD_REQUEST)?;
        if name_raw.is_empty() || name_raw.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(StatusCode::BAD_REQUEST);
        }
        let name =
            HeaderName::from_bytes(name_raw.as_bytes()).map_err(|_| StatusCode::BAD_REQUEST)?;
        let value_trimmed = value_raw.trim_matches(|c| c == ' ' || c == '\t');
        let value = HeaderValue::from_bytes(value_trimmed.as_bytes())
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        headers.append(name, value);
    }

    // Exact single Host == 127.0.0.1:<port>.
    let host_values: Vec<&HeaderValue> = headers.get_all(HOST).iter().collect();
    if host_values.len() != 1 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let host_str = host_values[0]
        .to_str()
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    if host_str != expected_host {
        return Err(StatusCode::FORBIDDEN);
    }

    // Exact single Origin == host-minted main WebView origin.
    let origin_values: Vec<&HeaderValue> = headers.get_all(ORIGIN).iter().collect();
    if origin_values.len() != 1 {
        return Err(StatusCode::FORBIDDEN);
    }
    let origin_str = origin_values[0]
        .to_str()
        .map_err(|_| StatusCode::FORBIDDEN)?;
    if origin_str != allowed_origin {
        return Err(StatusCode::FORBIDDEN);
    }

    // Exact two subprotocols: `openbot.screen.v1` + ticket.
    let ticket = extract_requested_ticket(&headers)?;

    let mut builder = Request::builder()
        .method(Method::GET)
        .uri(SCREEN_PATH)
        .version(Version::HTTP_11);
    for (name, value) in &headers {
        builder = builder.header(name, value);
    }
    let req = builder.body(()).map_err(|_| StatusCode::BAD_REQUEST)?;
    Ok((req, ticket))
}

fn extract_requested_ticket(headers: &HeaderMap) -> Result<String, StatusCode> {
    let mut count = 0_u8;
    let mut base_seen = false;
    let mut ticket = None;
    for value in headers.get_all(SEC_WEBSOCKET_PROTOCOL) {
        let raw = value.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
        for item in raw.split(',') {
            let token = item.trim_matches(|c| c == ' ' || c == '\t');
            if token.is_empty() {
                return Err(StatusCode::BAD_REQUEST);
            }
            count = count.saturating_add(1);
            if count > 2 {
                return Err(StatusCode::BAD_REQUEST);
            }
            if token == SCREEN_VIEWER_PROTOCOL {
                if base_seen {
                    return Err(StatusCode::BAD_REQUEST);
                }
                base_seen = true;
            } else if ticket.replace(token.to_owned()).is_some() {
                return Err(StatusCode::BAD_REQUEST);
            }
        }
    }
    if count != 2 || !base_seen {
        return Err(StatusCode::BAD_REQUEST);
    }
    ticket.ok_or(StatusCode::BAD_REQUEST)
}

fn screen_error_status(error: ScreenHubError) -> StatusCode {
    match error {
        ScreenHubError::InvalidBinding | ScreenHubError::InvalidViewerLimit => {
            StatusCode::BAD_REQUEST
        }
        ScreenHubError::NotVisible
        | ScreenHubError::SourceClosed
        | ScreenHubError::TicketInvalid
        | ScreenHubError::TicketExpired
        | ScreenHubError::ViewerRevoked => StatusCode::NOT_FOUND,
        ScreenHubError::ViewerLimit => StatusCode::CONFLICT,
        ScreenHubError::DuplicateStream
        | ScreenHubError::RandomFailed
        | ScreenHubError::RandomCollision
        | ScreenHubError::ClockOverflow
        | ScreenHubError::Frame => StatusCode::SERVICE_UNAVAILABLE,
    }
}

async fn write_http_error<S: AsyncWrite + Unpin>(
    stream: &mut S,
    status: StatusCode,
    limit: Duration,
) -> Result<(), ()> {
    let reason = status.canonical_reason().unwrap_or("Error");
    let wire = format!(
        "HTTP/1.1 {} {reason}\r\nContent-Length: 0\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        status.as_u16()
    );
    bounded_write(
        async {
            stream.write_all(wire.as_bytes()).await?;
            stream.flush().await
        },
        limit,
    )
    .await
}

async fn write_switching_protocols<S: AsyncWrite + Unpin>(
    stream: &mut S,
    response: &http::Response<()>,
    limit: Duration,
) -> Result<(), ()> {
    let mut wire = Vec::with_capacity(256);
    wire.extend_from_slice(b"HTTP/1.1 101 Switching Protocols\r\n");
    for (name, value) in response.headers() {
        wire.extend_from_slice(name.as_str().as_bytes());
        wire.extend_from_slice(b": ");
        wire.extend_from_slice(value.as_bytes());
        wire.extend_from_slice(b"\r\n");
    }
    wire.extend_from_slice(b"\r\n");
    bounded_write(
        async {
            stream.write_all(&wire).await?;
            stream.flush().await
        },
        limit,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn drive_screen_socket<'a, S>(
    mut socket: WebSocketStream<S>,
    mut viewer: ScreenViewer,
    first: Arc<ScreenViewerFrame>,
    limits: SocketLimits,
    auth: &'a AuthContext,
    mut admission: Option<(RecoveryAdmissionLease<'a>, std::time::Instant)>,
    window_closed: CancellationToken,
    shutdown: CancellationToken,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Some(binding) = auth.request_binding() else {
        close_socket(&mut socket, CloseCode::Policy, "screen_revoked").await;
        return;
    };
    let mut budget = DeliveryBudget::new(limits, Instant::now());
    if window_closed.is_cancelled()
        || shutdown.is_cancelled()
        || !admitted(&mut admission, binding, auth).await
    {
        close_socket(&mut socket, CloseCode::Policy, "screen_revoked").await;
        return;
    }
    if send_frame(&mut socket, &first, &mut budget, limits)
        .await
        .is_err()
    {
        return;
    }
    drop(first);

    loop {
        tokio::select! {
            biased;
            () = window_closed.cancelled() => {
                close_socket(&mut socket, CloseCode::Policy, "screen_revoked").await;
                return;
            }
            () = shutdown.cancelled() => {
                close_socket(&mut socket, CloseCode::Policy, "screen_revoked").await;
                return;
            }
            () = sleep_until(budget.wake_at()) => {
                let now = Instant::now();
                if budget.idle(now) {
                    close_socket(&mut socket, CloseCode::Policy, "screen_idle").await;
                    return;
                }
                if let Some(challenge) = budget.ping(now)
                    && send_bounded(&mut socket, Message::Ping(challenge.to_vec().into()), limits.write).await.is_err()
                {
                    return;
                }
            }
            incoming = socket.next() => {
                if !budget.incoming(Instant::now()) {
                    close_socket(&mut socket, CloseCode::Policy, "screen_control_rate").await;
                    return;
                }
                match incoming {
                    Some(Ok(Message::Ping(payload))) => {
                        if send_bounded(&mut socket, Message::Pong(payload), limits.write).await.is_err() {
                            return;
                        }
                    }
                    Some(Ok(Message::Pong(payload))) => budget.pong(&payload, Instant::now()),
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => return,
                    Some(Ok(Message::Text(_) | Message::Binary(_) | Message::Frame(_))) => {
                        close_socket(&mut socket, CloseCode::Policy, "screen_input_not_enabled").await;
                        return;
                    }
                }
            }
            frame = viewer.next() => match frame {
                Ok(frame) => {
                    if window_closed.is_cancelled()
                        || shutdown.is_cancelled()
                        || !admitted(&mut admission, binding, auth).await
                    {
                        close_socket(&mut socket, CloseCode::Policy, "screen_revoked").await;
                        return;
                    }
                    if send_frame(&mut socket, &frame, &mut budget, limits).await.is_err() {
                        return;
                    }
                }
                Err(_) => {
                    close_socket(&mut socket, CloseCode::Policy, "screen_revoked").await;
                    return;
                }
            }
        }
    }
}

async fn admitted<'a>(
    held: &mut Option<(RecoveryAdmissionLease<'a>, std::time::Instant)>,
    binding: &'a VerifiedHostRequestBinding,
    auth: &'a AuthContext,
) -> bool {
    if let Some((lease, deadline)) = held
        && lease
            .verify_current_before(binding, auth, *deadline)
            .is_ok()
    {
        return true;
    }
    *held = None;
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    match binding
        .borrow_recovery_admission_before(auth, deadline)
        .await
    {
        Ok(lease) => {
            *held = Some((lease, deadline));
            true
        }
        Err(_) => false,
    }
}

async fn send_frame<S: AsyncRead + AsyncWrite + Unpin>(
    socket: &mut WebSocketStream<S>,
    frame: &ScreenViewerFrame,
    budget: &mut DeliveryBudget,
    limits: SocketLimits,
) -> Result<(), ()> {
    if frame.binary().len() > SCREEN_VIEWER_MAX_BINARY_BYTES {
        close_socket(socket, CloseCode::Error, "screen_frame_too_large").await;
        return Err(());
    }
    if !budget.frame(frame.binary().len(), Instant::now()) {
        close_socket(socket, CloseCode::Policy, "screen_bandwidth").await;
        return Err(());
    }
    send_bounded(
        socket,
        Message::Binary(frame.binary().to_vec().into()),
        limits.write,
    )
    .await
}

async fn send_bounded<S: AsyncRead + AsyncWrite + Unpin>(
    socket: &mut WebSocketStream<S>,
    message: Message,
    limit: Duration,
) -> Result<(), ()> {
    bounded_write(socket.send(message), limit).await
}

async fn bounded_write<E>(
    write: impl std::future::Future<Output = Result<(), E>>,
    limit: Duration,
) -> Result<(), ()> {
    match timeout(limit, write).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) | Err(_) => Err(()),
    }
}

async fn close_socket<S: AsyncRead + AsyncWrite + Unpin>(
    socket: &mut WebSocketStream<S>,
    code: CloseCode,
    reason: &'static str,
) {
    let _ = send_bounded(
        socket,
        Message::Close(Some(CloseFrame {
            code,
            reason: reason.into(),
        })),
        CLOSE_TIMEOUT,
    )
    .await;
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, Ordering};

    use async_trait::async_trait;
    use http::{Method, Request as HttpRequest, StatusCode};
    use openmybot_application::{ChannelCursor, ChannelReader, OpenMyBotApplication, PortError};
    use openmybot_computer::screen::{
        DEFAULT_SCREEN_VIEWERS_PER_STREAM, SCREEN_VIEWER_PROTOCOL, ScreenHub, ScreenSessionService,
        testing::attach_test_stream,
    };
    use openmybot_contracts::auth::{AuthContext, AuthGeneration, Role};
    use openmybot_contracts::command::ChannelSummary;
    use openmybot_contracts::ids::{
        ActorId, ComputerGeneration, ComputerId, DeploymentId, TabId, TenantId,
    };
    use openmybot_contracts::screen::ScreenSessionTicket;
    use openmybot_infra::db::pool::{DatabaseConfig, DatabasePool};
    use openmybot_infra::recovery_control::RecoveryReadGate;
    use time::OffsetDateTime;
    use tokio_tungstenite::tungstenite::Error as WsError;
    use tokio_tungstenite::tungstenite::Message as ClientMessage;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
    use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

    use super::*;
    use crate::InProcessTransport;

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDist(PathBuf);

    impl TempDist {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!(
                "openmybot-screen-transport-unit-{}-{}",
                std::process::id(),
                TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&dir).expect("create temp dist");
            std::fs::write(
                dir.join("index.html"),
                "<!doctype html><html lang=\"en\"><head>\
                 <script type=\"module\" src=\"/openmybot-bootstrap.mjs\"></script>\
                 </head><body></body></html>",
            )
            .expect("write index");
            std::fs::write(dir.join("openmybot-bootstrap.mjs"), "export {};").expect("write js");
            Self(dir)
        }
    }

    impl Drop for TempDist {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[derive(Clone, Default)]
    struct EmptyChannels;

    #[async_trait]
    impl ChannelReader for EmptyChannels {
        async fn list_visible_channels(
            &self,
            _actor: &ActorId,
            _limit: u32,
            _cursor: Option<ChannelCursor>,
        ) -> Result<Vec<ChannelSummary>, PortError> {
            Ok(Vec::new())
        }
    }

    fn test_auth() -> AuthContext {
        AuthContext::for_test(
            DeploymentId::new("dep-screen-test"),
            TenantId::new("ten-screen-test"),
            ActorId::new("actor-screen-1"),
            [Role::Admin],
            AuthGeneration::new(3),
            true,
        )
    }

    struct TestUpstreamGuard;

    impl openmybot_contracts::request_binding::HostRequestBindingGuard for TestUpstreamGuard {
        fn verify_current<'a>(
            &'a self,
            _auth: &'a AuthContext,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<
                            (),
                            openmybot_contracts::request_binding::HostRequestBindingError,
                        >,
                    > + Send
                    + 'a,
            >,
        > {
            Box::pin(async { Ok(()) })
        }

        fn verify_current_before<'a>(
            &'a self,
            _auth: &'a AuthContext,
            _deadline: std::time::Instant,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<
                            (),
                            openmybot_contracts::request_binding::HostRequestBindingError,
                        >,
                    > + Send
                    + 'a,
            >,
        > {
            Box::pin(async { Ok(()) })
        }
    }

    fn bound_test_auth() -> (
        openmybot_contracts::request_binding::RequestBindingOwnerLease,
        AuthContext,
    ) {
        let base = test_auth();
        let (lease, issuer) =
            openmybot_contracts::request_binding::RequestBindingOwnerLease::for_trusted_host(
                openmybot_contracts::request_binding::HostRequestBindingKind::ServerSession,
            );
        let session_identity =
            openmybot_contracts::request_binding::ServerSessionBindingIdentity::from_verified_row(
                "sess-screen-unit".to_owned(),
                base.actor().clone(),
                "tok-screen-unit".to_owned(),
                OffsetDateTime::now_utc(),
                base.auth_generation(),
            );
        let upstream = issuer
            .bind_server_session(&base, session_identity, Arc::new(TestUpstreamGuard))
            .expect("bind upstream");
        let auth = base
            .with_verified_request_binding(upstream)
            .expect("attach upstream");
        (lease, auth)
    }

    async fn duplex_fixture(
        limits: SocketLimits,
    ) -> (
        TempDist,
        openmybot_contracts::request_binding::RequestBindingOwnerLease,
        Arc<DesktopTauriProtocol>,
        ScreenTransportContext,
        openmybot_computer::screen::testing::TestScreenFeed,
        Arc<Mutex<Vec<(String, u64)>>>,
    ) {
        let dist = TempDist::new();
        let (lease, auth) = bound_test_auth();
        let hub = ScreenHub::new(DEFAULT_SCREEN_VIEWERS_PER_STREAM).expect("hub");
        let feed = attach_test_stream(
            &hub,
            &auth,
            ComputerId::new("comp-1"),
            ComputerGeneration::new(2),
            TabId::new("tab-1"),
        )
        .await
        .expect("attach test stream");
        let app = Arc::new(
            OpenMyBotApplication::new(EmptyChannels)
                .with_screen_sessions(Arc::new(ScreenSessionService::new(hub.clone()))),
        );
        let transport = Arc::new(InProcessTransport::new(app));
        let pool = DatabasePool::build_unprobed(&DatabaseConfig::new(
            "127.0.0.1",
            1,
            "postgres",
            "postgres",
        ))
        .expect("unprobed pool");
        let gate =
            RecoveryReadGate::outside_recovery_domain(&pool, auth.deployment(), auth.tenant());
        let protocol = Arc::new(
            DesktopTauriProtocol::open(&dist.0, transport)
                .expect("open protocol")
                .with_recovery_read_gate(gate, &pool, &auth)
                .expect("gate"),
        );
        let unbound_calls = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&unbound_calls);
        let hook: DesktopScreenUnbindHook = Arc::new(move |label, binding_id| {
            recorded
                .lock()
                .unwrap()
                .push((label.to_owned(), binding_id));
        });
        let port = 43_210;
        protocol
            .attach_screen_transport_endpoint("wrokbot", port, Some(hook))
            .expect("attach endpoint");
        protocol
            .bind_window("main", auth, Some(Duration::from_secs(60)))
            .expect("bind main");
        let origin = desktop_main_webview_origin("wrokbot").expect("origin");
        let ctx = ScreenTransportContext {
            protocol: Arc::clone(&protocol),
            hub,
            allowed_origin: Arc::from(origin.as_str()),
            expected_host: Arc::from(format!("127.0.0.1:{port}")),
            main_window_label: Arc::from("main"),
            limits,
            shutdown: CancellationToken::new(),
        };
        (dist, lease, protocol, ctx, feed, unbound_calls)
    }

    async fn issue_ticket(protocol: &DesktopTauriProtocol) -> ScreenSessionTicket {
        let req = HttpRequest::builder()
            .method(Method::POST)
            .uri("/api/screen/sessions")
            .body(
                serde_json::to_vec(&serde_json::json!({
                    "computerId": "comp-1",
                    "computerGeneration": 2,
                    "tabId": "tab-1"
                }))
                .unwrap(),
            )
            .unwrap();
        let resp = protocol.handle("main", req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        serde_json::from_slice(resp.body()).expect("ticket")
    }

    async fn raw_http_status(ctx: ScreenTransportContext, raw: &[u8]) -> StatusCode {
        let (mut client, server) = tokio::io::duplex(16 * 1024);
        let task = tokio::spawn(accept_and_serve_stream(
            server,
            ctx,
            OffsetDateTime::now_utc(),
        ));
        client.write_all(raw).await.unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        task.await.unwrap();
        let text = String::from_utf8(resp).unwrap();
        let code: u16 = text
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        StatusCode::from_u16(code).unwrap()
    }

    fn ws_client_request(
        url: &str,
        host: &str,
        origin: Option<&str>,
        protocols: Option<&str>,
    ) -> http::Request<()> {
        let mut req = url.into_client_request().unwrap();
        req.headers_mut()
            .insert(HOST, HeaderValue::from_str(host).unwrap());
        if let Some(origin) = origin {
            req.headers_mut()
                .insert(ORIGIN, HeaderValue::from_str(origin).unwrap());
        }
        if let Some(protocols) = protocols {
            req.headers_mut().insert(
                HeaderName::from_static(SEC_WEBSOCKET_PROTOCOL),
                HeaderValue::from_str(protocols).unwrap(),
            );
        }
        req
    }

    #[tokio::test]
    async fn every_handshake_condition_rejects_negatively_and_101_echoes_only_base_protocol() {
        let (_dist, _lease, protocol, ctx, feed, _unbound) = duplex_fixture(SOCKET_LIMITS).await;
        let ticket = issue_ticket(&protocol).await;
        let origin = ctx.allowed_origin.as_ref();
        let host = ctx.expected_host.as_ref();
        let ws_key = tokio_tungstenite::tungstenite::handshake::client::generate_key();
        let valid_protocols = format!("{SCREEN_VIEWER_PROTOCOL}, {}", ticket.ticket_protocol());

        // 1. Non-GET method -> 405.
        let status = raw_http_status(
            ctx.clone(),
            format!(
                "POST /api/screen HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\n\
                 Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
                 Sec-WebSocket-Key: {ws_key}\r\n\
                 Sec-WebSocket-Protocol: {valid_protocols}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);

        // 2. Wrong path -> 404; query string -> 400.
        for (target, expected) in [
            ("/api/screen/extra", StatusCode::NOT_FOUND),
            ("/api/screen?ticket=abc", StatusCode::BAD_REQUEST),
        ] {
            let status = raw_http_status(
                ctx.clone(),
                format!(
                    "GET {target} HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\n\
                     Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
                     Sec-WebSocket-Key: {ws_key}\r\n\
                     Sec-WebSocket-Protocol: {valid_protocols}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await;
            assert_eq!(status, expected, "target={target}");
        }

        // 3. Missing / wrong / duplicate Host -> rejected before 101.
        for (host_lines, expected) in [
            ("", StatusCode::BAD_REQUEST),
            ("Host: localhost:43210\r\n", StatusCode::FORBIDDEN),
            ("Host: 127.0.0.1:43211\r\n", StatusCode::FORBIDDEN),
            (
                "Host: 127.0.0.1:43210\r\nHost: 127.0.0.1:43210\r\n",
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let status = raw_http_status(
                ctx.clone(),
                format!(
                    "GET /api/screen HTTP/1.1\r\n{host_lines}Origin: {origin}\r\n\
                     Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
                     Sec-WebSocket-Key: {ws_key}\r\n\
                     Sec-WebSocket-Protocol: {valid_protocols}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await;
            assert_eq!(status, expected);
        }

        // 4. Missing / wrong / duplicate Origin -> 403.
        for origin_lines in [
            "",
            "Origin: https://evil.example\r\n",
            "Origin: wrokbot://localhost\r\nOrigin: wrokbot://localhost\r\n",
        ] {
            let status = raw_http_status(
                ctx.clone(),
                format!(
                    "GET /api/screen HTTP/1.1\r\nHost: {host}\r\n{origin_lines}\
                     Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
                     Sec-WebSocket-Key: {ws_key}\r\n\
                     Sec-WebSocket-Protocol: {valid_protocols}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN);
        }

        // 5. Subprotocol count != 2, missing base, duplicate base -> 400 (ticket stays unburned).
        for bad_proto in [
            "",
            SCREEN_VIEWER_PROTOCOL,
            &format!("{SCREEN_VIEWER_PROTOCOL}, {SCREEN_VIEWER_PROTOCOL}"),
            &format!(
                "{SCREEN_VIEWER_PROTOCOL}, {}, extra.proto",
                ticket.ticket_protocol()
            ),
            &format!("other.proto, {}", ticket.ticket_protocol()),
        ] {
            let proto_line = if bad_proto.is_empty() {
                String::new()
            } else {
                format!("Sec-WebSocket-Protocol: {bad_proto}\r\n")
            };
            let status = raw_http_status(
                ctx.clone(),
                format!(
                    "GET /api/screen HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\n\
                     Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
                     Sec-WebSocket-Key: {ws_key}\r\n{proto_line}\r\n"
                )
                .as_bytes(),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "proto={bad_proto}");
        }

        // 6. Malformed ticket -> 404; expired ticket -> 404 (checked before 101).
        let bad_ticket_req = ws_client_request(
            "ws://127.0.0.1:43210/api/screen",
            host,
            Some(origin),
            Some(&format!("{SCREEN_VIEWER_PROTOCOL}, obot_screen_not_hex")),
        );
        let (client, server) = tokio::io::duplex(16 * 1024);
        let task = tokio::spawn(accept_and_serve_stream(
            server,
            ctx.clone(),
            OffsetDateTime::now_utc(),
        ));
        let err = tokio_tungstenite::client_async(bad_ticket_req, client)
            .await
            .unwrap_err();
        assert!(matches!(err, WsError::Http(resp) if resp.status() == StatusCode::NOT_FOUND));
        task.await.unwrap();

        let expiring_ticket = issue_ticket(&protocol).await;
        let expired_req = ws_client_request(
            "ws://127.0.0.1:43210/api/screen",
            host,
            Some(origin),
            Some(&format!(
                "{SCREEN_VIEWER_PROTOCOL}, {}",
                expiring_ticket.ticket_protocol()
            )),
        );
        let (client, server) = tokio::io::duplex(16 * 1024);
        let task = tokio::spawn(accept_and_serve_stream(
            server,
            ctx.clone(),
            OffsetDateTime::now_utc() + time::Duration::seconds(31),
        ));
        let err = tokio_tungstenite::client_async(expired_req, client)
            .await
            .unwrap_err();
        assert!(matches!(err, WsError::Http(resp) if resp.status() == StatusCode::NOT_FOUND));
        task.await.unwrap();

        // 7. Valid ticket (unburned by all negative probes!) succeeds, 101 echoes ONLY base protocol,
        //    streams initial + pushed frames, and replay of the same ticket fails 404.
        let ok_req = ws_client_request(
            "ws://127.0.0.1:43210/api/screen",
            host,
            Some(origin),
            Some(&valid_protocols),
        );
        let (client, server) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(accept_and_serve_stream(
            server,
            ctx.clone(),
            OffsetDateTime::now_utc(),
        ));
        let (mut ws, resp) = tokio_tungstenite::client_async(ok_req, client)
            .await
            .expect("upgrade");
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        let echoed: Vec<&str> = resp
            .headers()
            .get_all(SEC_WEBSOCKET_PROTOCOL)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(echoed, vec![SCREEN_VIEWER_PROTOCOL]);

        // Initial OBSCRN01 frame + pushed frame arrive.
        let first = ws.next().await.unwrap().unwrap();
        let ClientMessage::Binary(first_bytes) = first else {
            panic!("expected binary initial frame");
        };
        assert_eq!(&first_bytes[..8], b"OBSCRN01");
        feed.publish(2, 12.0);
        let second = ws.next().await.unwrap().unwrap();
        let ClientMessage::Binary(second_bytes) = second else {
            panic!("expected binary pushed frame");
        };
        assert_eq!(&second_bytes[..8], b"OBSCRN01");

        // Ticket replay is single-use -> 404 before 101.
        let replay_req = ws_client_request(
            "ws://127.0.0.1:43210/api/screen",
            host,
            Some(origin),
            Some(&valid_protocols),
        );
        let (r_client, r_server) = tokio::io::duplex(16 * 1024);
        let replay_task = tokio::spawn(accept_and_serve_stream(
            r_server,
            ctx.clone(),
            OffsetDateTime::now_utc(),
        ));
        let err = tokio_tungstenite::client_async(replay_req, r_client)
            .await
            .unwrap_err();
        assert!(matches!(err, WsError::Http(resp) if resp.status() == StatusCode::NOT_FOUND));
        replay_task.await.unwrap();

        let _ = ws.close(None).await;
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn inbound_text_and_binary_close_with_1008_screen_input_not_enabled() {
        let (_dist, _lease, protocol, ctx, _feed, _unbound) = duplex_fixture(SOCKET_LIMITS).await;
        for payload in [
            ClientMessage::Text("{\"kind\":\"key\"}".into()),
            ClientMessage::Binary(vec![1_u8, 2, 3].into()),
        ] {
            let ticket = issue_ticket(&protocol).await;
            let req = ws_client_request(
                "ws://127.0.0.1:43210/api/screen",
                &ctx.expected_host,
                Some(&ctx.allowed_origin),
                Some(&format!(
                    "{SCREEN_VIEWER_PROTOCOL}, {}",
                    ticket.ticket_protocol()
                )),
            );
            let (client, server) = tokio::io::duplex(64 * 1024);
            let task = tokio::spawn(accept_and_serve_stream(
                server,
                ctx.clone(),
                OffsetDateTime::now_utc(),
            ));
            let (mut ws, _) = tokio_tungstenite::client_async(req, client).await.unwrap();
            let _initial = ws.next().await.unwrap().unwrap();
            ws.send(payload).await.unwrap();
            let close = ws.next().await.unwrap().unwrap();
            assert!(
                matches!(close, ClientMessage::Close(Some(ref frame)) if frame.code == CloseCode::Policy && frame.reason == "screen_input_not_enabled"),
                "expected 1008 screen_input_not_enabled, got {close:?}"
            );
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn window_unbind_closes_viewer_with_1008_screen_revoked_and_invokes_lease_hook() {
        let (_dist, _lease, protocol, ctx, _feed, unbound) = duplex_fixture(SOCKET_LIMITS).await;
        let ticket = issue_ticket(&protocol).await;
        let req = ws_client_request(
            "ws://127.0.0.1:43210/api/screen",
            &ctx.expected_host,
            Some(&ctx.allowed_origin),
            Some(&format!(
                "{SCREEN_VIEWER_PROTOCOL}, {}",
                ticket.ticket_protocol()
            )),
        );
        let (client, server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(accept_and_serve_stream(
            server,
            ctx.clone(),
            OffsetDateTime::now_utc(),
        ));
        let (mut ws, _) = tokio_tungstenite::client_async(req, client).await.unwrap();
        let _initial = ws.next().await.unwrap().unwrap();

        assert!(protocol.unbind_window("main").unwrap());
        assert_eq!(
            unbound.lock().unwrap().as_slice(),
            &[("main".to_owned(), 1)]
        );

        let close = ws.next().await.unwrap().unwrap();
        assert!(
            matches!(close, ClientMessage::Close(Some(ref frame)) if frame.code == CloseCode::Policy && frame.reason == "screen_revoked"),
            "expected 1008 screen_revoked, got {close:?}"
        );
        task.await.unwrap();

        // Subsequent handshake while main window is unbound fails 401 before 101.
        let unbound_req = ws_client_request(
            "ws://127.0.0.1:43210/api/screen",
            &ctx.expected_host,
            Some(&ctx.allowed_origin),
            Some(&format!(
                "{SCREEN_VIEWER_PROTOCOL}, obot_screen_00000000000000000000000000000000"
            )),
        );
        let (client2, server2) = tokio::io::duplex(16 * 1024);
        let task2 = tokio::spawn(accept_and_serve_stream(
            server2,
            ctx,
            OffsetDateTime::now_utc(),
        ));
        let err = tokio_tungstenite::client_async(unbound_req, client2)
            .await
            .unwrap_err();
        assert!(matches!(err, WsError::Http(resp) if resp.status() == StatusCode::UNAUTHORIZED));
        task2.await.unwrap();
    }

    #[test]
    fn default_r189_budget_constants_and_bucket_math_match_server_contract() {
        assert_eq!(SOCKET_LIMITS.bytes_per_second, 8 * 1024 * 1024);
        assert_eq!(
            SOCKET_LIMITS.burst_bytes,
            SCREEN_VIEWER_MAX_BINARY_BYTES as u64
        );
        assert_eq!(SOCKET_LIMITS.ping_interval, Duration::from_secs(10));
        assert_eq!(SOCKET_LIMITS.idle, Duration::from_secs(30));
        assert_eq!(SOCKET_LIMITS.write, Duration::from_secs(1));
        assert_eq!(CLOSE_TIMEOUT, Duration::from_millis(100));
        assert_eq!(SCREEN_WS_INPUT_LIMIT, 1024);

        let now = Instant::now();
        let mut budget = DeliveryBudget::new(SOCKET_LIMITS, now);
        assert!(budget.ping(now).is_none());
        let ping1 = budget.ping(now + Duration::from_secs(10)).expect("ping1");
        assert_eq!(ping1, 1_u64.to_be_bytes());
        assert!(budget.ping(now + Duration::from_secs(20)).is_none());
        budget.pong(b"wrong-ch", now + Duration::from_secs(20));
        assert!(budget.frame(128, now + Duration::from_secs(20)));
        assert_eq!(budget.wake_at(), now + Duration::from_secs(30));
        budget.pong(&ping1, now + Duration::from_secs(25));
        assert_eq!(budget.wake_at(), now + Duration::from_secs(35));
        // Replaying ping1 never renews idle after ping2 is issued.
        let ping2 = budget.ping(now + Duration::from_secs(35)).expect("ping2");
        assert_ne!(ping1, ping2);
        budget.pong(&ping1, now + Duration::from_secs(50));
        assert!(budget.idle(now + Duration::from_secs(55)));
    }

    #[tokio::test]
    async fn ping_challenge_and_idle_expiry_enforce_r189_contract() {
        let fast = SocketLimits {
            ping_interval: Duration::from_millis(35),
            idle: Duration::from_millis(110),
            ..SOCKET_LIMITS
        };
        let (_dist, _lease, protocol, ctx, feed, _unbound) = duplex_fixture(fast).await;
        let ticket = issue_ticket(&protocol).await;
        let req = ws_client_request(
            "ws://127.0.0.1:43210/api/screen",
            &ctx.expected_host,
            Some(&ctx.allowed_origin),
            Some(&format!(
                "{SCREEN_VIEWER_PROTOCOL}, {}",
                ticket.ticket_protocol()
            )),
        );
        let (client, server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(accept_and_serve_stream(
            server,
            ctx,
            OffsetDateTime::now_utc(),
        ));
        let (mut ws, _) = tokio_tungstenite::client_async(req, client).await.unwrap();
        let _initial = ws.next().await.unwrap().unwrap();

        // First Ping carries challenge 1.
        let ping = ws.next().await.unwrap().unwrap();
        let ClientMessage::Ping(challenge) = ping else {
            panic!("expected Ping challenge, got {ping:?}");
        };
        assert_eq!(challenge.as_ref(), &1_u64.to_be_bytes());

        // Continuous outbound frames + mismatched Pong do NOT extend the idle deadline.
        ws.send(ClientMessage::Pong(b"wrong-ch".to_vec().into()))
            .await
            .unwrap();
        feed.publish(2, 5.0);
        let _frame2 = ws.next().await.unwrap().unwrap();

        // Idle expires -> closed with 1008 screen_idle.
        let close = loop {
            match ws.next().await {
                Some(Ok(ClientMessage::Close(frame))) => break frame,
                Some(Ok(_)) => continue,
                other => panic!("expected 1008 screen_idle, got {other:?}"),
            }
        };
        assert!(
            matches!(close, Some(ref frame) if frame.code == CloseCode::Policy && frame.reason == "screen_idle"),
            "expected 1008 screen_idle, got {close:?}"
        );
        task.await.unwrap();
    }

    #[tokio::test]
    async fn bandwidth_and_control_flood_enforce_r189_limits() {
        // Control flood: > 20 Pings within one instant closes with 1008 screen_control_rate.
        let (_dist, _lease, protocol, ctx, _feed, _unbound) = duplex_fixture(SOCKET_LIMITS).await;
        let ticket = issue_ticket(&protocol).await;
        let req = ws_client_request(
            "ws://127.0.0.1:43210/api/screen",
            &ctx.expected_host,
            Some(&ctx.allowed_origin),
            Some(&format!(
                "{SCREEN_VIEWER_PROTOCOL}, {}",
                ticket.ticket_protocol()
            )),
        );
        let (client, server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(accept_and_serve_stream(
            server,
            ctx,
            OffsetDateTime::now_utc(),
        ));
        let (mut ws, _) = tokio_tungstenite::client_async(req, client).await.unwrap();
        let _initial = ws.next().await.unwrap().unwrap();
        for _ in 0..25 {
            let _ = ws.send(ClientMessage::Pong(Vec::new().into())).await;
        }
        let close = loop {
            match ws.next().await {
                Some(Ok(ClientMessage::Close(frame))) => break frame,
                Some(Ok(_)) => continue,
                other => panic!("expected close frame for control flood, got {other:?}"),
            }
        };
        assert!(
            matches!(close, Some(ref frame) if frame.code == CloseCode::Policy && frame.reason == "screen_control_rate"),
            "expected 1008 screen_control_rate, got {close:?}"
        );
        task.await.unwrap();

        // Tight bandwidth cap verifies 1008 screen_bandwidth.
        let tight = SocketLimits {
            burst_bytes: 16,
            bytes_per_second: 16,
            ..SOCKET_LIMITS
        };
        let (_dist2, _lease2, protocol2, ctx2, _feed2, _unbound2) = duplex_fixture(tight).await;
        let ticket2 = issue_ticket(&protocol2).await;
        let req2 = ws_client_request(
            "ws://127.0.0.1:43210/api/screen",
            &ctx2.expected_host,
            Some(&ctx2.allowed_origin),
            Some(&format!(
                "{SCREEN_VIEWER_PROTOCOL}, {}",
                ticket2.ticket_protocol()
            )),
        );
        let (client2, server2) = tokio::io::duplex(64 * 1024);
        let task2 = tokio::spawn(accept_and_serve_stream(
            server2,
            ctx2,
            OffsetDateTime::now_utc(),
        ));
        let (mut ws2, _) = tokio_tungstenite::client_async(req2, client2)
            .await
            .unwrap();
        let close2 = ws2.next().await.unwrap().unwrap();
        assert!(
            matches!(close2, ClientMessage::Close(Some(ref frame)) if frame.code == CloseCode::Policy && frame.reason == "screen_bandwidth"),
            "expected 1008 screen_bandwidth, got {close2:?}"
        );
        task2.await.unwrap();
    }
}
