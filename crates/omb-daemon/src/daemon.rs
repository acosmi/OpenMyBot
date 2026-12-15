use crate::{
    CANCEL_QUEUE, DaemonError, DaemonOptions, StatusSnapshot, TERMINAL_QUEUE, Timings,
    agent::AgentRuntime,
    channels::{Channels, Outbound},
    config,
    control::{self, ControlState, ENGINE_PIN},
    engine,
    ops::{BindingRunCanceller, CancelQueue, Ops, ReceiverCommand, ThreadMinter},
    outbound::TerminalQueue,
    pg::{self, Postgres},
    plugins::Plugins,
};
use omb_hostdriver::{HostDriver, HostDriverConfig, HostKind, Limits, VersionWindow};
use openbot_application::RunTerminalNotice;
use openbot_contracts::ids::ActorId;
use openbot_infra::auth::single_user::SINGLE_USER_ACTOR_ID;
use std::{os::unix::fs::PermissionsExt, path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    net::UnixListener,
    signal::unix::{SignalKind, signal},
    sync::{Mutex, mpsc},
    task::JoinSet,
};

pub async fn daemon(options: DaemonOptions) -> Result<(), DaemonError> {
    let root = &options.data_dir;
    let _lock = config::lock(root)?;
    let config = config::load(root).inspect_err(|error| {
        if *error == DaemonError::ConfigInvalid {
            eprintln!("Move workspace_roots to the top level of config.toml.");
        }
    })?;
    let locales = Arc::new(
        omb_store::BindingLocales::parse(&config.binding_locales)
            .ok_or(DaemonError::ConfigInvalid)?,
    );
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|home| home.is_absolute())
        .ok_or(DaemonError::WorkspaceRootInvalid)?;
    let mut hosts = config::HostsConfig::parse(&config, &home)?;
    let plugins = Plugins::load(root, config.plugins.path_extra.clone(), home.clone())?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|_| DaemonError::InternalError)?;
    let mut terminate = signal(SignalKind::terminate()).map_err(|_| DaemonError::InternalError)?;
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
    pg::stop_stale(root, &config).await?;
    config::remove_runtime(root, "run/control.sock")?;
    config::remove_runtime(root, "run/control.token")?;
    let mut postgres = Postgres::start(root, &config).await?;
    let mut engine = None;
    let mut token_id = None;
    let mut channels = None;
    let mut agent = None;
    let mut drivers: Vec<HostDriver> = Vec::new();
    let mut host_link = None;
    let mut canceller: Option<CancelQueue> = None;
    let mut control_link = None;
    use sha2::Digest as _;
    let result=async {
        let prepared=engine::prepare(root,&config.deployment_id,&mut postgres).await?;
        let resident=postgres.open_resident_connection("omb-hostdriver").await?;
        host_link=Some(resident.driver);
        // One driver per host; all share the store connection, child limit and connector mounts.
        let store=Arc::new(resident.client);
        for kind in HostKind::ALL {
            let host_config=HostDriverConfig{kind,binary:hosts.binaries.get(&kind).cloned(),home:home.clone(),host_dir:root.join(format!("hosts/{}",kind.as_str())),roots:hosts.roots.clone(),window:VersionWindow::embedded(kind),limits:Limits::default()};
            let driver=match drivers.first() {Some(first)=>first.sibling(host_config),None=>HostDriver::with_connectors(host_config,Arc::clone(&store),hosts.connectors.take())};
            drivers.push(driver);
        }
        let token=config::hex_random(config::TOKEN_BYTES).map_err(|_|DaemonError::ControlTokenFailed)?;
        config::write_private(&root.join("run/control.token"),token.as_bytes(),true).map_err(|_|DaemonError::ControlTokenFailed)?;
        let current_token_id=uuid::Uuid::now_v7();
        token_id=Some(current_token_id);
        let token_sha256:[u8;32]=sha2::Sha256::digest(token.as_bytes()).into();
        postgres.start_control_token(omb_store::ControlTokenStart{token_id:current_token_id,token_sha256,daemon_pid:i32::try_from(std::process::id()).map_err(|_|DaemonError::ControlTokenFailed)?,engine_pin:ENGINE_PIN,omb_version:env!("CARGO_PKG_VERSION")}).await?;
        let (queue,terminals)=mpsc::channel::<RunTerminalNotice>(TERMINAL_QUEUE);
        let assembled=engine.insert(engine::assemble(root,prepared,&drivers,Some(Arc::new(TerminalQueue(queue)))).await?);
        agent=Some(AgentRuntime::start(assembled,postgres.database_config())?);
        let control_connection=postgres.open_resident_connection("openmybot-control").await?;
        control_link=Some(control_connection.driver);
        let canceller_connection=postgres.open_resident_connection("openmybot-canceller").await?;
        let (cancel,requests)=mpsc::channel(CANCEL_QUEUE);
        let (receiver,mut commands)=mpsc::channel(8);
        // The one dispatch gate of the daemon, shared by the dispatcher and the run canceller, and
        // the runs whose begin outcome is unknown.
        let gate=Arc::default();
        let started=channels.insert(Channels::start_localized(&mut postgres,assembled,current_token_id,Timings::default(),plugins.clone(),cancel,Outbound{terminals,binaries:hosts.binaries.clone(),control_token:token.clone()},Arc::clone(&gate),locales).await?);
        let run_canceller=BindingRunCanceller::new(assembled.assembly.application.clone(),assembled.resolver.clone(),Arc::new(canceller_connection.client),gate);
        canceller=Some(CancelQueue::start(run_canceller.clone(),canceller_connection.driver,requests));
        let ops=Ops{control:Mutex::new(control_connection.client),application:assembled.assembly.application.clone(),resolver:assembled.resolver.clone(),vault:assembled.vault.clone(),owner:ActorId::new(SINGLE_USER_ACTOR_ID),roots:hosts.roots,binaries:hosts.binaries,plugins,receiver,wake:started.wake(),timer_wake:started.timer_wake(),minter:ThreadMinter::new(assembled.assembly.application.clone(),assembled.resolver.clone()),canceller:run_canceller,counters:started.status_source().counters};
        let path=root.join("run/control.sock");
        let listener=UnixListener::bind(&path).map_err(|_|DaemonError::ControlSocketFailed)?;
        std::fs::set_permissions(&path,std::fs::Permissions::from_mode(0o600)).map_err(|_|DaemonError::ControlSocketFailed)?;
        config::check(&path,false)?;
        let state=ControlState::new(token,current_token_id,StatusSnapshot{
            deployment_id:config.deployment_id,daemon_pid:std::process::id(),pg_pid:postgres.pid(),
            pg_server_version_num:postgres.version,daemon_version:env!("CARGO_PKG_VERSION").into(),engine_pin:ENGINE_PIN.into(),authentication_failures:0,channels:Vec::new(),plugins:Vec::new(),
        },Some(started.status_source()),Some(ops));
        let mut connections=JoinSet::new();
        let mut health=tokio::time::interval(Duration::from_millis(200));
        let outcome=loop {
            tokio::select! {
                _=interrupt.recv()=>break Ok(()),
                _=terminate.recv()=>break Ok(()),
                error=started.finished()=>break Err(error),
                _=health.tick()=>{
                    match postgres.is_alive() {
                        Ok(true)=>(),
                        Ok(false)|Err(_)=>break Err(DaemonError::PgStartFailed),
                    }
                },
                accepted=listener.accept()=>match accepted {
                    Ok((stream,_))=>{if connections.len()<64 {connections.spawn(control::handle(stream,Arc::clone(&state)));}},
                    Err(_)=>break Err(DaemonError::ControlSocketFailed),
                },
                finished=connections.join_next(),if !connections.is_empty()=>{
                    if finished.is_some_and(|r|r.is_err()){break Err(DaemonError::ControlSocketFailed);}
                },
                // Receiver changes and credential checks are handed to the plugin supervisors here,
                // where the store handle lives; the supervisors answer the receipts.
                Some(command)=commands.recv()=>match command {
                    ReceiverCommand::Start(row,done)=>started.start_receiver(&mut postgres,row,done).await,
                    ReceiverCommand::Stop(binding_id,done)=>started.stop_receiver(binding_id,done).await,
                    ReceiverCommand::Retire(kinds,done)=>started.retire(kinds,done).await,
                    ReceiverCommand::Verify{kind,credential,source_key,reply}=>started.verify(kind,credential,source_key,reply).await,
                },
            }
        };
        drop(listener);
        connections.abort_all();while connections.join_next().await.is_some() {}
        if let Some(started)=channels.take() {started.stop().await;}
        if let Some(runner)=canceller.take() {runner.stop().await;}
        if let Some(runtime)=agent.take() {runtime.stop().await;}
        for driver in std::mem::take(&mut drivers) {driver.shutdown().await;}
        if let Some(link)=host_link.take() {link.abort();let _=link.await;}
        if let Some(link)=control_link.take() {link.abort();let _=link.await;}
        outcome
    }.await;
    if let Some(channels) = channels {
        channels.stop().await;
    }
    if let Some(runner) = canceller {
        runner.stop().await;
    }
    if let Some(runtime) = agent {
        runtime.stop().await;
    }
    for driver in drivers {
        driver.shutdown().await;
    }
    if let Some(link) = host_link {
        link.abort();
        let _ = link.await;
    }
    if let Some(link) = control_link {
        link.abort();
        let _ = link.await;
    }
    if let Some(engine) = engine {
        engine.shutdown().await;
    }
    let revoked = match token_id {
        Some(id) => postgres.stop_control_token(id).await,
        None => Ok(()),
    };
    let stopped = postgres.stop().await;
    let socket = config::remove_runtime(root, "run/control.sock");
    let token = config::remove_runtime(root, "run/control.token");
    stopped?;
    socket?;
    token?;
    result?;
    revoked
}
