#![forbid(unsafe_code)]

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use xmsg_mcp_gateway::grants::{Binding, Error as GrantError, Store};

#[derive(Parser)]
#[command(version, about = "Serve MCP and manage local service grants")]
struct Cli {
    #[arg(long)]
    state: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    CutoverEvents {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
        #[arg(long)]
        operator: String,
        #[arg(long)]
        reason: String,
        #[arg(long)]
        abandon_unread: bool,
    },
    Serve {
        #[arg(long)]
        config: PathBuf,
    },
    EventsRebind {
        #[arg(long)]
        config: PathBuf,
        id: String,
        generation: i64,
        #[arg(long)]
        callback_file: PathBuf,
        #[arg(long, allow_hyphen_values = true)]
        cursor: Option<String>,
        #[arg(long)]
        operator: String,
        #[arg(long)]
        reason: String,
    },
    EventsReplay {
        #[arg(long)]
        config: PathBuf,
        id: String,
        generation: i64,
        #[arg(
            long,
            allow_hyphen_values = true,
            conflicts_with = "release_items_file"
        )]
        cursor: Option<String>,
        #[arg(long, conflicts_with = "cursor")]
        release_items_file: Option<PathBuf>,
        #[arg(long)]
        operator: String,
        #[arg(long)]
        reason: String,
    },
    Init {
        #[arg(long)]
        if_needed: bool,
    },
    MigrationsPending,
    BackupIfPending {
        #[arg(long)]
        backup_dir: PathBuf,
        #[arg(long)]
        keep: std::num::NonZeroUsize,
    },
    MigrateAttachments {
        #[arg(long)]
        if_needed: bool,
    },
    MigrateAuthorizationServer {
        #[arg(long)]
        if_needed: bool,
    },
    MigratePeerIdentity {
        #[arg(long)]
        if_needed: bool,
    },
    MigrateOutboundOwner {
        #[arg(long)]
        if_needed: bool,
    },
    MigrateProfiles {
        #[arg(long)]
        if_needed: bool,
    },
    MigrateCustody {
        #[arg(long)]
        if_needed: bool,
    },
    MigrateCustodySummaries {
        #[arg(long)]
        if_needed: bool,
    },
    MigrateOutbound {
        #[arg(long)]
        if_needed: bool,
    },
    MigrateRetirement {
        #[arg(long)]
        if_needed: bool,
    },
    MigrateEvents {
        #[arg(long)]
        if_needed: bool,
        #[arg(long, required_unless_present = "if_needed")]
        key_file: Option<PathBuf>,
    },
    Apply {
        #[arg(long)]
        id: String,
        #[arg(long)]
        policy: PathBuf,
        #[arg(long, conflicts_with = "disabled")]
        enabled: bool,
        #[arg(long)]
        disabled: bool,
    },
    SetOutboundPolicy {
        id: String,
        revision: i64,
        policy: PathBuf,
    },
    Enroll {
        id: String,
        binding: PathBuf,
        #[arg(long)]
        if_needed: bool,
    },
    Enable {
        id: String,
        revision: i64,
    },
    Disable {
        id: String,
        revision: i64,
    },
}

#[derive(Debug, thiserror::Error)]
enum CommandError {
    #[error(transparent)]
    AuthorizationServer(#[from] xmsg_mcp_gateway::authorization_server::Error),
    #[error(transparent)]
    PeerIdentity(#[from] xmsg_mcp_gateway::peer_identity::Error),
    #[error("--state is required for owner grant commands")]
    MissingState,
    #[error("--key-file is required when Events migration is needed")]
    MissingEventsKey,
    #[error("configuration-based commands obtain state only from the owner configuration file")]
    UnexpectedState,
    #[error(transparent)]
    Configuration(#[from] xmsg_mcp_gateway::serving::StartupError),
    #[error(transparent)]
    Backup(#[from] xmsg_mcp_gateway::grants::BackupError),
    #[error("MCP server failed")]
    Serve(#[source] std::io::Error),
    #[error(transparent)]
    Grant(#[from] GrantError),
    #[error(transparent)]
    Events(#[from] xmsg_mcp_gateway::event_store::Error),
    #[error(transparent)]
    EventLifecycle(#[from] xmsg_mcp_gateway::events::Error),
    #[error("invalid or unavailable private owner document")]
    OwnerDocument,
    #[error(transparent)]
    Custody(#[from] xmsg_mcp_gateway::custody::Error),
    #[error(transparent)]
    Outbound(#[from] xmsg_mcp_gateway::outbound::Error),
    #[error("cannot read enrollment binding document")]
    ReadBinding(#[source] std::io::Error),
    #[error("invalid enrollment binding document")]
    InvalidDocument(#[source] serde_json::Error),
    #[error("cannot read outbound policy document")]
    ReadPolicy(#[source] std::io::Error),
    #[error("invalid outbound policy document")]
    InvalidPolicy(#[source] serde_json::Error),
}

async fn run(cli: Cli) -> Result<(), CommandError> {
    match (cli.state, cli.command) {
        (
            None,
            Command::CutoverEvents {
                config,
                from,
                to,
                operator,
                reason,
                abandon_unread,
            },
        ) => {
            match xmsg_mcp_gateway::serving::cutover_events(
                &config,
                &from,
                &to,
                &operator,
                &reason,
                abandon_unread,
            )? {
                xmsg_mcp_gateway::authorization_server::Cutover::Complete => {
                    println!("Events cutover recorded")
                }
                xmsg_mcp_gateway::authorization_server::Cutover::Capacity => {
                    println!("Events cutover exceeds custody capacity");
                    std::process::exit(5)
                }
                xmsg_mcp_gateway::authorization_server::Cutover::Busy => {
                    println!("service operation busy");
                    std::process::exit(4)
                }
                xmsg_mcp_gateway::authorization_server::Cutover::Unread { from, to } => {
                    println!("unread from={from} to={to}");
                    std::process::exit(3)
                }
            }
        }

        (state, Command::Serve { config }) => {
            if state.is_some() {
                return Err(CommandError::UnexpectedState);
            }
            xmsg_mcp_gateway::serving::Serving::from_owner_file(&config)
                .await?
                .serve()
                .await
                .map_err(CommandError::Serve)?;
        }
        (
            state,
            Command::EventsRebind {
                config,
                id,
                generation,
                callback_file,
                cursor,
                operator,
                reason,
            },
        ) => {
            if state.is_some() {
                return Err(CommandError::UnexpectedState);
            }
            let url = String::from_utf8(private_document(&callback_file, 4096)?)
                .map_err(|_| CommandError::OwnerDocument)?;
            let result = xmsg_mcp_gateway::serving::owner_events(&config)?.rebind(
                &id,
                generation,
                url.trim(),
                cursor.as_deref(),
                &operator,
                &reason,
            )?;
            println!("{result}");
        }
        (
            state,
            Command::EventsReplay {
                config,
                id,
                generation,
                cursor,
                release_items_file,
                operator,
                reason,
            },
        ) => {
            if state.is_some() {
                return Err(CommandError::UnexpectedState);
            }
            let events = xmsg_mcp_gateway::serving::owner_events(&config)?;
            let result = if let Some(file) = release_items_file {
                let items: Vec<String> =
                    serde_json::from_slice(&private_document(&file, 512 * 1024)?)
                        .map_err(|_| CommandError::OwnerDocument)?;
                events.release_selected(&id, generation, &items, &operator, &reason)?
            } else {
                events.replay(&id, generation, cursor.as_deref(), &operator, &reason)?
            };
            println!("{result}");
        }
        (Some(state), Command::BackupIfPending { backup_dir, keep }) => {
            let result = Store::open_readonly(&state)?.backup_if_pending(&backup_dir, keep)?;
            println!(
                "{}",
                match result {
                    xmsg_mcp_gateway::grants::BackupResult::NoPendingMigrations =>
                        "no migrations pending",
                    xmsg_mcp_gateway::grants::BackupResult::Published =>
                        "authority store backup completed",
                }
            );
        }
        (Some(state), Command::MigrationsPending) => {
            let pending = Store::open_readonly(&state)?.pending_migrations()?;
            for command in &pending {
                println!("{command}");
            }
            if !pending.is_empty() {
                std::process::exit(10);
            }
        }
        (Some(state), Command::Init { if_needed }) => {
            let created = if if_needed {
                Store::initialize_if_needed(&state)?
            } else {
                Store::initialize(&state)?;
                true
            };
            println!(
                "{}",
                if created {
                    "authority store initialized"
                } else {
                    "authority store already initialized"
                }
            );
        }
        (Some(state), Command::MigrateAttachments { if_needed }) => {
            let mut store = Store::open(&state)?;
            if if_needed
                && store.migration_applied(xmsg_mcp_gateway::grants::Migration::Attachments)?
            {
                println!("already migrated");
                return Ok(());
            }
            store.migrate_attachments()?;
            println!("attachment reference metadata migrated");
        }
        (Some(state), Command::MigrateAuthorizationServer { if_needed }) => {
            let mut store = Store::open(&state)?;
            if if_needed
                && store
                    .migration_applied(xmsg_mcp_gateway::grants::Migration::AuthorizationServer)?
            {
                println!("already migrated");
                return Ok(());
            }
            store.migrate_authorization_server()?;
            println!("authorization server schema migrated");
        }
        (Some(state), Command::MigratePeerIdentity { if_needed }) => {
            let mut store = Store::open(&state)?;
            if if_needed
                && store.migration_applied(xmsg_mcp_gateway::grants::Migration::PeerIdentity)?
            {
                println!("already migrated");
                return Ok(());
            }
            store.migrate_peer_identity()?;
            println!("peer identity schema migrated");
        }
        (Some(state), Command::MigrateOutboundOwner { if_needed }) => {
            let mut store = Store::open(&state)?;
            if if_needed
                && store.migration_applied(xmsg_mcp_gateway::grants::Migration::OutboundOwner)?
            {
                println!("already migrated");
                return Ok(());
            }
            store.migrate_outbound_owner()?;
            println!("outbound owner key migrated");
        }
        (Some(state), Command::MigrateProfiles { if_needed }) => {
            let mut store = Store::open(&state)?;
            if if_needed
                && store.migration_applied(xmsg_mcp_gateway::grants::Migration::Profiles)?
            {
                println!("already migrated");
                return Ok(());
            }
            store.migrate_profiles()?;
            println!("exact grant binding uniqueness migrated");
        }
        (Some(state), Command::MigrateCustodySummaries { if_needed }) => {
            let mut store = Store::open(&state)?;
            if if_needed
                && store.migration_applied(xmsg_mcp_gateway::grants::Migration::CustodySummaries)?
            {
                println!("already migrated");
                return Ok(());
            }
            store.migrate_custody_summaries()?;
            println!("custody observations folded into bounded summaries");
        }
        (Some(state), Command::MigrateCustody { if_needed }) => {
            let mut store = Store::open(&state)?;
            if if_needed && store.migration_applied(xmsg_mcp_gateway::grants::Migration::Custody)? {
                println!("already migrated");
                return Ok(());
            }
            store.migrate_custody()?;
            println!("custody schema migrated; worker startup remains unavailable");
        }
        (
            Some(state),
            Command::MigrateEvents {
                key_file,
                if_needed,
            },
        ) => {
            let mut store = Store::open(&state)?;
            if if_needed && store.migration_applied(xmsg_mcp_gateway::grants::Migration::Events)? {
                println!("already migrated");
                return Ok(());
            }
            let key_file = key_file.ok_or(CommandError::MissingEventsKey)?;
            let key = xmsg_mcp_gateway::event_store::EventKey::load(&key_file)?;
            store.migrate_events(&key)?;
            println!("Events schema migrated");
        }
        (Some(state), Command::MigrateRetirement { if_needed }) => {
            let mut store = Store::open(&state)?;
            if if_needed
                && store.migration_applied(xmsg_mcp_gateway::grants::Migration::Retirement)?
            {
                println!("already migrated");
                return Ok(());
            }
            store.migrate_retirement()?;
            println!("outbound retirement schema migrated");
        }
        (Some(state), Command::MigrateOutbound { if_needed }) => {
            let mut store = Store::open(&state)?;
            if if_needed
                && store.migration_applied(xmsg_mcp_gateway::grants::Migration::Outbound)?
            {
                println!("already migrated");
                return Ok(());
            }
            store.migrate_outbound()?;
            println!("outbound schema migrated");
        }
        (
            Some(state),
            Command::SetOutboundPolicy {
                id,
                revision,
                policy,
            },
        ) => {
            let document = std::fs::read(policy).map_err(CommandError::ReadPolicy)?;
            let policy = serde_json::from_slice(&document).map_err(CommandError::InvalidPolicy)?;
            let next = Store::open(&state)?.set_outbound_policy(&id, revision, &policy)?;
            println!("outbound policy changed at revision {next}");
        }
        (
            Some(state),
            Command::Apply {
                id,
                policy,
                enabled,
                disabled,
            },
        ) => {
            let document = std::fs::read(policy).map_err(CommandError::ReadPolicy)?;
            let policy = serde_json::from_slice(&document).map_err(CommandError::InvalidPolicy)?;
            let enabled = if enabled {
                Some(true)
            } else if disabled {
                Some(false)
            } else {
                None
            };
            let result = Store::open(&state)?.apply_outbound_policy(&id, &policy, enabled)?;
            if result.changed {
                println!("grant applied at revision {}", result.revision);
            } else {
                println!("unchanged at revision {}", result.revision);
            }
        }
        (
            Some(state),
            Command::Enroll {
                id,
                binding,
                if_needed,
            },
        ) => {
            let document = std::fs::read(binding).map_err(CommandError::ReadBinding)?;
            let binding: Binding =
                serde_json::from_slice(&document).map_err(CommandError::InvalidDocument)?;
            let mut store = Store::open(&state)?;
            if if_needed {
                let result = store.enroll_if_needed(&id, &binding)?;
                if result.created {
                    println!("grant enrolled disabled at revision 1");
                } else {
                    println!(
                        "grant unchanged at revision {} ({})",
                        result.revision,
                        if result.enabled {
                            "enabled"
                        } else {
                            "disabled"
                        }
                    );
                }
            } else {
                store.enroll(&id, &binding)?;
                println!("grant enrolled disabled at revision 1");
            }
        }
        (Some(state), Command::Enable { id, revision }) => {
            let next = Store::open(&state)?.set_enabled(&id, revision, true)?;
            println!("grant enabled at revision {next}");
        }
        (Some(state), Command::Disable { id, revision }) => {
            let next = Store::open(&state)?.set_enabled(&id, revision, false)?;
            println!("grant disabled at revision {next}");
        }
        (Some(_), Command::CutoverEvents { .. }) => return Err(CommandError::UnexpectedState),
        (None, _) => return Err(CommandError::MissingState),
    }
    Ok(())
}

#[derive(Debug, thiserror::Error)]
#[error("invalid logging configuration")]
struct LoggingConfigurationError;

fn logging_override(
    value: Result<String, std::env::VarError>,
) -> Result<Option<String>, LoggingConfigurationError> {
    match value {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(LoggingConfigurationError),
    }
}

const DEFAULT_LOG_FILTER: &str = "warn,gateway_dispatch=info,gateway_events=info,gateway_oauth_refresh=info,gateway_oauth_authentication=info,gateway_attachments=info,gateway_custody=info";

fn default_subscriber<W>(
    writer: W,
    explicit: Option<&str>,
) -> Result<impl tracing::Subscriber + Send + Sync, LoggingConfigurationError>
where
    W: for<'a> tracing_subscriber::fmt::MakeWriter<'a> + Send + Sync + 'static,
{
    use tracing_subscriber::prelude::*;
    let filter: tracing_subscriber::filter::Targets = explicit
        .unwrap_or(DEFAULT_LOG_FILTER)
        .parse()
        .map_err(|_| LoggingConfigurationError)?;
    Ok(tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .with_writer(writer)
            .with_filter(filter),
    ))
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    use tracing_subscriber::util::SubscriberInitExt;
    let subscriber = logging_override(std::env::var("RUST_LOG"))
        .and_then(|explicit| default_subscriber(std::io::stderr, explicit.as_deref()));
    match subscriber {
        Ok(subscriber) => subscriber.init(),
        Err(error) => {
            eprintln!("gateway command failed: {error}");
            std::process::exit(1);
        }
    }
    if let Err(error) = run(Cli::parse()).await {
        eprintln!("gateway command failed: {error}");
        std::process::exit(1);
    }
}

fn private_document(file: &std::path::Path, limit: u64) -> Result<Vec<u8>, CommandError> {
    use std::io::Read;
    let mut input = std::fs::File::open(file).map_err(|_| CommandError::OwnerDocument)?;
    let metadata = input.metadata().map_err(|_| CommandError::OwnerDocument)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(CommandError::OwnerDocument);
        }
    }
    if !metadata.is_file() || metadata.len() > limit {
        return Err(CommandError::OwnerDocument);
    }
    let mut bytes = Vec::new();
    input
        .by_ref()
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| CommandError::OwnerDocument)?;
    if bytes.len() as u64 > limit {
        return Err(CommandError::OwnerDocument);
    }
    Ok(bytes)
}

#[cfg(test)]
mod logging_tests {
    #[test]
    fn actual_default_subscriber_enables_declared_info_targets_and_existing_warnings() {
        use std::io::Write;
        use std::sync::{Arc, Mutex};
        #[derive(Clone)]
        struct Captured(Arc<Mutex<Vec<u8>>>);
        impl Write for Captured {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
            type Writer = Captured;
            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }
        for (explicit, visible) in [(None, true), (Some("warn"), false)] {
            let capture = Captured(Arc::new(Mutex::new(Vec::new())));
            tracing::subscriber::with_default(
                super::default_subscriber(capture.clone(), explicit).unwrap(),
                || {
                    tracing::info!(target:"gateway_dispatch",operation="xmsg_send",class="pre_effect_unavailable",kind="not_found","dispatch outcome");
                    tracing::info!(target:"gateway_events",class="subscription",reason="enabled","Events default control");
                    tracing::info!(target:"gateway_oauth_refresh",class="rotate","OAuth refresh default control");
                    tracing::info!(target:"gateway_oauth_authentication",class="invalid_client","OAuth authentication default control");
                    tracing::info!(target:"gateway_attachments",class="configuration",enabled=true,reason="enabled","Attachments default control");
                    tracing::info!(target:"gateway_custody",active_rows=10,"Custody default control");
                    tracing::info!(target:"gateway_registration",address="CANARY_ADDRESS_34","CANARY_REGISTRATION_34");
                    tracing::warn!(target:"default_warning_control","existing warning retained");
                },
            );
            let text = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
            assert_eq!(
                text.contains("dispatch outcome"),
                visible,
                "actual subscriber ignored default/explicit filter: {text}"
            );
            assert_eq!(text.contains("Events default control"), visible);
            assert_eq!(text.contains("OAuth refresh default control"), visible);
            assert_eq!(
                text.contains("OAuth authentication default control"),
                visible
            );
            assert_eq!(text.contains("Attachments default control"), visible);
            assert_eq!(text.contains("Custody default control"), visible);
            assert!(
                !text.contains("CANARY_"),
                "default subscriber exposed other INFO data: {text}"
            );
            assert!(
                text.contains("existing warning retained"),
                "default subscriber lost existing WARN: {text}"
            );
            eprintln!(
                "actual-default-subscriber-control: explicit_warn={} {text}",
                explicit.is_some()
            );
        }
        let capture = Captured(Arc::new(Mutex::new(Vec::new())));
        assert!(super::default_subscriber(
            capture,
            Some("gateway_dispatch=CANARY_INVALID_LEVEL_34")
        )
        .is_err());
        assert_eq!(
            super::LoggingConfigurationError.to_string(),
            "invalid logging configuration"
        );
        assert!(super::logging_override(Err(std::env::VarError::NotPresent))
            .unwrap()
            .is_none());
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            assert!(super::logging_override(Err(std::env::VarError::NotUnicode(
                std::ffi::OsString::from_vec(vec![0xff])
            )))
            .is_err());
        }
    }
}
