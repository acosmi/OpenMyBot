//! macOS Desktop Local assembly for native accessibility control (`spec revision R491`).
//!
//! Assembly order follows `§10.7 R491` item 11:
//! 1. Acquire the per-OS-user non-blocking exclusive file lock
//!    (`~/Library/Application Support/com.acosmi.wrokbot.native-owner-v1/owner.lock`).
//! 2. If another Desktop process already holds the lock, do NOT acquire the process-wide
//!    `AccessibilityBoundary` or spawn an OS worker thread; mount [`DegradedUnheldNativeComputer`]
//!    so capability facts report `native_source = Absent` (`native_source_missing`), read/revoke
//!    and OS-permission commands return `200` with zero OS calls, candidate/grant commands return
//!    `503 dependency_unavailable`, and the three native tools stay absent from the catalog.
//! 3. If the lock is acquired, construct [`MacOsNativeAdapter::new_live_with_lock`]. Lack of macOS
//!    Accessibility permission never blocks Desktop startup; only an `AccessibilityBoundary`
//!    acquisition failure returns [`DesktopLocalRuntimeError::Application`].

#[cfg(test)]
use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use openmybot_application::native::{
    NativeComputer, NativeControlCommandError, NativeControlFact, NativeListTargetsRequest,
    NativeObservation, NativeObserveRequest, NativePerformOutcome, NativePerformRequest,
    NativeResolveActionRequest, NativeResolvedAction, NativeTargetSummary, NativeToolErrorCode,
};
use openmybot_computer::native::{MacOsNativeAdapter, MacOsNativeConfig, MacOsNativeOwnerLock};
use openmybot_contracts::auth::AuthContext;
use openmybot_contracts::ids::{RunId, ThreadId};
use openmybot_contracts::native_control::{
    NATIVE_CONTROL_SCHEMA_VERSION, NativeAccessibilityPermissionState, NativeControlMode,
    NativeControlStateResponse, NativeOsPermission, NativeOsPermissions,
    NativeOsPermissionsResponse, NativeTargetCandidatesResponse,
};
use openmybot_domain::runtime_capabilities::{PermissionFact, SourceFact};
use openmybot_domain::tool::commit::CommitState;
use openmybot_infra::application_assembly::DesktopNativeAssemblyInput;

use crate::tauri_background::DesktopLocalRuntimeError;

/// Test-only native assembly injection so concurrent Desktop Local tests never touch the user's
/// real `$HOME` owner lock or contend on the process-global `AccessibilityBoundary`.
#[cfg(test)]
pub(crate) enum DesktopNativeTestConfig {
    /// Mount [`DegradedUnheldNativeComputer`] (`expose_tools = false`, zero `$HOME`/OS access).
    DegradedUnheld,
    /// Run the real lock-then-adapter assembly against an isolated temporary lock directory.
    LockDir(PathBuf),
    /// Inject a deterministic [`NativeComputer`] implementation and explicit tool exposure flag.
    Custom {
        port: Arc<dyn NativeComputer>,
        expose_tools: bool,
    },
}

/// Side-effect-free degraded `NativeComputer` mounted when another process holds `owner.lock`.
///
/// Never calls any macOS Accessibility, CoreGraphics, Security, or process APIs.
struct DegradedUnheldNativeComputer;

const fn unheld_state_response() -> NativeControlStateResponse {
    NativeControlStateResponse {
        schema_version: NATIVE_CONTROL_SCHEMA_VERSION,
        permissions: NativeOsPermissions {
            accessibility: NativeAccessibilityPermissionState::Unknown,
        },
        target: None,
        control: NativeControlMode::Unavailable,
    }
}

#[async_trait]
impl NativeComputer for DegradedUnheldNativeComputer {
    async fn candidates(
        &self,
        _auth: &AuthContext,
    ) -> Result<NativeTargetCandidatesResponse, NativeControlCommandError> {
        Err(NativeControlCommandError::Unavailable)
    }

    async fn grant(
        &self,
        _auth: &AuthContext,
        _thread_id: &ThreadId,
        _candidate_id: &str,
    ) -> Result<NativeControlStateResponse, NativeControlCommandError> {
        Err(NativeControlCommandError::Unavailable)
    }

    async fn revoke(
        &self,
        _auth: &AuthContext,
        _thread_id: &ThreadId,
    ) -> Result<NativeControlStateResponse, NativeControlCommandError> {
        Ok(unheld_state_response())
    }

    async fn state(
        &self,
        _auth: &AuthContext,
        _thread_id: &ThreadId,
    ) -> Result<NativeControlStateResponse, NativeControlCommandError> {
        Ok(unheld_state_response())
    }

    async fn request_os_permission(
        &self,
        _auth: &AuthContext,
        _permission: NativeOsPermission,
    ) -> Result<NativeOsPermissionsResponse, NativeControlCommandError> {
        Ok(NativeOsPermissionsResponse {
            schema_version: NATIVE_CONTROL_SCHEMA_VERSION,
            permissions: NativeOsPermissions {
                accessibility: NativeAccessibilityPermissionState::Unknown,
            },
        })
    }

    async fn facts(&self) -> NativeControlFact {
        NativeControlFact {
            source: SourceFact::Absent,
            accessibility: PermissionFact::Unknown,
        }
    }

    async fn list_targets(
        &self,
        _request: NativeListTargetsRequest,
    ) -> Result<Vec<NativeTargetSummary>, NativeToolErrorCode> {
        Err(NativeToolErrorCode::NativeUnavailable)
    }

    async fn observe(
        &self,
        _request: NativeObserveRequest,
    ) -> Result<NativeObservation, NativeToolErrorCode> {
        Err(NativeToolErrorCode::NativeUnavailable)
    }

    async fn resolve_action(
        &self,
        _request: NativeResolveActionRequest,
    ) -> Result<NativeResolvedAction, NativeToolErrorCode> {
        Err(NativeToolErrorCode::NativeUnavailable)
    }

    async fn perform(&self, _request: NativePerformRequest) -> NativePerformOutcome {
        NativePerformOutcome {
            commit_state: CommitState::NotCommitted,
            code: Some(NativeToolErrorCode::NativeUnavailable),
            operation_id: None,
            post_observation: None,
        }
    }

    async fn request_stop(&self, _run_id: &RunId) {}
}

fn degraded_unheld_assembly() -> DesktopNativeAssemblyInput {
    DesktopNativeAssemblyInput {
        port: Arc::new(DegradedUnheldNativeComputer),
        expose_tools: false,
    }
}

fn assemble_from_lock(
    installation_id: &str,
    owner_lock: Option<MacOsNativeOwnerLock>,
) -> Result<DesktopNativeAssemblyInput, DesktopLocalRuntimeError> {
    let Some(lock) = owner_lock else {
        return Ok(degraded_unheld_assembly());
    };
    let adapter = MacOsNativeAdapter::new_live_with_lock(
        MacOsNativeConfig {
            installation_id: installation_id.to_owned(),
            owner_id: format!("desktop-native:{installation_id}"),
        },
        Some(lock),
    )
    .map_err(|_| DesktopLocalRuntimeError::Application)?;
    Ok(DesktopNativeAssemblyInput {
        port: Arc::new(adapter),
        expose_tools: true,
    })
}

/// Assemble the sole macOS Desktop Local native accessibility control owner.
#[cfg(not(test))]
pub(crate) fn assemble_desktop_native(
    installation_id: &str,
) -> Result<DesktopNativeAssemblyInput, DesktopLocalRuntimeError> {
    let owner_lock = MacOsNativeOwnerLock::try_acquire_default();
    assemble_from_lock(installation_id, owner_lock)
}

/// Assemble macOS Desktop Local native accessibility control in tests with isolated lock/port
/// selection so concurrent tests never contend on the user's real `$HOME` owner lock.
#[cfg(test)]
pub(crate) fn assemble_desktop_native(
    installation_id: &str,
    test_config: Option<DesktopNativeTestConfig>,
) -> Result<DesktopNativeAssemblyInput, DesktopLocalRuntimeError> {
    match test_config.unwrap_or(DesktopNativeTestConfig::DegradedUnheld) {
        DesktopNativeTestConfig::DegradedUnheld => Ok(degraded_unheld_assembly()),
        DesktopNativeTestConfig::LockDir(dir) => {
            let owner_lock = MacOsNativeOwnerLock::try_acquire_at(&dir);
            assemble_from_lock(installation_id, owner_lock)
        }
        DesktopNativeTestConfig::Custom { port, expose_tools } => {
            Ok(DesktopNativeAssemblyInput { port, expose_tools })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::BTreeMap;
    use std::fs;
    use std::io::Read as _;
    use std::os::unix::fs::DirBuilderExt as _;
    use std::path::Path;
    use std::process::Command;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    use http::header::{CACHE_CONTROL, CONTENT_TYPE};
    use http::{Method, Request, StatusCode};
    use openmybot_application::tenant::package::{
        LoadedTenantPackage, TenantPackageFiles, validate_tenant_package,
    };
    use openmybot_contracts::auth::{AuthContextBuilder, AuthGeneration, Role};
    use openmybot_contracts::command::{AppCommand, AppReply};
    use openmybot_contracts::engine::ENGINE_RELEASE_EPOCH;
    use openmybot_contracts::error::AppError;
    use openmybot_contracts::ids::{
        ActorId, BotId, CapabilityId, DeploymentId, PolicyDecisionId, TenantId, ToolCallId,
    };
    use openmybot_contracts::native_control::{
        NativeGrantedTarget, NativeTargetCandidate, NativeTargetCandidatesResponse,
    };
    use openmybot_contracts::policy::{ActionPolicyDocument, ActionPolicyMode};
    use openmybot_contracts::runtime_capabilities::{
        RuntimeCapabilitiesResponse, RuntimeCapabilityEntry, RuntimeCapabilityId,
        RuntimeCapabilityReasonCode, RuntimeCapabilityState,
    };
    use openmybot_contracts::tool::ToolInvocation;
    use openmybot_domain::vault::SecretBytes;
    use openmybot_infra::auth::single_user::desktop_local::CurrentOsUserAppDataRoot;
    use rustix::process::Pid;
    use serde_json::json;
    use sha2::{Digest as _, Sha256};

    use crate::desktop_vault::ReviewedDesktopVaultKeyStoreService;
    use crate::os_secret_store::{OsSecretStore, OsSecretStoreError};
    use crate::postgres_sidecar::{
        POSTGRES_SOURCE_SHA256, POSTGRES_VERSION, PostgresBundleDigest,
        ReviewedPostgresKeyStoreService, ReviewedPostgresSigningIdentity, VerifiedPostgresBundle,
    };
    use crate::tauri_background::{
        DesktopLocalApplicationInput, DesktopLocalReleaseInput, DesktopLocalRuntimeConfig,
        PreparedDesktopLocalRuntime, prepare_desktop_local_runtime,
    };
    use crate::tauri_host::DesktopTauriProtocol;
    use crate::{DesktopAgentBudgets, DesktopOpenAiProviderInput};

    fn unique_temp_dir(label: &str) -> PathBuf {
        use std::os::unix::fs::MetadataExt as _;

        static NEXT_ID: AtomicUsize = AtomicUsize::new(1);
        let dir = std::env::temp_dir().join(format!(
            "openmybot-desktop-native-{label}-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .expect("create isolated temp dir");
        let canonical = fs::canonicalize(&dir).expect("canonicalize isolated temp dir");
        let created_meta = fs::symlink_metadata(&dir).expect("stat created temp dir");
        let canonical_meta = fs::symlink_metadata(&canonical).expect("stat canonical temp dir");
        assert_eq!(created_meta.dev(), canonical_meta.dev());
        assert_eq!(created_meta.ino(), canonical_meta.ino());
        assert_eq!(canonical_meta.mode() & 0o777, 0o700);
        canonical
    }

    #[tokio::test]
    async fn degraded_unheld_native_computer_returns_200_read_revoke_permission_503_candidates_grant_and_absent_facts()
     {
        let auth = AuthContextBuilder::from_verified_session(
            DeploymentId::new("dep-native"),
            TenantId::new("tenant-native"),
            ActorId::new("actor-native"),
            AuthGeneration::new(1),
            true,
        )
        .with_role(Role::User)
        .build();
        let thread = ThreadId::new("thread-native-1");
        let run = RunId::new("run-native-1");

        let assembled = assemble_desktop_native("inst-unheld", None).expect("default degraded");
        assert!(!assembled.expose_tools);

        let facts = assembled.port.facts().await;
        assert_eq!(facts.source, SourceFact::Absent);
        assert_eq!(facts.accessibility, PermissionFact::Unknown);

        assert_eq!(
            assembled.port.candidates(&auth).await,
            Err(NativeControlCommandError::Unavailable)
        );
        assert_eq!(
            assembled
                .port
                .grant(&auth, &thread, "nc-0123456789abcdef0123456789abcdef")
                .await,
            Err(NativeControlCommandError::Unavailable)
        );

        let state = assembled.port.state(&auth, &thread).await.expect("state");
        assert_eq!(state.schema_version, NATIVE_CONTROL_SCHEMA_VERSION);
        assert_eq!(
            state.permissions.accessibility,
            NativeAccessibilityPermissionState::Unknown
        );
        assert_eq!(state.target, None);
        assert_eq!(state.control, NativeControlMode::Unavailable);

        let revoked = assembled.port.revoke(&auth, &thread).await.expect("revoke");
        assert_eq!(revoked, state);

        let perm = assembled
            .port
            .request_os_permission(&auth, NativeOsPermission::Accessibility)
            .await
            .expect("permission");
        assert_eq!(perm.schema_version, NATIVE_CONTROL_SCHEMA_VERSION);
        assert_eq!(
            perm.permissions.accessibility,
            NativeAccessibilityPermissionState::Unknown
        );

        assert_eq!(
            assembled
                .port
                .list_targets(NativeListTargetsRequest {
                    actor: auth.actor().clone(),
                    auth_generation: auth.auth_generation(),
                    thread: thread.clone(),
                })
                .await,
            Err(NativeToolErrorCode::NativeUnavailable)
        );
        assert_eq!(
            assembled
                .port
                .observe(NativeObserveRequest {
                    actor: auth.actor().clone(),
                    auth_generation: auth.auth_generation(),
                    thread: thread.clone(),
                    target: "nt-1".to_owned(),
                })
                .await,
            Err(NativeToolErrorCode::NativeUnavailable)
        );
        assert_eq!(
            assembled
                .port
                .resolve_action(NativeResolveActionRequest {
                    actor: auth.actor().clone(),
                    auth_generation: auth.auth_generation(),
                    thread: thread.clone(),
                    target: "nt-1".to_owned(),
                    observation: 1,
                    action: openmybot_application::native::NativeToolAction::AxPress { element: 0 },
                })
                .await,
            Err(NativeToolErrorCode::NativeUnavailable)
        );
        let outcome = assembled
            .port
            .perform(NativePerformRequest {
                actor: auth.actor().clone(),
                auth_generation: auth.auth_generation(),
                thread,
                run_id: run.clone(),
                decision_id: PolicyDecisionId::new("dec-1"),
                capability_id: CapabilityId::new("cap-1"),
                target: "nt-1".to_owned(),
                observation: 1,
                action: openmybot_application::native::NativeToolAction::AxPress { element: 0 },
            })
            .await;
        assert_eq!(outcome.commit_state, CommitState::NotCommitted);
        assert_eq!(outcome.code, Some(NativeToolErrorCode::NativeUnavailable));
        assembled.port.request_stop(&run).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn isolated_lock_dir_controls_live_assembly_contended_degradation_and_boundary_busy_error()
     {
        let dir1 = unique_temp_dir("lock-1");
        let dir2 = unique_temp_dir("lock-2");

        // 1. When another holder already owns `owner.lock`, assembly degrades without touching
        //    `AccessibilityBoundary` and hides the three native tools.
        let held_lock = MacOsNativeOwnerLock::try_acquire_at(&dir1).expect("pre-acquire lock");
        let degraded = assemble_desktop_native(
            "inst-1",
            Some(DesktopNativeTestConfig::LockDir(dir1.clone())),
        )
        .expect("contended lock must degrade, not fail startup");
        assert!(!degraded.expose_tools);
        assert_eq!(
            degraded.port.facts().await,
            NativeControlFact {
                source: SourceFact::Absent,
                accessibility: PermissionFact::Unknown,
            }
        );
        drop(held_lock);

        // 2. Once uncontended, assembly acquires the real lock + `MacOsNativeAdapter` and exposes
        //    the three native tools with `source = Present`.
        let live = assemble_desktop_native(
            "inst-1",
            Some(DesktopNativeTestConfig::LockDir(dir1.clone())),
        )
        .expect("uncontended lock must assemble live adapter");
        assert!(live.expose_tools);
        let live_facts = live.port.facts().await;
        assert_eq!(live_facts.source, SourceFact::Present);
        assert_ne!(live_facts.accessibility, PermissionFact::Unknown);

        // 3. While the sole in-process `AccessibilityBoundary` is held by `live`, a second
        //    assembly against a distinct uncontended lock dir acquires its file lock and fails on
        //    `AccessibilityBoundary::acquire()`, returning `DesktopLocalRuntimeError::Application`.
        let busy = assemble_desktop_native(
            "inst-2",
            Some(DesktopNativeTestConfig::LockDir(dir2.clone())),
        );
        assert!(matches!(
            busy.err(),
            Some(DesktopLocalRuntimeError::Application)
        ));

        drop(live);
        let _ = fs::remove_dir_all(&dir1);
        let _ = fs::remove_dir_all(&dir2);
    }

    #[test]
    fn tauri_production_async_runtime_uses_multi_thread_flavor() {
        let flavor = tauri::async_runtime::block_on(async {
            tokio::runtime::Handle::current().runtime_flavor()
        });
        assert_eq!(flavor, tokio::runtime::RuntimeFlavor::MultiThread);
    }

    struct FakeTccNativeComputer {
        granted: AtomicBool,
        permission_prompts: AtomicUsize,
        active_target: Mutex<Option<(ThreadId, NativeGrantedTarget)>>,
    }

    impl FakeTccNativeComputer {
        fn new(initially_granted: bool) -> Self {
            Self {
                granted: AtomicBool::new(initially_granted),
                permission_prompts: AtomicUsize::new(0),
                active_target: Mutex::new(None),
            }
        }

        fn candidate_id() -> &'static str {
            "nc-0123456789abcdef0123456789abcdef"
        }

        fn permission_prompts(&self) -> usize {
            self.permission_prompts.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl NativeComputer for FakeTccNativeComputer {
        async fn candidates(
            &self,
            _auth: &AuthContext,
        ) -> Result<NativeTargetCandidatesResponse, NativeControlCommandError> {
            if !self.granted.load(Ordering::SeqCst) {
                return Err(NativeControlCommandError::Unavailable);
            }
            Ok(NativeTargetCandidatesResponse {
                schema_version: NATIVE_CONTROL_SCHEMA_VERSION,
                candidates: vec![NativeTargetCandidate {
                    candidate_id: Self::candidate_id().to_owned(),
                    app_name: "TextEdit".to_owned(),
                    window_title: "Notes.txt".to_owned(),
                }],
                truncated: false,
            })
        }

        async fn grant(
            &self,
            _auth: &AuthContext,
            thread_id: &ThreadId,
            candidate_id: &str,
        ) -> Result<NativeControlStateResponse, NativeControlCommandError> {
            if !self.granted.load(Ordering::SeqCst) {
                return Err(NativeControlCommandError::Unavailable);
            }
            if candidate_id != Self::candidate_id() {
                return Err(NativeControlCommandError::NotVisible);
            }
            let target = NativeGrantedTarget {
                target_id: "nt-textedit-1".to_owned(),
                app_name: "TextEdit".to_owned(),
                window_title: "Notes.txt".to_owned(),
                remaining_seconds: 900,
            };
            *self.active_target.lock().expect("lock target") =
                Some((thread_id.clone(), target.clone()));
            Ok(NativeControlStateResponse {
                schema_version: NATIVE_CONTROL_SCHEMA_VERSION,
                permissions: NativeOsPermissions {
                    accessibility: NativeAccessibilityPermissionState::Granted,
                },
                target: Some(target),
                control: NativeControlMode::Idle,
            })
        }

        async fn revoke(
            &self,
            _auth: &AuthContext,
            thread_id: &ThreadId,
        ) -> Result<NativeControlStateResponse, NativeControlCommandError> {
            let mut slot = self.active_target.lock().expect("lock target");
            if slot.as_ref().is_some_and(|(owner, _)| owner == thread_id) {
                *slot = None;
            }
            let granted = self.granted.load(Ordering::SeqCst);
            Ok(NativeControlStateResponse {
                schema_version: NATIVE_CONTROL_SCHEMA_VERSION,
                permissions: NativeOsPermissions {
                    accessibility: if granted {
                        NativeAccessibilityPermissionState::Granted
                    } else {
                        NativeAccessibilityPermissionState::Required
                    },
                },
                target: None,
                control: if granted {
                    NativeControlMode::Idle
                } else {
                    NativeControlMode::Unavailable
                },
            })
        }

        async fn state(
            &self,
            _auth: &AuthContext,
            thread_id: &ThreadId,
        ) -> Result<NativeControlStateResponse, NativeControlCommandError> {
            let granted = self.granted.load(Ordering::SeqCst);
            let target = if granted {
                self.active_target
                    .lock()
                    .expect("lock target")
                    .as_ref()
                    .filter(|(owner, _)| owner == thread_id)
                    .map(|(_, t)| t.clone())
            } else {
                None
            };
            Ok(NativeControlStateResponse {
                schema_version: NATIVE_CONTROL_SCHEMA_VERSION,
                permissions: NativeOsPermissions {
                    accessibility: if granted {
                        NativeAccessibilityPermissionState::Granted
                    } else {
                        NativeAccessibilityPermissionState::Required
                    },
                },
                target,
                control: if granted {
                    NativeControlMode::Idle
                } else {
                    NativeControlMode::Unavailable
                },
            })
        }

        async fn request_os_permission(
            &self,
            _auth: &AuthContext,
            _permission: NativeOsPermission,
        ) -> Result<NativeOsPermissionsResponse, NativeControlCommandError> {
            self.permission_prompts.fetch_add(1, Ordering::SeqCst);
            self.granted.store(true, Ordering::SeqCst);
            Ok(NativeOsPermissionsResponse {
                schema_version: NATIVE_CONTROL_SCHEMA_VERSION,
                permissions: NativeOsPermissions {
                    accessibility: NativeAccessibilityPermissionState::Granted,
                },
            })
        }

        async fn facts(&self) -> NativeControlFact {
            let granted = self.granted.load(Ordering::SeqCst);
            NativeControlFact {
                source: SourceFact::Present,
                accessibility: if granted {
                    PermissionFact::Granted
                } else {
                    PermissionFact::Denied
                },
            }
        }

        async fn list_targets(
            &self,
            request: NativeListTargetsRequest,
        ) -> Result<Vec<NativeTargetSummary>, NativeToolErrorCode> {
            if !self.granted.load(Ordering::SeqCst) {
                return Err(NativeToolErrorCode::NativeOsPermissionRequired);
            }
            let target = self
                .active_target
                .lock()
                .expect("lock target")
                .as_ref()
                .filter(|(owner, _)| *owner == request.thread)
                .map(|(_, t)| NativeTargetSummary {
                    target: t.target_id.clone(),
                    app_name: t.app_name.clone(),
                    window_title: t.window_title.clone(),
                });
            Ok(target.into_iter().collect())
        }

        async fn observe(
            &self,
            _request: NativeObserveRequest,
        ) -> Result<NativeObservation, NativeToolErrorCode> {
            Err(NativeToolErrorCode::NativeTargetNotGranted)
        }

        async fn resolve_action(
            &self,
            _request: NativeResolveActionRequest,
        ) -> Result<NativeResolvedAction, NativeToolErrorCode> {
            Err(NativeToolErrorCode::NativeTargetNotGranted)
        }

        async fn perform(&self, _request: NativePerformRequest) -> NativePerformOutcome {
            NativePerformOutcome {
                commit_state: CommitState::NotCommitted,
                code: Some(NativeToolErrorCode::NativeTargetNotGranted),
                operation_id: None,
                post_observation: None,
            }
        }

        async fn request_stop(&self, _run_id: &RunId) {}
    }

    // ---- Real composition-root PostgreSQL 17.11 acceptance fixtures & tests ----

    struct OwnedRoot(PathBuf, bool);
    impl OwnedRoot {
        fn new(label: &str) -> Result<Self, String> {
            let dir = unique_temp_dir(label);
            Ok(Self(dir, true))
        }
    }
    impl Drop for OwnedRoot {
        fn drop(&mut self) {
            if !self.1 {
                return;
            }
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[derive(Default)]
    struct MemorySecretStore(Mutex<BTreeMap<(String, String), Vec<u8>>>);
    impl OsSecretStore for MemorySecretStore {
        fn read(
            &self,
            service: &str,
            account: &str,
        ) -> Result<Option<SecretBytes>, OsSecretStoreError> {
            self.0
                .lock()
                .map(|values| {
                    values
                        .get(&(service.to_owned(), account.to_owned()))
                        .cloned()
                        .map(SecretBytes::new)
                })
                .map_err(|_| OsSecretStoreError::Unknown)
        }
        fn write(
            &self,
            service: &str,
            account: &str,
            secret: &[u8],
        ) -> Result<(), OsSecretStoreError> {
            self.0
                .lock()
                .map_err(|_| OsSecretStoreError::Unknown)?
                .insert((service.to_owned(), account.to_owned()), secret.to_vec());
            Ok(())
        }
    }

    struct OwnedBundle {
        root: OwnedRoot,
        digest: PostgresBundleDigest,
        signing: ReviewedPostgresSigningIdentity,
    }
    impl OwnedBundle {
        fn materialize() -> Result<Self, String> {
            let bin = PathBuf::from(
                std::env::var_os("OPENBOT_TEST_PG_BIN").ok_or("OPENBOT_TEST_PG_BIN is required")?,
            );
            let configuration = |option: &str| -> Result<String, String> {
                let output = Command::new(bin.join("pg_config"))
                    .arg(option)
                    .output()
                    .map_err(|e| e.to_string())?;
                if !output.status.success() {
                    return Err("pg_config failed".to_owned());
                }
                Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
            };
            let library = PathBuf::from(configuration("--pkglibdir")?);
            let share = PathBuf::from(configuration("--sharedir")?);
            let root = OwnedRoot::new("native-pg-bundle")?;
            fs::create_dir(root.0.join("bin")).map_err(|e| e.to_string())?;
            fs::create_dir(root.0.join("share")).map_err(|e| e.to_string())?;
            fs::create_dir(root.0.join("lib")).map_err(|e| e.to_string())?;
            for name in ["postgres", "initdb", "pg_ctl"] {
                fs::copy(bin.join(name), root.0.join("bin").join(name))
                    .map_err(|e| e.to_string())?;
            }
            copy_dir_all(&share, &root.0.join("share/postgresql"))?;
            copy_dir_all(&library, &root.0.join("lib/postgresql"))?;
            let mut files = BTreeMap::new();
            hash_tree(&root.0, &root.0, &mut files)?;
            let signing_text = "Developer ID Application: Test Review (TEST123456)";
            let signing = ReviewedPostgresSigningIdentity::from_reviewed_release(signing_text)
                .map_err(|e| e.to_string())?;
            let manifest = json!({
                "schema": "openbot-postgres-sidecar-bundle",
                "schema_version": 1,
                "platform": "macos",
                "arch": std::env::consts::ARCH,
                "postgresql_version": POSTGRES_VERSION,
                "source_archive_sha256": POSTGRES_SOURCE_SHA256,
                "release_epoch": ENGINE_RELEASE_EPOCH,
                "minimum_compatible_core": env!("CARGO_PKG_VERSION"),
                "signing_identity": signing_text,
                "programs": { "postgres": "bin/postgres", "initdb": "bin/initdb", "pg_ctl": "bin/pg_ctl" },
                "files": files
            });
            let manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?;
            fs::write(root.0.join("manifest.json"), &manifest_bytes).map_err(|e| e.to_string())?;
            let digest =
                PostgresBundleDigest::from_hex(&format!("{:x}", Sha256::digest(&manifest_bytes)))
                    .map_err(|e| e.to_string())?;
            VerifiedPostgresBundle::open(&root.0, digest, &signing).map_err(|e| e.to_string())?;
            Ok(Self {
                root,
                digest,
                signing,
            })
        }

        fn open(&self) -> Result<VerifiedPostgresBundle, String> {
            VerifiedPostgresBundle::open(&self.root.0, self.digest, &self.signing)
                .map_err(|e| e.to_string())
        }
    }

    fn copy_dir_all(src: &Path, dst: &Path) -> Result<(), String> {
        fs::create_dir_all(dst).map_err(|e| e.to_string())?;
        for entry in fs::read_dir(src).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let src_path = entry.path();
            let dst_path = dst.join(entry.file_name());
            let meta = fs::symlink_metadata(&src_path).map_err(|e| e.to_string())?;
            if meta.file_type().is_symlink() {
                let target = fs::read_link(&src_path).map_err(|e| e.to_string())?;
                let resolved = if target.is_absolute() {
                    target
                } else {
                    src_path.parent().unwrap_or(src).join(target)
                };
                let resolved = fs::canonicalize(&resolved).map_err(|e| e.to_string())?;
                if resolved.is_file() {
                    fs::copy(&resolved, &dst_path).map_err(|e| e.to_string())?;
                }
            } else if meta.is_dir() {
                copy_dir_all(&src_path, &dst_path)?;
            } else if meta.is_file() {
                fs::copy(&src_path, &dst_path).map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }

    fn hash_tree(
        root: &Path,
        current: &Path,
        files: &mut BTreeMap<String, String>,
    ) -> Result<(), String> {
        for entry in fs::read_dir(current).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
            if meta.is_dir() {
                hash_tree(root, &path, files)?;
            } else {
                let relative = path
                    .strip_prefix(root)
                    .map_err(|e| e.to_string())?
                    .to_str()
                    .ok_or("non-UTF8 path")?
                    .to_owned();
                let mut file = fs::File::open(&path).map_err(|e| e.to_string())?;
                let mut digest = Sha256::new();
                let mut buf = vec![0u8; 65_536];
                loop {
                    let n = file.read(&mut buf).map_err(|e| e.to_string())?;
                    if n == 0 {
                        break;
                    }
                    digest.update(&buf[..n]);
                }
                files.insert(relative, format!("{:x}", digest.finalize()));
            }
        }
        Ok(())
    }

    fn test_package(
        tenant: &str,
    ) -> Result<LoadedTenantPackage, openmybot_application::tenant::package::TenantPackageError>
    {
        let files = TenantPackageFiles {
            brand: format!("tenant: {{ id: {tenant}, product_name: Desktop Local }}"),
            agents: "agents: [{ id: desktop-assistant, name: Assistant, title: Local Assistant, role_description: Help locally., type: built-in, system_prompt: Answer carefully. }]".to_owned(),
            channels: "channels: [{ id: desktop-home, name: Home, description: Local home., permitted_agents: [desktop-assistant], allowed_groups: [all] }]".to_owned(),
            model: "model: { provider: openai, credential_secret_ref: openai-key, default_model: gpt-4.1 }".to_owned(),
            knowledge: "sources: []".to_owned(),
        };
        LoadedTenantPackage::new(
            validate_tenant_package(files)?,
            "/controlled/native-local-package".to_owned(),
            "c".repeat(64),
        )
    }

    #[cfg(all(feature = "desktop-launcher", target_os = "macos"))]
    fn test_recovery_bootstrap() -> crate::tauri_background::DesktopRecoveryBootstrap {
        crate::tauri_background::DesktopRecoveryBootstrap {
            host_limits: openmybot_infra::recovery_control::TrustedHostRecoveryLimits {
                max_request_bytes: 65_536,
                max_activation_bytes: 65_536,
                max_journal_frame_bytes: 65_536,
                max_journal_bytes: 1 << 20,
                max_journal_records: 64,
                max_runtime_record_bytes: 65_536,
                max_registered_runtimes: 8,
                max_retained_operations: 8,
                max_root_entries: 64,
                max_temp_entries: 8,
                max_evidence_refs: 16,
                max_runtime_resource_facts: 16,
                max_id_bytes: 128,
                max_component_bytes: 128,
                max_relative_path_bytes: 1024,
                max_path_depth: 16,
                max_open_files: 64,
                max_metadata_bytes: 1 << 24,
                admission_ns: 5_000_000_000,
            },
            bounds: serde_json::from_value(json!({
                "effectNs": 120_000_000_000u64,
                "convergenceNs": 30_000_000_000u64,
            }))
            .expect("valid startup bounds"),
            release_digest: [0x69; 32],
        }
    }

    fn pid_is_alive(pid: u32) -> bool {
        let Some(raw) = i32::try_from(pid).ok().and_then(Pid::from_raw) else {
            return false;
        };
        rustix::process::test_kill_process(raw).is_ok()
    }

    fn build_runtime_config(
        bundle: &OwnedBundle,
        assets_dir: &Path,
        native_config: DesktopNativeTestConfig,
    ) -> Result<DesktopLocalRuntimeConfig, String> {
        let release = DesktopLocalReleaseInput::new(
            assets_dir,
            "openmybot",
            "main",
            bundle.open()?,
            ReviewedPostgresKeyStoreService::from_reviewed_release(
                "com.example.review.native-scram",
            )
            .map_err(|e| e.to_string())?,
            ReviewedDesktopVaultKeyStoreService::from_reviewed_release(
                "com.example.review.native-vault",
            )
            .map_err(|e| e.to_string())?,
            Arc::new(MemorySecretStore::default()),
        )
        .map_err(|e| e.to_string())?;
        let budgets = DesktopAgentBudgets::new(
            Some(Duration::from_secs(10)),
            Some(Duration::from_secs(60)),
            16_384,
        )
        .map_err(|e| e.to_string())?;
        let application = DesktopLocalApplicationInput::new(
            DesktopOpenAiProviderInput::new(
                "https://127.0.0.1:1/v1",
                vec!["127.0.0.1/32".to_owned()],
            )
            .map_err(|e| e.to_string())?,
            budgets,
        )
        .map_err(|e| e.to_string())?;
        let mut config = DesktopLocalRuntimeConfig::new(release, application, |authority| {
            test_package(authority.auth_context().tenant().as_str())
        });
        config = match native_config {
            DesktopNativeTestConfig::DegradedUnheld => config,
            DesktopNativeTestConfig::LockDir(dir) => config.with_test_native_lock_dir(dir),
            DesktopNativeTestConfig::Custom { port, expose_tools } => {
                config.with_test_native_computer(port, expose_tools)
            }
        };
        #[cfg(all(feature = "desktop-launcher", target_os = "macos"))]
        let config = config.with_recovery_bootstrap(test_recovery_bootstrap());
        Ok(config)
    }

    struct NativeLocalFixture {
        root: OwnedRoot,
        _assets_root: OwnedRoot,
        prepared: Option<PreparedDesktopLocalRuntime>,
        postmaster_pid: u32,
    }

    impl NativeLocalFixture {
        async fn start(
            bundle: &OwnedBundle,
            label: &str,
            native_config: DesktopNativeTestConfig,
        ) -> Result<Self, String> {
            let mut root = OwnedRoot::new(label)?;
            let assets_root = OwnedRoot::new(&format!("{label}-assets"))?;
            let assets = assets_root.0.join("assets");
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&assets)
                .map_err(|e| e.to_string())?;
            fs::write(
                assets.join("index.html"),
                "<!doctype html><html lang=\"en\"><head><script type=\"module\" src=\"/openmybot-bootstrap.mjs\"></script></head><body></body></html>",
            )
            .map_err(|e| e.to_string())?;
            fs::write(assets.join("openmybot-bootstrap.mjs"), "export {};")
                .map_err(|e| e.to_string())?;
            let config = build_runtime_config(bundle, &assets, native_config)?;
            root.1 = false;
            let prepared = Box::pin(prepare_desktop_local_runtime(
                CurrentOsUserAppDataRoot::from_current_os_user_app_data(&root.0)
                    .map_err(|e| e.to_string())?,
                config,
            ))
            .await
            .map_err(|e| format!("prepare_desktop_local_runtime failed: {e:?}"))?;

            let mut pids = Vec::new();
            for entry in fs::read_dir(&root.0).map_err(|e| e.to_string())? {
                let path = entry.map_err(|e| e.to_string())?.path();
                if path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("postgresql-17-"))
                    && path.is_dir()
                {
                    let pid = fs::read_to_string(path.join("postmaster.pid"))
                        .map_err(|e| e.to_string())?
                        .lines()
                        .next()
                        .ok_or("postmaster PID missing")?
                        .parse::<u32>()
                        .map_err(|_| "postmaster PID invalid")?;
                    pids.push(pid);
                }
            }
            if pids.len() != 1 {
                let _ = prepared.shutdown().await;
                return Err("expected exactly one postmaster".to_owned());
            }
            prepared
                .protocol()
                .bind_window(
                    "main",
                    prepared.auth_context().clone(),
                    Some(Duration::from_secs(60)),
                )
                .map_err(|e| e.to_string())?;
            prepared
                .protocol()
                .bind_window("stale", prepared.auth_context().clone(), None)
                .map_err(|e| e.to_string())?;
            Ok(Self {
                root,
                _assets_root: assets_root,
                prepared: Some(prepared),
                postmaster_pid: pids[0],
            })
        }

        fn prepared(&self) -> &PreparedDesktopLocalRuntime {
            self.prepared.as_ref().expect("prepared runtime active")
        }

        async fn mint_thread_id(&self) -> Result<ThreadId, String> {
            let reply = self
                .prepared()
                .application()
                .execute(
                    self.prepared().auth_context().clone(),
                    AppCommand::MintThreadId,
                )
                .await
                .map_err(|e| format!("mint thread failed: {e:?}"))?;
            let AppReply::ThreadMinted(minted) = reply else {
                return Err("unexpected MintThread reply".to_owned());
            };
            Ok(minted.thread_id)
        }

        async fn mint_visible_thread(&self) -> Result<ThreadId, String> {
            let thread_id = self.mint_thread_id().await?;
            let client = self
                .prepared()
                .pool()
                .get()
                .await
                .map_err(|e| e.to_string())?;
            let auth = self.prepared().auth_context();
            client
                .execute(
                    "INSERT INTO public.threads \
                     (thread_id, tenant_id, deployment_id, created_by, anchor_kind, anchor_id, status, next_message_seq, next_event_seq, created_at, updated_at) \
                     VALUES ($1, $2, $3, $4, 'direct_bot', 'desktop-assistant', 'active', 0, 0, clock_timestamp(), clock_timestamp())",
                    &[
                        &thread_id.as_str(),
                        &auth.tenant().as_str(),
                        &auth.deployment().as_str(),
                        &auth.actor().as_str(),
                    ],
                )
                .await
                .map_err(|e| format!("insert visible thread: {e}"))?;
            client
                .execute(
                    "INSERT INTO public.thread_memberships (thread_id, user_id) \
                     VALUES ($1, $2)",
                    &[&thread_id.as_str(), &auth.actor().as_str()],
                )
                .await
                .map_err(|e| format!("insert membership: {e}"))?;
            Ok(thread_id)
        }

        async fn seed_active_run(
            &self,
            thread_id: &ThreadId,
            run_id: &str,
        ) -> Result<RunId, String> {
            let client = self
                .prepared()
                .pool()
                .get()
                .await
                .map_err(|e| e.to_string())?;
            let auth = self.prepared().auth_context();
            client
                .execute(
                    "INSERT INTO public.runs \
                     (run_id, thread_id, bot_id, actor_id, foreground, status, fencing_token, next_event_seq, created_at, started_at) \
                     VALUES ($1, $2, 'desktop-assistant', $3, true, 'running', 7, 0, clock_timestamp(), clock_timestamp())",
                    &[&run_id, &thread_id.as_str(), &auth.actor().as_str()],
                )
                .await
                .map_err(|e| format!("insert active run: {e}"))?;
            client
                .execute(
                    "INSERT INTO public.thread_leases \
                     (thread_id, owner_id, fencing_token, acquired_at, expires_at, updated_at) \
                     VALUES ($1, 'test-owner', 7, clock_timestamp(), clock_timestamp() + interval '10 minutes', clock_timestamp())",
                    &[&thread_id.as_str()],
                )
                .await
                .map_err(|e| format!("insert lease: {e}"))?;
            Ok(RunId::new(run_id))
        }

        async fn save_allow_policy(&self) -> Result<(), String> {
            self.prepared()
                .application()
                .execute(
                    self.prepared().auth_context().clone(),
                    AppCommand::SetActionPolicy {
                        policy: ActionPolicyDocument {
                            mode: ActionPolicyMode::Enforce,
                            deny: Vec::new(),
                            allow: vec!["true".to_owned()],
                        },
                    },
                )
                .await
                .map(|_| ())
                .map_err(|e| format!("save policy: {e:?}"))
        }

        async fn read_native_capability(
            &self,
        ) -> Result<(RuntimeCapabilityState, RuntimeCapabilityReasonCode), String> {
            let response = Box::pin(
                self.prepared().protocol().handle(
                    "main",
                    Request::builder()
                        .method(Method::GET)
                        .uri("/api/me/capabilities")
                        .body(Vec::new())
                        .unwrap(),
                ),
            )
            .await;
            if response.status() != StatusCode::OK {
                return Err(format!("capabilities status {}", response.status()));
            }
            let caps: RuntimeCapabilitiesResponse =
                serde_json::from_slice(response.body()).map_err(|e| e.to_string())?;
            let entry: &RuntimeCapabilityEntry = caps
                .capabilities()
                .iter()
                .find(|entry| entry.id() == RuntimeCapabilityId::NativeControl)
                .ok_or("missing native_control capability entry")?;
            Ok((entry.state(), entry.reason_code()))
        }

        async fn finish(mut self) -> Result<(), String> {
            let prepared = self.prepared.take().expect("prepared runtime active");
            prepared.shutdown().await.map_err(|e| e.to_string())?;
            if pid_is_alive(self.postmaster_pid) {
                return Err("postmaster still alive after shutdown".to_owned());
            }
            self.root.1 = true;
            Ok(())
        }
    }

    /// Runs a Prepared Local case on a 16 MiB thread over a two-worker runtime (`FIX-DESKTOP-TEST-STACK`).
    /// Unoptimized setup futures exceed macOS's 2 MiB default test thread stack; requests run on
    /// default-stack multi-thread workers via `tokio::spawn`.
    fn on_large_stack<F: std::future::Future<Output = ()> + 'static>(case: fn() -> F) {
        let polling = std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(move || {
                tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                    .expect("test runtime")
                    .block_on(case())
            })
            .expect("test polling thread");
        if let Err(panic) = polling.join() {
            std::panic::resume_unwind(panic);
        }
    }

    async fn send_json(
        protocol: &Arc<DesktopTauriProtocol>,
        window: &str,
        method: Method,
        uri: &str,
        body: Vec<u8>,
    ) -> http::Response<Vec<u8>> {
        let protocol = Arc::clone(protocol);
        let window = window.to_owned();
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header(CONTENT_TYPE, "application/json")
            .body(body)
            .unwrap();
        tokio::spawn(async move { protocol.handle(&window, request).await })
            .await
            .expect("spawned native route request")
    }

    #[test]
    #[ignore = "requires Root-owned pinned PG17 bundle; explicit include-ignored only"]
    fn prepared_local_native_unheld_lock_routes_capabilities_and_catalog_exclusion() {
        on_large_stack(
            prepared_local_native_unheld_lock_routes_capabilities_and_catalog_exclusion_run,
        );
    }

    async fn prepared_local_native_unheld_lock_routes_capabilities_and_catalog_exclusion_run() {
        let bundle = OwnedBundle::materialize().expect("owned pinned PG bundle");
        let lock_dir = unique_temp_dir("pg-unheld-lock");
        let pre_held_lock = MacOsNativeOwnerLock::try_acquire_at(&lock_dir).expect("pre-hold lock");

        let fx = Box::pin(NativeLocalFixture::start(
            &bundle,
            "native-unheld",
            DesktopNativeTestConfig::LockDir(lock_dir.clone()),
        ))
        .await
        .expect("start prepared local runtime");
        let result: Result<(), String> = Box::pin(async {
            assert!(!fx.prepared().native_tools_exposed());
            let visible_thread = fx.mint_visible_thread().await?;
            fx.save_allow_policy().await?;

            // Capability projection reports `unavailable` + `native_source_missing`.
            let (state, reason) = fx.read_native_capability().await?;
            assert_eq!(state, RuntimeCapabilityState::Unavailable);
            assert_eq!(reason, RuntimeCapabilityReasonCode::NativeSourceMissing);

            // Tools are NOT in the built-in tool catalog (`NotVisible`), even with an active run.
            let active_run = fx.seed_active_run(&visible_thread, "run-unheld-1").await?;
            let err = fx
                .prepared()
                .application()
                .execute(
                    fx.prepared().auth_context().clone(),
                    AppCommand::InvokeTool(ToolInvocation {
                        call_id: ToolCallId::new("call-unheld-1"),
                        run_id: active_run,
                        bot_id: BotId::new("desktop-assistant"),
                        call_seq: 1,
                        tool_name: "native_list_targets".to_owned(),
                        arguments: json!({}),
                    }),
                )
                .await
                .expect_err("native tools must be hidden when lock unheld");
            assert_eq!(err, AppError::NotVisible);

            let protocol = fx.prepared().protocol();
            let valid_candidate = "nc-0123456789abcdef0123456789abcdef";

            // 401 on unbound window.
            let unauth = send_json(
                protocol,
                "unbound",
                Method::GET,
                &format!("/api/native/threads/{}", visible_thread.as_str()),
                Vec::new(),
            )
            .await;
            assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

            // 400 on implausible thread ID; 404 on plausible non-visible thread ID.
            let bad_thread = send_json(
                protocol,
                "main",
                Method::GET,
                "/api/native/threads/not-a-visible-thread",
                Vec::new(),
            )
            .await;
            assert_eq!(bad_thread.status(), StatusCode::BAD_REQUEST);

            let invisible_thread = fx.mint_thread_id().await?;
            let missing_thread = send_json(
                protocol,
                "main",
                Method::GET,
                &format!("/api/native/threads/{}", invisible_thread.as_str()),
                Vec::new(),
            )
            .await;
            assert_eq!(missing_thread.status(), StatusCode::NOT_FOUND);

            // 400 on query / malformed body.
            let with_query = send_json(
                protocol,
                "main",
                Method::GET,
                "/api/native/target-candidates?extra=1",
                Vec::new(),
            )
            .await;
            assert_eq!(with_query.status(), StatusCode::BAD_REQUEST);

            // Fresh refusal on PUT /target on stale window.
            let stale_grant = send_json(
                protocol,
                "stale",
                Method::PUT,
                &format!("/api/native/threads/{}/target", visible_thread.as_str()),
                serde_json::to_vec(&json!({ "candidateId": valid_candidate })).unwrap(),
            )
            .await;
            assert_eq!(stale_grant.status(), StatusCode::UNAUTHORIZED);

            // Lock unheld: GET state, DELETE target (even non-fresh), and POST os-permission (even
            // non-fresh) return 200 with zero OS calls; GET candidates and PUT target return 503.
            let state_resp = send_json(
                protocol,
                "main",
                Method::GET,
                &format!("/api/native/threads/{}", visible_thread.as_str()),
                Vec::new(),
            )
            .await;
            assert_eq!(state_resp.status(), StatusCode::OK);
            assert_eq!(state_resp.headers()[CACHE_CONTROL], "no-store");
            let state_dto: NativeControlStateResponse =
                serde_json::from_slice(state_resp.body()).unwrap();
            assert_eq!(
                state_dto.permissions.accessibility,
                NativeAccessibilityPermissionState::Unknown
            );
            assert_eq!(state_dto.control, NativeControlMode::Unavailable);
            assert_eq!(state_dto.target, None);

            let revoke_resp = send_json(
                protocol,
                "stale",
                Method::DELETE,
                &format!("/api/native/threads/{}/target", visible_thread.as_str()),
                Vec::new(),
            )
            .await;
            assert_eq!(revoke_resp.status(), StatusCode::OK);

            let perm_resp = send_json(
                protocol,
                "stale",
                Method::POST,
                "/api/native/os-permission",
                serde_json::to_vec(&json!({ "permission": "accessibility" })).unwrap(),
            )
            .await;
            assert_eq!(perm_resp.status(), StatusCode::OK);
            let perm_dto: NativeOsPermissionsResponse =
                serde_json::from_slice(perm_resp.body()).unwrap();
            assert_eq!(
                perm_dto.permissions.accessibility,
                NativeAccessibilityPermissionState::Unknown
            );

            let candidates_resp = send_json(
                protocol,
                "main",
                Method::GET,
                "/api/native/target-candidates",
                Vec::new(),
            )
            .await;
            assert_eq!(candidates_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

            let grant_resp = send_json(
                protocol,
                "main",
                Method::PUT,
                &format!("/api/native/threads/{}/target", visible_thread.as_str()),
                serde_json::to_vec(&json!({ "candidateId": valid_candidate })).unwrap(),
            )
            .await;
            assert_eq!(grant_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
            Ok(())
        })
        .await;

        let cleanup = fx.finish().await;
        drop(pre_held_lock);
        let _ = fs::remove_dir_all(&lock_dir);
        result.expect("unheld lock composition-root assertions");
        cleanup.expect("clean shutdown");
    }

    #[test]
    #[ignore = "requires Root-owned pinned PG17 bundle; explicit include-ignored only"]
    fn prepared_local_native_denied_to_granted_routes_capabilities_and_catalog_presence() {
        on_large_stack(
            prepared_local_native_denied_to_granted_routes_capabilities_and_catalog_presence_run,
        );
    }

    async fn prepared_local_native_denied_to_granted_routes_capabilities_and_catalog_presence_run()
    {
        let bundle = OwnedBundle::materialize().expect("owned pinned PG bundle");
        let fake = Arc::new(FakeTccNativeComputer::new(false));
        let fx = Box::pin(NativeLocalFixture::start(
            &bundle,
            "native-tcc",
            DesktopNativeTestConfig::Custom {
                port: Arc::clone(&fake) as Arc<dyn NativeComputer>,
                expose_tools: true,
            },
        ))
        .await
        .expect("start prepared local runtime");
        let result: Result<(), String> = Box::pin(async {
            assert!(fx.prepared().native_tools_exposed());
            let visible_thread = fx.mint_visible_thread().await?;
            fx.save_allow_policy().await?;

            // While OS accessibility permission is denied:
            // - Capability reports `permission_required` + `os_permission_accessibility_required`.
            let (state, reason) = fx.read_native_capability().await?;
            assert_eq!(state, RuntimeCapabilityState::PermissionRequired);
            assert_eq!(
                reason,
                RuntimeCapabilityReasonCode::OsPermissionAccessibilityRequired
            );

            let protocol = fx.prepared().protocol();

            // - GET state returns 200 (`required`, `unavailable`).
            let denied_state = send_json(
                protocol,
                "main",
                Method::GET,
                &format!("/api/native/threads/{}", visible_thread.as_str()),
                Vec::new(),
            )
            .await;
            assert_eq!(denied_state.status(), StatusCode::OK);
            let denied_dto: NativeControlStateResponse =
                serde_json::from_slice(denied_state.body()).unwrap();
            assert_eq!(
                denied_dto.permissions.accessibility,
                NativeAccessibilityPermissionState::Required
            );
            assert_eq!(denied_dto.control, NativeControlMode::Unavailable);

            // - GET candidates & PUT target return 503 while denied.
            assert_eq!(
                send_json(
                    protocol,
                    "main",
                    Method::GET,
                    "/api/native/target-candidates",
                    Vec::new(),
                )
                .await
                .status(),
                StatusCode::SERVICE_UNAVAILABLE
            );
            assert_eq!(
                send_json(
                    protocol,
                    "main",
                    Method::PUT,
                    &format!("/api/native/threads/{}/target", visible_thread.as_str()),
                    serde_json::to_vec(
                        &json!({ "candidateId": FakeTccNativeComputer::candidate_id() })
                    )
                    .unwrap(),
                )
                .await
                .status(),
                StatusCode::SERVICE_UNAVAILABLE
            );

            // - POST /api/native/os-permission returns 200 (even on non-fresh window) and prompts OS.
            let perm_resp = send_json(
                protocol,
                "stale",
                Method::POST,
                "/api/native/os-permission",
                serde_json::to_vec(&json!({ "permission": "accessibility" })).unwrap(),
            )
            .await;
            assert_eq!(perm_resp.status(), StatusCode::OK);
            assert_eq!(fake.permission_prompts(), 1);
            let perm_dto: NativeOsPermissionsResponse =
                serde_json::from_slice(perm_resp.body()).unwrap();
            assert_eq!(
                perm_dto.permissions.accessibility,
                NativeAccessibilityPermissionState::Granted
            );

            // After permission granted:
            // - Capability reports `ready` + `current_checks_available`.
            let (state, reason) = fx.read_native_capability().await?;
            assert_eq!(state, RuntimeCapabilityState::Ready);
            assert_eq!(reason, RuntimeCapabilityReasonCode::CurrentChecksAvailable);

            // - GET candidates returns 200 with closed DTO.
            let candidates_resp = send_json(
                protocol,
                "main",
                Method::GET,
                "/api/native/target-candidates",
                Vec::new(),
            )
            .await;
            assert_eq!(candidates_resp.status(), StatusCode::OK);
            let candidates_dto: NativeTargetCandidatesResponse =
                serde_json::from_slice(candidates_resp.body()).unwrap();
            assert_eq!(candidates_dto.candidates.len(), 1);
            assert_eq!(
                candidates_dto.candidates[0].candidate_id,
                FakeTccNativeComputer::candidate_id()
            );

            // - Unknown/expired candidateId returns 404 not_visible (never 409).
            let expired_resp = send_json(
                protocol,
                "main",
                Method::PUT,
                &format!("/api/native/threads/{}/target", visible_thread.as_str()),
                serde_json::to_vec(&json!({
                    "candidateId": "nc-fedcba9876543210fedcba9876543210"
                }))
                .unwrap(),
            )
            .await;
            assert_eq!(expired_resp.status(), StatusCode::NOT_FOUND);

            // - Fresh PUT grants target -> 200 with target details.
            let granted_resp = send_json(
                protocol,
                "main",
                Method::PUT,
                &format!("/api/native/threads/{}/target", visible_thread.as_str()),
                serde_json::to_vec(&json!({
                    "candidateId": FakeTccNativeComputer::candidate_id()
                }))
                .unwrap(),
            )
            .await;
            assert_eq!(granted_resp.status(), StatusCode::OK);
            let granted_dto: NativeControlStateResponse =
                serde_json::from_slice(granted_resp.body()).unwrap();
            assert_eq!(granted_dto.control, NativeControlMode::Idle);
            assert_eq!(
                granted_dto
                    .target
                    .as_ref()
                    .map(|target| target.target_id.as_str()),
                Some("nt-textedit-1")
            );

            // - Built-in tool catalog exposes `native_list_targets` when `expose_tools == true`
            //   and executes end-to-end against the real composition root, returning the granted target.
            let active_run = fx.seed_active_run(&visible_thread, "run-held-1").await?;
            let tool_reply = fx
                .prepared()
                .application()
                .execute(
                    fx.prepared().auth_context().clone(),
                    AppCommand::InvokeTool(ToolInvocation {
                        call_id: ToolCallId::new("call-held-1"),
                        run_id: active_run,
                        bot_id: BotId::new("desktop-assistant"),
                        call_seq: 1,
                        tool_name: "native_list_targets".to_owned(),
                        arguments: json!({}),
                    }),
                )
                .await
                .expect("native_list_targets must execute when lock held");
            let AppReply::Tool(tool_result) = tool_reply else {
                panic!("expected AppReply::Tool");
            };
            assert!(
                tool_result.content.contains("nt-textedit-1"),
                "unexpected tool output: {}",
                tool_result.content
            );

            // - Non-fresh DELETE revokes target idempotently -> 200.
            let revoked_resp = send_json(
                protocol,
                "stale",
                Method::DELETE,
                &format!("/api/native/threads/{}/target", visible_thread.as_str()),
                Vec::new(),
            )
            .await;
            assert_eq!(revoked_resp.status(), StatusCode::OK);
            let revoked_dto: NativeControlStateResponse =
                serde_json::from_slice(revoked_resp.body()).unwrap();
            assert_eq!(revoked_dto.target, None);
            Ok(())
        })
        .await;

        let cleanup = fx.finish().await;
        result.expect("tcc denied-to-granted composition-root assertions");
        cleanup.expect("clean shutdown");
    }

    #[test]
    #[ignore = "requires Root-owned pinned PG17 bundle; explicit include-ignored only"]
    fn prepared_local_native_real_lock_held_and_boundary_busy_blocks_second_startup() {
        on_large_stack(
            prepared_local_native_real_lock_held_and_boundary_busy_blocks_second_startup_run,
        );
    }

    async fn prepared_local_native_real_lock_held_and_boundary_busy_blocks_second_startup_run() {
        let bundle = OwnedBundle::materialize().expect("owned pinned PG bundle");
        let lock_dir_1 = unique_temp_dir("pg-live-lock-1");
        let lock_dir_2 = unique_temp_dir("pg-live-lock-2");

        let fx = Box::pin(NativeLocalFixture::start(
            &bundle,
            "native-live",
            DesktopNativeTestConfig::LockDir(lock_dir_1.clone()),
        ))
        .await
        .expect("start live native prepared local runtime");
        let result: Result<(), String> = Box::pin(async {
            assert!(fx.prepared().native_tools_exposed());
            let visible_thread = fx.mint_visible_thread().await?;
            fx.save_allow_policy().await?;

            // Real lock held: capability never reports `native_source_missing` (real `source = Present`).
            let (_state, reason) = fx.read_native_capability().await?;
            assert_ne!(reason, RuntimeCapabilityReasonCode::NativeSourceMissing);
            assert_ne!(reason, RuntimeCapabilityReasonCode::SourceUnproven);

            // Real state route returns 200 with a known accessibility state (`granted` or `required`).
            let state_resp = send_json(
                fx.prepared().protocol(),
                "main",
                Method::GET,
                &format!("/api/native/threads/{}", visible_thread.as_str()),
                Vec::new(),
            )
            .await;
            assert_eq!(state_resp.status(), StatusCode::OK);
            let state_dto: NativeControlStateResponse =
                serde_json::from_slice(state_resp.body()).unwrap();
            assert_ne!(
                state_dto.permissions.accessibility,
                NativeAccessibilityPermissionState::Unknown
            );

            // Second startup with a distinct uncontended lock dir acquires its file lock and fails
            // on the process-wide `AccessibilityBoundary::acquire()` with `Application`.
            let second_root = OwnedRoot::new("native-live-second")?;
            let second_assets_root = OwnedRoot::new("native-live-second-assets")?;
            let second_assets = second_assets_root.0.join("assets");
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&second_assets)
                .map_err(|e| e.to_string())?;
            fs::write(
                second_assets.join("index.html"),
                "<!doctype html><html lang=\"en\"><head><script type=\"module\" src=\"/openmybot-bootstrap.mjs\"></script></head><body></body></html>",
            )
            .map_err(|e| e.to_string())?;
            fs::write(second_assets.join("openmybot-bootstrap.mjs"), "export {};")
                .map_err(|e| e.to_string())?;
            let second_config = build_runtime_config(
                &bundle,
                &second_assets,
                DesktopNativeTestConfig::LockDir(lock_dir_2.clone()),
            )?;
            let second_err = Box::pin(prepare_desktop_local_runtime(
                CurrentOsUserAppDataRoot::from_current_os_user_app_data(&second_root.0)
                    .map_err(|e| e.to_string())?,
                second_config,
            ))
            .await
            .err();
            assert!(matches!(
                second_err,
                Some(DesktopLocalRuntimeError::Application)
            ));
            Ok(())
        })
        .await;

        let cleanup = fx.finish().await;
        let _ = fs::remove_dir_all(&lock_dir_1);
        let _ = fs::remove_dir_all(&lock_dir_2);
        result.expect("live lock-held and boundary-busy composition-root assertions");
        cleanup.expect("clean shutdown");
    }
}
