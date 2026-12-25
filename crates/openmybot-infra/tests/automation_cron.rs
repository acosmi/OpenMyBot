//! Isolated PostgreSQL acceptance tests for Server cron scheduling (V7-IMPL-055; spec revision R485).
#![cfg(feature = "server-runtime")]

#[path = "support/delegated_assembly_fixture.rs"]
pub mod assembly_fixture;
mod harness;

use openmybot_application::{
    RunFailureCode, RunTerminal,
    automation::{AutomationDefinitions, AutomationDispatchQueue, AutomationDispatcher},
};
use openmybot_contracts::{
    automation::*,
    command::{AppCommand, AppReply},
    error::AppError,
};
use serde_json::{Value, json};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use time::{
    Date, Duration, Month, OffsetDateTime, UtcOffset, Weekday,
    format_description::well_known::Rfc3339,
};

fn id(raw: &str) -> AutomationId {
    raw.to_owned().try_into().unwrap()
}

fn revision(raw: i64) -> AutomationRevision {
    raw.try_into().unwrap()
}

fn cron_config(expression: &str, timezone: &str, catch_up_latest: bool) -> AutomationConfigV1 {
    serde_json::from_value(json!({
        "schemaVersion": 1,
        "title": "Cron automation",
        "botId": "delegated-bot",
        "promptTemplate": "Run scheduled check.",
        "trigger": {
            "kind": "cron",
            "expression": expression,
            "timezone": timezone,
            "catchUpLatest": catch_up_latest
        },
        "modelPolicy": "bot_current",
        "permissionCeiling": { "toolIds": [], "dataScopes": [] },
        "budget": [{ "metric": "sampling_calls", "totalLimit": "20" }],
        "runDeadlineSeconds": 60
    }))
    .unwrap()
}

fn manual_config() -> AutomationConfigV1 {
    serde_json::from_value(json!({
        "schemaVersion": 1,
        "title": "Manual automation",
        "botId": "delegated-bot",
        "promptTemplate": "Run manual check.",
        "trigger": { "kind": "manual" },
        "modelPolicy": "bot_current",
        "permissionCeiling": { "toolIds": [], "dataScopes": [] },
        "budget": [{ "metric": "sampling_calls", "totalLimit": "20" }],
        "runDeadlineSeconds": 60
    }))
    .unwrap()
}

async fn install_budgets(f: &assembly_fixture::Fixture, limit: &str) {
    let wire: AutomationBudgetsFile = serde_json::from_value(json!({
        "schemaVersion": 1,
        "revision": 1,
        "workspaces": [{
            "deploymentId": f.auth.deployment(),
            "tenantId": f.auth.tenant(),
            "budget": [{ "metric": "sampling_calls", "totalLimit": limit }]
        }],
        "owners": [{
            "deploymentId": f.auth.deployment(),
            "tenantId": f.auth.tenant(),
            "ownerId": f.auth.actor(),
            "budget": [{ "metric": "sampling_calls", "totalLimit": limit }]
        }]
    }))
    .unwrap();
    let budgets = openmybot_domain::automation::AutomationBudgets::try_from(wire).unwrap();
    f.assembly
        .automations
        .as_ref()
        .unwrap()
        .install_budgets(Some(&budgets))
        .await
        .unwrap();
}

async fn create_with(
    f: &assembly_fixture::Fixture,
    name: &str,
    config: AutomationConfigV1,
) -> AutomationDefinition {
    match f
        .assembly
        .application
        .execute(
            f.auth.clone(),
            AppCommand::CreateAutomationDefinition(CreateAutomationDefinition {
                automation_id: id(name),
                config,
            }),
        )
        .await
        .unwrap()
    {
        AppReply::AutomationDefinitionCreated(definition) => definition,
        other => panic!("unexpected creation reply: {other:?}"),
    }
}

async fn enable(f: &assembly_fixture::Fixture, name: &str, expected: i64) -> AutomationDefinition {
    match f
        .assembly
        .application
        .execute(
            f.auth.clone(),
            AppCommand::UpdateAutomationDefinition {
                automation_id: id(name),
                input: UpdateAutomationDefinition::Enable {
                    expected_revision: revision(expected),
                    grant_consent: AutomationGrantConsent {
                        validity: AutomationGrantValidity::UntilRevoked {},
                    },
                },
            },
        )
        .await
        .unwrap()
    {
        AppReply::AutomationDefinition(definition) => definition,
        other => panic!("unexpected enable reply: {other:?}"),
    }
}

async fn stable_minute_utc(f: &assembly_fixture::Fixture) -> OffsetDateTime {
    let mut now = pg_now(f).await;
    if now.second() >= 53 {
        let wait = u64::from(61 - now.second());
        tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
        now = pg_now(f).await;
    }
    truncate_minute_utc(now)
}

async fn pg_now(f: &assembly_fixture::Fixture) -> OffsetDateTime {
    let client = f.pool.get().await.unwrap();
    client
        .query_one("SELECT statement_timestamp()", &[])
        .await
        .unwrap()
        .get(0)
}

async fn set_cursor(f: &assembly_fixture::Fixture, name: &str, at: OffsetDateTime) {
    let client = f.pool.get().await.unwrap();
    client
        .execute(
            "UPDATE openbot_internal.automation_cron_progress
             SET last_observed_pg_at=$2,last_processed_slot=$2
             WHERE automation_id=$1",
            &[&name, &at],
        )
        .await
        .unwrap();
}

#[derive(Debug, PartialEq, Eq)]
struct ProgressRow {
    timezone_id: String,
    tzdb_version: String,
    last_observed_pg_at: Option<OffsetDateTime>,
    last_processed_slot: Option<OffsetDateTime>,
    skipped_first: Option<OffsetDateTime>,
    skipped_last: Option<OffsetDateTime>,
    skipped_count: i64,
    skip_reasons: Value,
    skipped_total: i64,
    unavailable_reason: Option<String>,
}

async fn read_progress(f: &assembly_fixture::Fixture, name: &str) -> Option<ProgressRow> {
    let client = f.pool.get().await.unwrap();
    let row = client
        .query_opt(
            "SELECT timezone_id,tzdb_version,last_observed_pg_at,last_processed_slot,
                    skipped_first,skipped_last,skipped_count,skip_reasons,skipped_total,
                    unavailable_reason
             FROM openbot_internal.automation_cron_progress
             WHERE automation_id=$1",
            &[&name],
        )
        .await
        .unwrap()?;
    Some(ProgressRow {
        timezone_id: row.get("timezone_id"),
        tzdb_version: row.get("tzdb_version"),
        last_observed_pg_at: row.get("last_observed_pg_at"),
        last_processed_slot: row.get("last_processed_slot"),
        skipped_first: row.get("skipped_first"),
        skipped_last: row.get("skipped_last"),
        skipped_count: row.get("skipped_count"),
        skip_reasons: row.get("skip_reasons"),
        skipped_total: row.get("skipped_total"),
        unavailable_reason: row.get("unavailable_reason"),
    })
}

fn truncate_minute_utc(at: OffsetDateTime) -> OffsetDateTime {
    let utc = at.to_offset(UtcOffset::UTC);
    let secs = utc.unix_timestamp();
    OffsetDateTime::from_unix_timestamp(secs - secs.rem_euclid(60)).unwrap()
}

fn dispatcher(f: &assembly_fixture::Fixture) -> AutomationDispatcher {
    AutomationDispatcher::new(
        f.assembly.automations.as_ref().unwrap().clone(),
        f.assembly.delegated_entry.as_ref().unwrap().clone(),
    )
}

async fn claim_run(f: &assembly_fixture::Fixture) -> openmybot_application::RunExecutionLease {
    let runtime = &f.assembly.run_runtime;
    let dispatch = runtime
        .claim_dispatch()
        .await
        .unwrap()
        .expect("expected dispatch outbox row");
    runtime.acknowledge_dispatch(&dispatch).await.unwrap()
}

fn nth_sunday_of_month(year: i32, month: Month, nth: u8) -> u8 {
    let start = (nth - 1) * 7 + 1;
    (start..start + 7)
        .find(|&day| {
            Date::from_calendar_date(year, month, day)
                .unwrap()
                .weekday()
                == Weekday::Sunday
        })
        .unwrap()
}

fn last_sunday_of_month(year: i32, month: Month) -> u8 {
    (25..=31)
        .rev()
        .find(|&day| {
            Date::from_calendar_date(year, month, day)
                .unwrap()
                .weekday()
                == Weekday::Sunday
        })
        .unwrap()
}

fn utc_dt(year: i32, month: Month, day: u8, hour: u8, minute: u8) -> OffsetDateTime {
    Date::from_calendar_date(year, month, day)
        .unwrap()
        .with_hms(hour, minute, 0)
        .unwrap()
        .assume_utc()
}

/// Downtime misfire behavior: default no-catch-up, catchUpLatest within 5m, catchUpLatest beyond 5m,
/// and subsequent on-time firing preserves the last merged skip interval.
#[tokio::test]
#[ignore = "requires explicitly owned PostgreSQL 17; selected include-ignored only"]
async fn downtime_misfire_default_skip_and_five_minute_catch_up_window() {
    let admin = harness::admin_config("cron_misfire");
    harness::with_temp_database(&admin, "cron_misfire", |database| async move {
        let f = assembly_fixture::Fixture::with_options(
            &database,
            assembly_fixture::Options {
                automation: true,
                ..Default::default()
            },
        )
        .await?;
        install_budgets(&f, "20").await;

        let current_min = stable_minute_utc(&f).await;

        // Case A: catchUpLatest=false, 4 missed hourly slots (latest is 10m ago -> offline).
        let slot_a4 = current_min - Duration::minutes(10);
        let slot_a1 = slot_a4 - Duration::hours(3);
        let expr_a = format!("{} * * * *", slot_a4.minute());
        create_with(&f, "cron-default-skip", cron_config(&expr_a, "Etc/UTC", false)).await;
        let enabled_a = enable(&f, "cron-default-skip", 1).await;
        assert_eq!(
            enabled_a.timezone.as_ref().map(|t| t.timezone_id.as_str()),
            Some("Etc/UTC")
        );
        set_cursor(&f, "cron-default-skip", slot_a1 - Duration::minutes(1)).await;

        // Case B: catchUpLatest=true, 4 missed hourly slots, latest is 2m ago (within 5m window).
        let slot_b4 = current_min - Duration::minutes(2);
        let slot_b3 = slot_b4 - Duration::hours(1);
        let slot_b1 = slot_b4 - Duration::hours(3);
        let expr_b = format!("{} * * * *", slot_b4.minute());
        create_with(&f, "cron-catchup-in", cron_config(&expr_b, "Etc/UTC", true)).await;
        enable(&f, "cron-catchup-in", 1).await;
        set_cursor(&f, "cron-catchup-in", slot_b1 - Duration::minutes(1)).await;

        // Case C: catchUpLatest=true, 4 missed hourly slots, latest is 12m ago (beyond 5m window).
        let slot_c4 = current_min - Duration::minutes(12);
        let slot_c1 = slot_c4 - Duration::hours(3);
        let expr_c = format!("{} * * * *", slot_c4.minute());
        create_with(&f, "cron-catchup-out", cron_config(&expr_c, "Etc/UTC", true)).await;
        enable(&f, "cron-catchup-out", 1).await;
        set_cursor(&f, "cron-catchup-out", slot_c1 - Duration::minutes(1)).await;

        let started = dispatcher(&f).scan().await.unwrap();
        assert_eq!(
            started, 1,
            "only the catchUpLatest-within-window latest slot should start a Run"
        );

        // Verify Case A: 0 occurrences, 4 offline skips, audit written.
        {
            let client = f.pool.get().await.unwrap();
            let occ_a: i64 = client
                .query_one(
                    "SELECT count(*) FROM openbot_internal.automation_occurrences WHERE automation_id='cron-default-skip'",
                    &[],
                )
                .await
                .unwrap()
                .get(0);
            assert_eq!(occ_a, 0);
            let audit_skip_a: i64 = client
                .query_one(
                    "SELECT count(*) FROM public.audit_events
                     WHERE target_id='cron-default-skip'
                       AND payload::text LIKE '%automation_cron_skipped%'",
                    &[],
                )
                .await
                .unwrap()
                .get(0);
            assert_eq!(audit_skip_a, 1);
        }
        let prog_a = read_progress(&f, "cron-default-skip").await.unwrap();
        assert_eq!(prog_a.skipped_first, Some(slot_a1));
        assert_eq!(prog_a.skipped_last, Some(slot_a4));
        assert_eq!(prog_a.skipped_count, 4);
        assert_eq!(prog_a.skip_reasons, json!({"offline": 4}));
        assert_eq!(prog_a.skipped_total, 4);
        assert_eq!(prog_a.last_processed_slot, Some(slot_a4));

        // Verify Case B: 1 occurrence at slot_b4 with run_created, 3 offline skips [slot_b1..slot_b3].
        let receipt_id_b: String = {
            let client = f.pool.get().await.unwrap();
            let occ_b = client
                .query(
                    "SELECT occurrence_id,state,planned_at,intent_snapshot,run_id
                     FROM openbot_internal.automation_occurrences
                     WHERE automation_id='cron-catchup-in'",
                    &[],
                )
                .await
                .unwrap();
            assert_eq!(occ_b.len(), 1);
            assert_eq!(occ_b[0].get::<_, String>("state"), "run_created");
            assert_eq!(occ_b[0].get::<_, OffsetDateTime>("planned_at"), slot_b4);
            let intent_b: Value = occ_b[0].get("intent_snapshot");
            let planned_rfc3339 = slot_b4.to_offset(UtcOffset::UTC).format(&Rfc3339).unwrap();
            assert_eq!(
                intent_b,
                json!({
                    "schemaVersion": 1,
                    "kind": "cron",
                    "plannedAt": planned_rfc3339,
                    "definitionRevision": 2,
                    "tzdbVersion": jiff_tzdb::VERSION.unwrap(),
                })
            );
            occ_b[0].get("occurrence_id")
        };
        let prog_b = read_progress(&f, "cron-catchup-in").await.unwrap();
        assert_eq!(prog_b.skipped_first, Some(slot_b1));
        assert_eq!(prog_b.skipped_last, Some(slot_b3));
        assert_eq!(prog_b.skipped_count, 3);
        assert_eq!(prog_b.skip_reasons, json!({"offline": 3}));
        assert_eq!(prog_b.skipped_total, 3);
        assert_eq!(prog_b.last_processed_slot, Some(slot_b4));

        // Product receipt readback confirms Cron source projection.
        let receipt_b = f
            .assembly
            .automations
            .as_ref()
            .unwrap()
            .receipt(&f.auth, receipt_id_b.try_into().unwrap())
            .await
            .unwrap();
        assert_eq!(
            receipt_b.source,
            AutomationReceiptSource::Cron {
                planned_at: slot_b4
            }
        );
        assert_eq!(receipt_b.status, AutomationDeliveryStatus::Accepted);
        assert_eq!(
            receipt_b.occurrence.as_ref().unwrap().state,
            AutomationOccurrenceState::RunCreated
        );

        // Verify Case C: 0 occurrences, 4 offline skips.
        {
            let client = f.pool.get().await.unwrap();
            let occ_c: i64 = client
                .query_one(
                    "SELECT count(*) FROM openbot_internal.automation_occurrences WHERE automation_id='cron-catchup-out'",
                    &[],
                )
                .await
                .unwrap()
                .get(0);
            assert_eq!(occ_c, 0);
        }
        let prog_c = read_progress(&f, "cron-catchup-out").await.unwrap();
        assert_eq!(prog_c.skipped_first, Some(slot_c1));
        assert_eq!(prog_c.skipped_last, Some(slot_c4));
        assert_eq!(prog_c.skipped_count, 4);
        assert_eq!(prog_c.skip_reasons, json!({"offline": 4}));
        assert_eq!(prog_c.skipped_total, 4);

        // Subsequent on-time firing on Case B must preserve the last merged skip interval.
        let lease_b = claim_run(&f).await;
        f.assembly
            .run_runtime
            .finish_run(
                &lease_b,
                lease_b.next_event_sequence(),
                RunTerminal::Completed,
            )
            .await
            .unwrap();
        // Reconfigure Case B cursor to just before the current minute on a minutely clone to prove
        // an on-time trigger does not erase skipped_first/skipped_last/skipped_count.
        {
            let client = f.pool.get().await.unwrap();
            client
                .execute(
                    "UPDATE openbot_internal.automation_definition_revisions
                     SET config_snapshot = jsonb_set(config_snapshot, '{trigger,expression}', '\"* * * * *\"')
                     WHERE automation_id='cron-catchup-in' AND revision=2",
                    &[],
                )
                .await
                .unwrap();
        }
        let on_time_slot = stable_minute_utc(&f).await;
        set_cursor(&f, "cron-catchup-in", on_time_slot - Duration::seconds(5)).await;
        assert_eq!(dispatcher(&f).scan().await.unwrap(), 1);
        let prog_b_after = read_progress(&f, "cron-catchup-in").await.unwrap();
        assert_eq!(prog_b_after.skipped_first, Some(slot_b1));
        assert_eq!(prog_b_after.skipped_last, Some(slot_b3));
        assert_eq!(prog_b_after.skipped_count, 3);
        assert_eq!(prog_b_after.skip_reasons, json!({"offline": 3}));
        assert_eq!(prog_b_after.skipped_total, 3);
        assert_eq!(prog_b_after.last_processed_slot, Some(on_time_slot));

        f.assembly.shutdown().await;
        f.pool.close();
        Ok(())
    })
    .await;
}

/// DST spring gap and autumn fold against real PostgreSQL with zero duplicate slots or skips.
#[tokio::test]
#[ignore = "requires explicitly owned PostgreSQL 17; selected include-ignored only"]
async fn dst_spring_gap_and_autumn_fold_in_real_postgres() {
    let admin = harness::admin_config("cron_dst");
    harness::with_temp_database(&admin, "cron_dst", |database| async move {
        let f = assembly_fixture::Fixture::with_options(
            &database,
            assembly_fixture::Options {
                automation: true,
                ..Default::default()
            },
        )
        .await?;
        install_budgets(&f, "20").await;

        let now = pg_now(&f).await.to_offset(UtcOffset::UTC);
        let year = now.year();

        // Pick the most recent completed DST spring-forward transition whose next matching
        // month/day is strictly after `now`, using complementary US/UK transitions so this test
        // holds on every day of every year.
        let ny_mar_day = nth_sunday_of_month(year, Month::March, 2);
        let (spring_zone, spring_expr, spring_anchor) =
            if now >= utc_dt(year, Month::March, ny_mar_day, 8, 0) {
                (
                    "America/New_York",
                    format!("30 2 {ny_mar_day} 3 *"),
                    utc_dt(year, Month::March, ny_mar_day, 5, 0),
                )
            } else {
                let uk_mar_day = last_sunday_of_month(year - 1, Month::March);
                (
                    "Europe/London",
                    format!("30 1 {uk_mar_day} 3 *"),
                    utc_dt(year - 1, Month::March, uk_mar_day, 0, 0),
                )
            };

        create_with(
            &f,
            "cron-dst-spring",
            cron_config(&spring_expr, spring_zone, false),
        )
        .await;
        enable(&f, "cron-dst-spring", 1).await;
        set_cursor(&f, "cron-dst-spring", spring_anchor).await;

        // Similarly pick the most recent completed DST autumn-fold transition whose next matching
        // month/day is strictly after `now`.
        let uk_oct_day = last_sunday_of_month(year, Month::October);
        let (autumn_zone, autumn_expr, autumn_anchor, first_fold_utc) =
            if now >= utc_dt(year, Month::October, uk_oct_day, 3, 0) {
                (
                    "Europe/London",
                    format!("30 1 {uk_oct_day} 10 *"),
                    utc_dt(year, Month::October, uk_oct_day, 0, 0),
                    utc_dt(year, Month::October, uk_oct_day, 0, 30),
                )
            } else {
                let ny_nov_day = nth_sunday_of_month(year - 1, Month::November, 1);
                (
                    "America/New_York",
                    format!("30 1 {ny_nov_day} 11 *"),
                    utc_dt(year - 1, Month::November, ny_nov_day, 5, 0),
                    utc_dt(year - 1, Month::November, ny_nov_day, 5, 30),
                )
            };

        create_with(
            &f,
            "cron-dst-autumn",
            cron_config(&autumn_expr, autumn_zone, false),
        )
        .await;
        enable(&f, "cron-dst-autumn", 1).await;
        set_cursor(&f, "cron-dst-autumn", autumn_anchor).await;

        assert_eq!(dispatcher(&f).scan().await.unwrap(), 0);

        let spring = read_progress(&f, "cron-dst-spring").await.unwrap();
        assert_eq!(spring.skipped_count, 0);
        assert_eq!(spring.skipped_total, 0);
        assert_eq!(spring.skipped_first, None);
        assert_eq!(spring.skipped_last, None);

        let autumn = read_progress(&f, "cron-dst-autumn").await.unwrap();
        assert_eq!(
            autumn.skipped_count, 1,
            "repeated hour must yield only its earlier UTC slot"
        );
        assert_eq!(autumn.skipped_total, 1);
        assert_eq!(autumn.skipped_first, Some(first_fold_utc));
        assert_eq!(autumn.skipped_last, Some(first_fold_utc));
        assert_eq!(autumn.last_processed_slot, Some(first_fold_utc));

        // Scanning again starting right after the first repeated minute (before the second)
        // must produce zero occurrences and zero additional skips.
        set_cursor(&f, "cron-dst-autumn", first_fold_utc).await;
        assert_eq!(dispatcher(&f).scan().await.unwrap(), 0);
        let autumn_second = read_progress(&f, "cron-dst-autumn").await.unwrap();
        assert_eq!(autumn_second.skipped_total, 1);
        {
            let client = f.pool.get().await.unwrap();
            let occ_count: i64 = client
                .query_one(
                    "SELECT count(*) FROM openbot_internal.automation_occurrences",
                    &[],
                )
                .await
                .unwrap()
                .get(0);
            assert_eq!(occ_count, 0);
        }

        f.assembly.shutdown().await;
        f.pool.close();
        Ok(())
    })
    .await;
}

/// Budget exhaustion: cron acceptance creates an occurrence, while exhausted or missing sampling_calls
/// blocks Run creation in the second short transaction with zero Runs and zero provider starts.
#[tokio::test]
#[ignore = "requires explicitly owned PostgreSQL 17; selected include-ignored only"]
async fn cron_budget_exhaustion_and_missing_sampling_rule_block_with_zero_runs() {
    let admin = harness::admin_config("cron_budget");
    harness::with_temp_database(&admin, "cron_budget", |database| async move {
        let f = assembly_fixture::Fixture::with_options(
            &database,
            assembly_fixture::Options {
                automation: true,
                ..Default::default()
            },
        )
        .await?;
        // Owner/workspace limit = 0 sampling_calls (explicit finite zero quota).
        install_budgets(&f, "0").await;

        create_with(&f, "cron-budget-zero", cron_config("* * * * *", "Etc/UTC", false)).await;
        enable(&f, "cron-budget-zero", 1).await;
        let slot1 = stable_minute_utc(&f).await;
        set_cursor(&f, "cron-budget-zero", slot1 - Duration::seconds(5)).await;

        let started = dispatcher(&f).scan().await.unwrap();
        assert_eq!(started, 0);

        let occ_id: String = {
            let client = f.pool.get().await.unwrap();
            let runs: i64 = client
                .query_one("SELECT count(*) FROM public.runs", &[])
                .await
                .unwrap()
                .get(0);
            assert_eq!(runs, 0);
            let occ = client
                .query_one(
                    "SELECT occurrence_id,state,reason_code,run_id FROM openbot_internal.automation_occurrences
                     WHERE automation_id='cron-budget-zero'",
                    &[],
                )
                .await
                .unwrap();
            assert_eq!(occ.get::<_, String>("state"), "blocked_budget");
            assert_eq!(
                occ.get::<_, Option<String>>("reason_code").as_deref(),
                Some("automation_budget_exceeded")
            );
            assert_eq!(occ.get::<_, Option<String>>("run_id"), None);
            occ.get("occurrence_id")
        };

        // Product readback matches DB state.
        let receipt = f
            .assembly
            .automations
            .as_ref()
            .unwrap()
            .receipt(&f.auth, occ_id.try_into().unwrap())
            .await
            .unwrap();
        assert_eq!(
            receipt.occurrence.as_ref().unwrap().state,
            AutomationOccurrenceState::BlockedBudget
        );
        assert_eq!(
            receipt.occurrence.as_ref().unwrap().reason_code,
            Some(AutomationOccurrenceReason::BudgetExceeded)
        );
        assert_eq!(receipt.occurrence.as_ref().unwrap().run_id, None);

        // Also test a layer whose persisted current policy lacks a sampling_calls rule (FIX-054-2).
        {
            let client = f.pool.get().await.unwrap();
            assert_eq!(
                client
                    .execute(
                        "WITH old AS (
                             UPDATE openbot_internal.automation_budget_policies
                             SET current=false
                             WHERE scope_kind='workspace' AND current AND metric='sampling_calls'
                             RETURNING *
                         )
                         INSERT INTO openbot_internal.automation_budget_policies(
                             deployment_id,tenant_id,scope_kind,scope_id,revision,metric,
                             window_origin,window_seconds,window_limit,total_limit,current
                         )
                         SELECT deployment_id,tenant_id,scope_kind,scope_id,revision,'tool_calls',
                                window_origin,window_seconds,window_limit,total_limit,true
                         FROM old",
                        &[],
                    )
                    .await
                    .unwrap(),
                1
            );
            // Reset occurrence to pending and re-scan: missing sampling_calls layer must still block.
            client
                .execute(
                    "UPDATE openbot_internal.automation_occurrences SET state='pending',reason_code=NULL
                     WHERE automation_id='cron-budget-zero'",
                    &[],
                )
                .await
                .unwrap();
        }
        assert_eq!(dispatcher(&f).scan().await.unwrap(), 0);
        {
            let client = f.pool.get().await.unwrap();
            let blocked_state: (String, Option<String>) = client
                .query_one(
                    "SELECT state,reason_code FROM openbot_internal.automation_occurrences
                     WHERE automation_id='cron-budget-zero'",
                    &[],
                )
                .await
                .map(|r| (r.get(0), r.get(1)))
                .unwrap();
            assert_eq!(
                blocked_state,
                (
                    "blocked_budget".to_owned(),
                    Some("automation_budget_exceeded".to_owned())
                )
            );
            assert_eq!(
                client
                    .query_one("SELECT count(*) FROM public.runs", &[])
                    .await
                    .unwrap()
                    .get::<_, i64>(0),
                0
            );
        }

        f.assembly.shutdown().await;
        f.pool.close();
        Ok(())
    })
    .await;
}

/// E1: two concurrent workers race on the same due slot -> at most one occurrence and one Run;
/// failed/cancelled Runs never retry the same slot; clock rollback does not regress cursors;
/// lost PG NOTIFY recovers via polling alone.
#[tokio::test]
#[ignore = "requires explicitly owned PostgreSQL 17; selected include-ignored only"]
async fn two_workers_unique_slot_no_retry_after_terminal_and_clock_rollback() {
    let admin = harness::admin_config("cron_race_rollback");
    harness::with_temp_database(&admin, "cron_race_rollback", |database| async move {
        let f = assembly_fixture::Fixture::with_options(
            &database,
            assembly_fixture::Options {
                automation: true,
                ..Default::default()
            },
        )
        .await?;
        install_budgets(&f, "20").await;

        create_with(&f, "cron-race", cron_config("* * * * *", "Etc/UTC", false)).await;
        enable(&f, "cron-race", 1).await;
        let due_slot = stable_minute_utc(&f).await;
        set_cursor(&f, "cron-race", due_slot - Duration::seconds(5)).await;

        // Race two independent dispatchers concurrently with no LISTEN consumer (lost notify recovery).
        let d1 = dispatcher(&f);
        let d2 = dispatcher(&f);
        let started_total = Arc::new(AtomicUsize::new(0));
        let (r1, r2) = tokio::join!(d1.scan(), d2.scan());
        started_total.fetch_add(r1.unwrap(), Ordering::SeqCst);
        started_total.fetch_add(r2.unwrap(), Ordering::SeqCst);
        assert!(started_total.load(Ordering::SeqCst) >= 1);

        {
            let client = f.pool.get().await.unwrap();
            let occ_count: i64 = client
                .query_one(
                    "SELECT count(*) FROM openbot_internal.automation_occurrences WHERE automation_id='cron-race'",
                    &[],
                )
                .await
                .unwrap()
                .get(0);
            let run_count: i64 = client
                .query_one("SELECT count(*) FROM public.runs", &[])
                .await
                .unwrap()
                .get(0);
            assert_eq!(occ_count, 1, "same slot must yield exactly one occurrence");
            assert_eq!(run_count, 1, "same slot must yield exactly one Run");
        }

        // Fail the Run and scan again: failed slot must never be retried.
        let lease = claim_run(&f).await;
        f.assembly
            .run_runtime
            .finish_run(
                &lease,
                lease.next_event_sequence(),
                RunTerminal::Failed(RunFailureCode::ProviderUnavailable),
            )
            .await
            .unwrap();
        assert_eq!(dispatcher(&f).scan().await.unwrap(), 0);
        {
            let client = f.pool.get().await.unwrap();
            assert_eq!(
                client
                    .query_one("SELECT count(*) FROM public.runs", &[])
                    .await
                    .unwrap()
                    .get::<_, i64>(0),
                1
            );
        }

        // Simulate PG clock rollback (persisted cursor is 10 minutes ahead of current PG time).
        let future_cursor = truncate_minute_utc(pg_now(&f).await) + Duration::minutes(10);
        set_cursor(&f, "cron-race", future_cursor).await;
        assert_eq!(dispatcher(&f).scan().await.unwrap(), 0);
        let after_rollback = read_progress(&f, "cron-race").await.unwrap();
        assert_eq!(
            after_rollback.last_processed_slot,
            Some(future_cursor),
            "clock rollback must never move last_processed_slot backwards"
        );
        assert_eq!(
            after_rollback.last_observed_pg_at,
            Some(future_cursor),
            "clock rollback must never move last_observed_pg_at backwards"
        );
        assert_eq!(after_rollback.skipped_total, 0);
        {
            let client = f.pool.get().await.unwrap();
            assert_eq!(
                client
                    .query_one(
                        "SELECT count(*) FROM openbot_internal.automation_occurrences WHERE automation_id='cron-race'",
                        &[],
                    )
                    .await
                    .unwrap()
                    .get::<_, i64>(0),
                1
            );
        }

        f.assembly.shutdown().await;
        f.pool.close();
        Ok(())
    })
    .await;
}

/// E3: busy, reconciliation_required, workspace/definition capacity skips, restored auth_generation
/// keeps pending authority_unavailable until re-grant, pause/re-enable skips pause window,
/// replace Cron->Manual removes timezone snapshot, tzdb upgrade refreshes snapshot without
/// bumping revision, and missing runtime timezone marks timezone_unavailable until replaced.
#[tokio::test]
#[ignore = "requires explicitly owned PostgreSQL 17; selected include-ignored only"]
async fn cron_busy_rr_capacity_restore_lifecycle_and_tzdb_transitions() {
    let admin = harness::admin_config("cron_lifecycle");
    harness::with_temp_database(&admin, "cron_lifecycle", |database| async move {
        let f = assembly_fixture::Fixture::with_options(
            &database,
            assembly_fixture::Options {
                automation: true,
                ..Default::default()
            },
        )
        .await?;
        install_budgets(&f, "50").await;

        // 1. Busy and reconciliation_required skips.
        create_with(&f, "cron-busy", cron_config("* * * * *", "Etc/UTC", false)).await;
        enable(&f, "cron-busy", 1).await;
        let slot1 = stable_minute_utc(&f).await;
        set_cursor(&f, "cron-busy", slot1 - Duration::seconds(5)).await;
        assert_eq!(dispatcher(&f).scan().await.unwrap(), 1);
        let active_lease = claim_run(&f).await;

        // Next due slot while active_lease is running -> skipped with reason "busy".
        // Move existing occurrence's planned_at back so unique constraint isn't what stops it,
        // and refresh the stable minute before each scan so slow I/O cannot cross a minute boundary.
        {
            let client = f.pool.get().await.unwrap();
            client
                .execute(
                    "UPDATE openbot_internal.automation_occurrences
                     SET planned_at = planned_at - interval '1 hour'
                     WHERE automation_id='cron-busy'",
                    &[],
                )
                .await
                .unwrap();
        }
        let slot_busy = stable_minute_utc(&f).await;
        set_cursor(&f, "cron-busy", slot_busy - Duration::seconds(5)).await;
        assert_eq!(dispatcher(&f).scan().await.unwrap(), 0);
        let prog_busy = read_progress(&f, "cron-busy").await.unwrap();
        assert_eq!(prog_busy.skipped_count, 1);
        assert_eq!(prog_busy.skip_reasons, json!({"busy": 1}));
        assert_eq!(prog_busy.skipped_total, 1);

        // Move active Run to reconciliation_required -> next due slot skipped with "reconciliation_required".
        f.assembly
            .run_runtime
            .finish_run(
                &active_lease,
                active_lease.next_event_sequence(),
                RunTerminal::ReconciliationRequired(RunFailureCode::ProviderCommitUnknown),
            )
            .await
            .unwrap();
        let slot_rr = stable_minute_utc(&f).await;
        set_cursor(&f, "cron-busy", slot_rr - Duration::seconds(5)).await;
        assert_eq!(dispatcher(&f).scan().await.unwrap(), 0);
        let prog_rr = read_progress(&f, "cron-busy").await.unwrap();
        assert_eq!(prog_rr.skipped_count, 1);
        assert_eq!(prog_rr.skip_reasons, json!({"reconciliation_required": 1}));
        assert_eq!(prog_rr.skipped_total, 2);

        // 2. Workspace active_count >= 4 capacity skip.
        create_with(&f, "cron-cap", cron_config("* * * * *", "Etc/UTC", false)).await;
        enable(&f, "cron-cap", 1).await;
        {
            let client = f.pool.get().await.unwrap();
            client
                .execute(
                    "UPDATE openbot_internal.automation_workspace_capacity SET active_count=4",
                    &[],
                )
                .await
                .unwrap();
        }
        let slot_cap = stable_minute_utc(&f).await;
        set_cursor(&f, "cron-cap", slot_cap - Duration::seconds(5)).await;
        assert_eq!(dispatcher(&f).scan().await.unwrap(), 0);
        let prog_cap = read_progress(&f, "cron-cap").await.unwrap();
        assert_eq!(prog_cap.skipped_count, 1);
        assert_eq!(prog_cap.skip_reasons, json!({"capacity": 1}));
        assert_eq!(prog_cap.skipped_total, 1);
        {
            let client = f.pool.get().await.unwrap();
            let occ_cap: i64 = client
                .query_one(
                    "SELECT count(*) FROM openbot_internal.automation_occurrences WHERE automation_id='cron-cap'",
                    &[],
                )
                .await
                .unwrap()
                .get(0);
            assert_eq!(occ_cap, 0);
            // Also verify definition pending_count >= 100 triggers capacity skip.
            client
                .execute(
                    "UPDATE openbot_internal.automation_workspace_capacity SET active_count=1",
                    &[],
                )
                .await
                .unwrap();
            client
                .execute(
                    "UPDATE openbot_internal.automation_definitions SET pending_count=100 WHERE automation_id='cron-cap'",
                    &[],
                )
                .await
                .unwrap();
        }
        let slot_cap2 = stable_minute_utc(&f).await;
        set_cursor(&f, "cron-cap", slot_cap2 - Duration::seconds(5)).await;
        assert_eq!(dispatcher(&f).scan().await.unwrap(), 0);
        let prog_cap2 = read_progress(&f, "cron-cap").await.unwrap();
        assert_eq!(prog_cap2.skipped_count, 1);
        assert_eq!(prog_cap2.skip_reasons, json!({"capacity": 1}));
        assert_eq!(prog_cap2.skipped_total, 2);
        {
            let client = f.pool.get().await.unwrap();
            client
                .execute(
                    "UPDATE openbot_internal.automation_definitions SET pending_count=0 WHERE automation_id='cron-cap'",
                    &[],
                )
                .await
                .unwrap();
        }
        // Pause cron-cap so it stays idle during step 3 and is ready for Pause -> Enable testing in step 4.
        f.assembly
            .application
            .execute(
                f.auth.clone(),
                AppCommand::UpdateAutomationDefinition {
                    automation_id: id("cron-cap"),
                    input: UpdateAutomationDefinition::Pause {
                        expected_revision: revision(2),
                    },
                },
            )
            .await
            .unwrap();

        // 3. Restored auth_generation keeps cron occurrence pending with authority_unavailable (0 Run),
        //    and re-grant supersedes it without recreating the same slot.
        create_with(&f, "cron-auth", cron_config("* * * * *", "Etc/UTC", false)).await;
        enable(&f, "cron-auth", 1).await;
        {
            let client = f.pool.get().await.unwrap();
            client
                .execute(
                    "UPDATE public.users SET auth_generation = auth_generation + 1 WHERE id=$1",
                    &[&f.auth.actor().as_str()],
                )
                .await
                .unwrap();
        }
        let slot_auth = stable_minute_utc(&f).await;
        set_cursor(&f, "cron-auth", slot_auth - Duration::seconds(5)).await;
        assert_eq!(dispatcher(&f).scan().await.unwrap(), 0);
        {
            let client = f.pool.get().await.unwrap();
            let auth_occ = client
                .query_one(
                    "SELECT state,reason_code,run_id FROM openbot_internal.automation_occurrences
                     WHERE automation_id='cron-auth'",
                    &[],
                )
                .await
                .unwrap();
            assert_eq!(auth_occ.get::<_, String>("state"), "pending");
            assert_eq!(
                auth_occ.get::<_, Option<String>>("reason_code").as_deref(),
                Some("authority_unavailable")
            );
            assert_eq!(auth_occ.get::<_, Option<String>>("run_id"), None);
        }

        // Re-authorize with current auth_generation: old pending falls to superseded; same slot not recreated.
        let fresh_auth = openmybot_contracts::auth::AuthContextBuilder::from_verified_session(
            f.auth.deployment().clone(),
            f.auth.tenant().clone(),
            f.auth.actor().clone(),
            openmybot_contracts::auth::AuthGeneration::new(f.auth.auth_generation().get() + 1),
            true,
        )
        .with_roles([openmybot_contracts::auth::Role::User])
        .build();
        f.assembly
            .application
            .execute(
                fresh_auth.clone(),
                AppCommand::UpdateAutomationDefinition {
                    automation_id: id("cron-auth"),
                    input: UpdateAutomationDefinition::Enable {
                        expected_revision: revision(2),
                        grant_consent: AutomationGrantConsent {
                            validity: AutomationGrantValidity::UntilRevoked {},
                        },
                    },
                },
            )
            .await
            .unwrap();
        {
            let client = f.pool.get().await.unwrap();
            assert_eq!(
                client
                    .query_one(
                        "SELECT state FROM openbot_internal.automation_occurrences WHERE automation_id='cron-auth'",
                        &[],
                    )
                    .await
                    .unwrap()
                    .get::<_, String>(0),
                "superseded"
            );
        }
        assert_eq!(dispatcher(&f).scan().await.unwrap(), 0);
        {
            let client = f.pool.get().await.unwrap();
            assert_eq!(
                client
                    .query_one(
                        "SELECT count(*) FROM openbot_internal.automation_occurrences WHERE automation_id='cron-auth'",
                        &[],
                    )
                    .await
                    .unwrap()
                    .get::<_, i64>(0),
                1
            );
        }

        // 4. Pause -> re-Enable anchors cursor to Enable COMMIT time (pause window slots are not
        //    missed) and preserves existing non-zero skip history across re-enable.
        let _ = stable_minute_utc(&f).await;
        f.assembly
            .application
            .execute(
                fresh_auth.clone(),
                AppCommand::UpdateAutomationDefinition {
                    automation_id: id("cron-auth"),
                    input: UpdateAutomationDefinition::Pause {
                        expected_revision: revision(3),
                    },
                },
            )
            .await
            .unwrap();
        let old_before_pause = truncate_minute_utc(pg_now(&f).await) - Duration::hours(3);
        set_cursor(&f, "cron-auth", old_before_pause).await;
        set_cursor(&f, "cron-cap", old_before_pause).await;
        f.assembly
            .application
            .execute(
                fresh_auth.clone(),
                AppCommand::UpdateAutomationDefinition {
                    automation_id: id("cron-auth"),
                    input: UpdateAutomationDefinition::Enable {
                        expected_revision: revision(4),
                        grant_consent: AutomationGrantConsent {
                            validity: AutomationGrantValidity::UntilRevoked {},
                        },
                    },
                },
            )
            .await
            .unwrap();
        f.assembly
            .application
            .execute(
                fresh_auth.clone(),
                AppCommand::UpdateAutomationDefinition {
                    automation_id: id("cron-cap"),
                    input: UpdateAutomationDefinition::Enable {
                        expected_revision: revision(3),
                        grant_consent: AutomationGrantConsent {
                            validity: AutomationGrantValidity::UntilRevoked {},
                        },
                    },
                },
            )
            .await
            .unwrap();
        assert_eq!(dispatcher(&f).scan().await.unwrap(), 0);
        let auth_after_reenable = read_progress(&f, "cron-auth").await.unwrap();
        assert_eq!(auth_after_reenable.skipped_total, 0);
        assert!(auth_after_reenable.last_processed_slot.unwrap() > old_before_pause);
        let cap_after_reenable = read_progress(&f, "cron-cap").await.unwrap();
        assert_eq!(cap_after_reenable.skipped_total, 2);
        assert_eq!(cap_after_reenable.skipped_count, 1);
        assert_eq!(cap_after_reenable.skip_reasons, json!({"capacity": 1}));
        assert!(cap_after_reenable.last_processed_slot.unwrap() > old_before_pause);
        f.assembly
            .application
            .execute(
                fresh_auth.clone(),
                AppCommand::UpdateAutomationDefinition {
                    automation_id: id("cron-cap"),
                    input: UpdateAutomationDefinition::Pause {
                        expected_revision: revision(4),
                    },
                },
            )
            .await
            .unwrap();

        // 5. tzdb version upgrade updates snapshot without incrementing revision; missing runtime zone
        //    sets timezone_unavailable (audit once), stops firing, and recovers after Replace + Enable.
        {
            let client = f.pool.get().await.unwrap();
            client
                .execute(
                    "UPDATE openbot_internal.automation_cron_progress
                     SET tzdb_version='2025a' WHERE automation_id='cron-auth'",
                    &[],
                )
                .await
                .unwrap();
        }
        f.assembly.automations.as_ref().unwrap().maintain().await.unwrap();
        let upgraded = match f
            .assembly
            .application
            .execute(
                fresh_auth.clone(),
                AppCommand::GetAutomationDefinition {
                    automation_id: id("cron-auth"),
                },
            )
            .await
            .unwrap()
        {
            AppReply::AutomationDefinition(def) => def,
            other => panic!("unexpected reply: {other:?}"),
        };
        assert_eq!(upgraded.revision.get(), 5, "tzdb upgrade must not bump revision");
        assert_eq!(
            upgraded.timezone.as_ref().unwrap().tzdb_version,
            jiff_tzdb::VERSION.unwrap()
        );

        // Simulate runtime removal of the configured IANA timezone ID in a newer tzdb bundle.
        let before_unavail_occ: i64 = {
            let client = f.pool.get().await.unwrap();
            client
                .execute(
                    "UPDATE openbot_internal.automation_cron_progress
                     SET tzdb_version='2025a' WHERE automation_id='cron-auth'",
                    &[],
                )
                .await
                .unwrap();
            client
                .execute(
                    "UPDATE openbot_internal.automation_definition_revisions
                     SET config_snapshot = jsonb_set(config_snapshot, '{trigger,timezone}', '\"America/Removed_Zone\"')
                     WHERE automation_id='cron-auth' AND revision=5",
                    &[],
                )
                .await
                .unwrap();
            client
                .query_one(
                    "SELECT count(*) FROM openbot_internal.automation_occurrences WHERE automation_id='cron-auth'",
                    &[],
                )
                .await
                .unwrap()
                .get(0)
        };
        set_cursor(
            &f,
            "cron-auth",
            truncate_minute_utc(pg_now(&f).await) - Duration::minutes(2),
        )
        .await;
        // Scan twice: first marks timezone_unavailable + audits once; second does not duplicate audit.
        assert_eq!(dispatcher(&f).scan().await.unwrap(), 0);
        assert_eq!(dispatcher(&f).scan().await.unwrap(), 0);
        {
            let client = f.pool.get().await.unwrap();
            let after_unavail_occ: i64 = client
                .query_one(
                    "SELECT count(*) FROM openbot_internal.automation_occurrences WHERE automation_id='cron-auth'",
                    &[],
                )
                .await
                .unwrap()
                .get(0);
            assert_eq!(after_unavail_occ, before_unavail_occ);
            let unavail_audits: i64 = client
                .query_one(
                    "SELECT count(*) FROM public.audit_events
                     WHERE target_id='cron-auth'
                       AND payload::text LIKE '%automation_cron_timezone_unavailable%'",
                    &[],
                )
                .await
                .unwrap()
                .get(0);
            assert_eq!(unavail_audits, 1);
        }
        let unavail_def = match f
            .assembly
            .application
            .execute(
                fresh_auth.clone(),
                AppCommand::GetAutomationDefinition {
                    automation_id: id("cron-auth"),
                },
            )
            .await
            .unwrap()
        {
            AppReply::AutomationDefinition(def) => def,
            other => panic!("unexpected reply: {other:?}"),
        };
        assert_eq!(
            unavail_def.timezone.as_ref().unwrap().unavailable_reason,
            Some(AutomationTimezoneUnavailableReason::TimezoneUnavailable)
        );
        assert_eq!(
            unavail_def.timezone.as_ref().unwrap().tzdb_version,
            jiff_tzdb::VERSION.unwrap()
        );

        // Enabling a definition whose stored timezone is absent from tzdb returns 409 automation_trigger_unavailable.
        let enable_missing_tz = f
            .assembly
            .application
            .execute(
                fresh_auth.clone(),
                AppCommand::UpdateAutomationDefinition {
                    automation_id: id("cron-auth"),
                    input: UpdateAutomationDefinition::Enable {
                        expected_revision: revision(5),
                        grant_consent: AutomationGrantConsent {
                            validity: AutomationGrantValidity::UntilRevoked {},
                        },
                    },
                },
            )
            .await
            .unwrap_err();
        assert_eq!(enable_missing_tz, AppError::AutomationTriggerUnavailable);

        // Replace with valid timezone -> unavailable_reason clears; Replace Cron -> Manual deletes progress row.
        f.assembly
            .application
            .execute(
                fresh_auth.clone(),
                AppCommand::UpdateAutomationDefinition {
                    automation_id: id("cron-auth"),
                    input: UpdateAutomationDefinition::Replace {
                        expected_revision: revision(5),
                        config: cron_config("* * * * *", "Etc/UTC", false),
                    },
                },
            )
            .await
            .unwrap();
        let after_replace_cron = match f
            .assembly
            .application
            .execute(
                fresh_auth.clone(),
                AppCommand::GetAutomationDefinition {
                    automation_id: id("cron-auth"),
                },
            )
            .await
            .unwrap()
        {
            AppReply::AutomationDefinition(def) => def,
            other => panic!("unexpected reply: {other:?}"),
        };
        assert_eq!(
            after_replace_cron.timezone.as_ref().unwrap().timezone_id,
            "Etc/UTC"
        );
        assert_eq!(
            after_replace_cron.timezone.as_ref().unwrap().unavailable_reason,
            None
        );

        let replaced_manual = match f
            .assembly
            .application
            .execute(
                fresh_auth.clone(),
                AppCommand::UpdateAutomationDefinition {
                    automation_id: id("cron-auth"),
                    input: UpdateAutomationDefinition::Replace {
                        expected_revision: revision(6),
                        config: manual_config(),
                    },
                },
            )
            .await
            .unwrap()
        {
            AppReply::AutomationDefinition(def) => def,
            other => panic!("unexpected reply: {other:?}"),
        };
        assert_eq!(replaced_manual.timezone, None);
        assert_eq!(read_progress(&f, "cron-auth").await, None);

        // Impossible calendar date is rejected at boundary with 400 malformed_payload.
        let bad_date_err = f
            .assembly
            .application
            .execute(
                fresh_auth,
                AppCommand::CreateAutomationDefinition(CreateAutomationDefinition {
                    automation_id: id("cron-feb31"),
                    config: cron_config("0 0 31 2 *", "Etc/UTC", false),
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(
            bad_date_err,
            AppError::MalformedPayload { field: "trigger" }
        );

        f.assembly.shutdown().await;
        f.pool.close();
        Ok(())
    })
    .await;
}
