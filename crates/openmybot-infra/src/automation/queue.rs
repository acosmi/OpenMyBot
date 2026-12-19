//! Durable scan, cron slot advancement, expiry and authority lifecycle; no remembered interactive session is used.

use super::{
    PostgresAutomations,
    store::{adjust_pending, column, lock_workspace, stored, unavailable},
};
use async_trait::async_trait;
use openmybot_application::{
    BeginDelegatedThreadRun, DelegatedUntrustedMaterial, automation::AutomationDispatchQueue,
};
use openmybot_contracts::{
    auth::DelegationSource,
    automation::{AutomationConfigV1, AutomationId, AutomationOccurrenceReason, AutomationTrigger},
    error::AppError,
    ids::{BotId, RunId, ThreadId},
};
use serde_json::{Map, Value, json};
use time::{Duration, OffsetDateTime, UtcOffset, format_description::well_known::Rfc3339};
use uuid::Uuid;

const ON_TIME_WINDOW: Duration = Duration::seconds(60);
const CATCH_UP_WINDOW: Duration = Duration::minutes(5);

fn slot_eligible(slot: OffsetDateTime, now: OffsetDateTime, catch_up_latest: bool) -> bool {
    now - slot < ON_TIME_WINDOW || (catch_up_latest && slot >= now - CATCH_UP_WINDOW)
}

impl PostgresAutomations {
    /// Advance enabled cron definitions one short transaction at a time under the fixed lock order.
    async fn advance_cron_slots(&self) -> Result<(), AppError> {
        let client = self.pool.get().await.map_err(|_| unavailable())?;
        let rows = client
            .query(
                "SELECT d.automation_id
                 FROM openbot_internal.automation_definitions d
                 JOIN openbot_internal.automation_cron_progress p
                   ON (p.deployment_id,p.tenant_id,p.automation_id)=(d.deployment_id,d.tenant_id,d.automation_id)
                 WHERE d.deployment_id=$1 AND d.tenant_id=$2 AND d.state='enabled'
                 ORDER BY d.automation_id",
                &[&self.deployment.as_str(), &self.tenant.as_str()],
            )
            .await
            .map_err(|_| unavailable())?;
        drop(client);
        for row in rows {
            let id = AutomationId::try_from(column::<String>(&row, "automation_id")?)?;
            self.advance_one_cron(&id).await?;
        }
        Ok(())
    }

    async fn advance_one_cron(&self, id: &AutomationId) -> Result<(), AppError> {
        let mut client = self.pool.get().await.map_err(|_| unavailable())?;
        let tx = client.transaction().await.map_err(|_| unavailable())?;
        tx.batch_execute("SET LOCAL lock_timeout='4s'; SET LOCAL statement_timeout='4s'")
            .await
            .map_err(|_| unavailable())?;
        crate::thread_history_writer::CurrentWriterSchema::observe(&tx)
            .await
            .map_err(|_| unavailable())?;
        lock_workspace(&tx, &self.deployment, &self.tenant).await?;
        let Some(definition) = tx
            .query_opt(
                "SELECT d.state,d.current_revision,d.thread_id,d.pending_count,d.active_count,
                        v.config_snapshot
                 FROM openbot_internal.automation_definitions d
                 JOIN openbot_internal.automation_definition_revisions v
                   ON (v.deployment_id,v.tenant_id,v.automation_id,v.revision)
                    = (d.deployment_id,d.tenant_id,d.automation_id,d.current_revision)
                 WHERE d.deployment_id=$1 AND d.tenant_id=$2 AND d.automation_id=$3
                 FOR UPDATE OF d",
                &[
                    &self.deployment.as_str(),
                    &self.tenant.as_str(),
                    &id.as_str(),
                ],
            )
            .await
            .map_err(|_| unavailable())?
        else {
            tx.rollback().await.map_err(|_| unavailable())?;
            return Ok(());
        };
        if column::<String>(&definition, "state")? != "enabled" {
            tx.rollback().await.map_err(|_| unavailable())?;
            return Ok(());
        }
        let Some(progress) = tx
            .query_opt(
                "SELECT timezone_id,tzdb_version,last_observed_pg_at,last_processed_slot,
                        unavailable_reason,statement_timestamp() AS now
                 FROM openbot_internal.automation_cron_progress
                 WHERE deployment_id=$1 AND tenant_id=$2 AND automation_id=$3
                 FOR UPDATE",
                &[
                    &self.deployment.as_str(),
                    &self.tenant.as_str(),
                    &id.as_str(),
                ],
            )
            .await
            .map_err(|_| unavailable())?
        else {
            tx.rollback().await.map_err(|_| unavailable())?;
            return Ok(());
        };
        let config: AutomationConfigV1 = stored(column(&definition, "config_snapshot")?)?;
        let AutomationTrigger::Cron {
            expression,
            timezone,
            catch_up_latest,
        } = config.trigger
        else {
            tx.rollback().await.map_err(|_| unavailable())?;
            return Ok(());
        };
        let now: OffsetDateTime = column(&progress, "now")?;
        let stored_tz_id: String = column(&progress, "timezone_id")?;
        let stored_tzdb_version: String = column(&progress, "tzdb_version")?;
        let last_observed: Option<OffsetDateTime> = column(&progress, "last_observed_pg_at")?;
        let last_processed: Option<OffsetDateTime> = column(&progress, "last_processed_slot")?;
        let unavailable_reason: Option<String> = column(&progress, "unavailable_reason")?;

        let current_tzdb_version = super::time::current_tzdb_version();
        let Some((tzdb_version, tz)) =
            super::time::resolve_tzdb(&timezone, current_tzdb_version, jiff_tzdb::get)
        else {
            let transitioned = unavailable_reason.as_deref() != Some("timezone_unavailable");
            let version_changed =
                current_tzdb_version.is_some_and(|version| version != stored_tzdb_version);
            if transitioned || stored_tz_id != timezone || version_changed {
                tx.execute(
                    "UPDATE openbot_internal.automation_cron_progress
                     SET timezone_id=$4,tzdb_version=COALESCE($5,tzdb_version),
                         unavailable_reason='timezone_unavailable'
                     WHERE deployment_id=$1 AND tenant_id=$2 AND automation_id=$3",
                    &[
                        &self.deployment.as_str(),
                        &self.tenant.as_str(),
                        &id.as_str(),
                        &timezone,
                        &current_tzdb_version,
                    ],
                )
                .await
                .map_err(|_| unavailable())?;
                if transitioned {
                    self.audit(&tx, None, id, "automation_cron_timezone_unavailable")
                        .await?;
                }
                tx.commit().await.map_err(|_| unavailable())?;
            } else {
                tx.rollback().await.map_err(|_| unavailable())?;
            }
            return Ok(());
        };

        let schedule = super::time::CronSchedule::parse(&expression, tz)?;
        let tz_changed = stored_tz_id != timezone
            || stored_tzdb_version != tzdb_version
            || unavailable_reason.is_some();

        // A PG clock rollback never regresses cursors, replays accepted slots or adds skips.
        if last_observed.is_some_and(|obs| now < obs)
            || last_processed.is_some_and(|slot| now < slot)
        {
            if tz_changed {
                tx.execute(
                    "UPDATE openbot_internal.automation_cron_progress
                     SET timezone_id=$4,tzdb_version=$5,unavailable_reason=NULL
                     WHERE deployment_id=$1 AND tenant_id=$2 AND automation_id=$3",
                    &[
                        &self.deployment.as_str(),
                        &self.tenant.as_str(),
                        &id.as_str(),
                        &timezone,
                        &tzdb_version,
                    ],
                )
                .await
                .map_err(|_| unavailable())?;
                tx.commit().await.map_err(|_| unavailable())?;
            } else {
                tx.rollback().await.map_err(|_| unavailable())?;
            }
            return Ok(());
        }

        let anchor = match (last_processed, last_observed) {
            (Some(processed), Some(observed)) => processed.max(observed),
            (Some(single), None) | (None, Some(single)) => single,
            (None, None) => now,
        };
        let due = schedule.due_slots(anchor, now)?;
        if due.count == 0 {
            tx.execute(
                "UPDATE openbot_internal.automation_cron_progress
                 SET timezone_id=$4,tzdb_version=$5,last_observed_pg_at=$6,unavailable_reason=NULL
                 WHERE deployment_id=$1 AND tenant_id=$2 AND automation_id=$3",
                &[
                    &self.deployment.as_str(),
                    &self.tenant.as_str(),
                    &id.as_str(),
                    &timezone,
                    &tzdb_version,
                    &now,
                ],
            )
            .await
            .map_err(|_| unavailable())?;
            tx.commit().await.map_err(|_| unavailable())?;
            return Ok(());
        }

        let slot = due.last.ok_or_else(unavailable)?;
        let earlier_offline = due.count - 1;
        let last_skip_reason = if !slot_eligible(slot, now, catch_up_latest) {
            Some("offline")
        } else {
            let thread_id: String = column(&definition, "thread_id")?;
            let occupied = tx
                .query_opt(
                    "SELECT r.status FROM public.thread_run_occupancy p
                     JOIN public.runs r ON r.run_id=p.run_id
                     WHERE p.thread_id=$1",
                    &[&thread_id],
                )
                .await
                .map_err(|_| unavailable())?;
            if occupied
                .as_ref()
                .is_some_and(|row| row.get::<_, String>(0) == "reconciliation_required")
            {
                Some("reconciliation_required")
            } else if occupied.is_some() || column::<i64>(&definition, "active_count")? >= 1 {
                Some("busy")
            } else {
                let workspace = tx
                    .query_one(
                        "SELECT pending_count,active_count
                         FROM openbot_internal.automation_workspace_capacity
                         WHERE deployment_id=$1 AND tenant_id=$2",
                        &[&self.deployment.as_str(), &self.tenant.as_str()],
                    )
                    .await
                    .map_err(|_| unavailable())?;
                if column::<i64>(&definition, "pending_count")? >= 100
                    || column::<i64>(&workspace, "pending_count")? >= 1000
                    || column::<i64>(&workspace, "active_count")? >= 4
                {
                    Some("capacity")
                } else {
                    None
                }
            }
        };

        if last_skip_reason.is_none() {
            let revision: i64 = column(&definition, "current_revision")?;
            let occurrence = format!("aocc:{}", Uuid::now_v7());
            let planned_rfc3339 = slot
                .to_offset(UtcOffset::UTC)
                .format(&Rfc3339)
                .map_err(|_| unavailable())?;
            let intent = json!({
                "schemaVersion": 1,
                "kind": "cron",
                "plannedAt": planned_rfc3339,
                "definitionRevision": revision,
                "tzdbVersion": tzdb_version,
            });
            let inserted = tx
                .execute(
                    "INSERT INTO openbot_internal.automation_occurrences(
                         occurrence_id,deployment_id,tenant_id,automation_id,
                         definition_revision,trigger_kind,planned_at,intent_snapshot,state
                     ) VALUES($1,$2,$3,$4,$5,'cron',$6,$7,'pending')
                     ON CONFLICT (deployment_id,tenant_id,automation_id,planned_at) DO NOTHING",
                    &[
                        &occurrence,
                        &self.deployment.as_str(),
                        &self.tenant.as_str(),
                        &id.as_str(),
                        &revision,
                        &slot,
                        &intent,
                    ],
                )
                .await
                .map_err(|_| unavailable())?;
            if inserted == 1 {
                adjust_pending(&tx, &self.deployment, &self.tenant, id, 1).await?;
                tx.execute(
                    "INSERT INTO public.outbox(outbox_id,aggregate_kind,aggregate_id,seq,destination,delivery_class,payload)
                     VALUES($1,'automation',$2,0,'automation.dispatch','internal',$3)",
                    &[
                        &format!("{occurrence}:automation_dispatch"),
                        &occurrence,
                        &json!({"automationId": id, "occurrenceId": occurrence}),
                    ],
                )
                .await
                .map_err(|_| unavailable())?;
                tx.query_one(
                    "SELECT pg_notify('openmybot_automation',$1)",
                    &[&id.as_str()],
                )
                .await
                .map_err(|_| unavailable())?;
                self.audit(&tx, None, id, "automation_cron_accepted")
                    .await?;
            }
        }

        let skip_batch = match last_skip_reason {
            Some("offline") => Some((
                due.first.ok_or_else(unavailable)?,
                slot,
                due.count,
                json!({ "offline": due.count }),
            )),
            Some(reason) => {
                let mut reasons = Map::new();
                if earlier_offline > 0 {
                    reasons.insert("offline".to_owned(), json!(earlier_offline));
                }
                reasons.insert(reason.to_owned(), json!(1));
                Some((
                    due.first.ok_or_else(unavailable)?,
                    slot,
                    due.count,
                    Value::Object(reasons),
                ))
            }
            None if earlier_offline > 0 => Some((
                due.first.ok_or_else(unavailable)?,
                due.prev_last.ok_or_else(unavailable)?,
                earlier_offline,
                json!({ "offline": earlier_offline }),
            )),
            None => None,
        };

        if let Some((skipped_first, skipped_last, skipped_count, skip_reasons)) = skip_batch {
            tx.execute(
                "UPDATE openbot_internal.automation_cron_progress
                 SET timezone_id=$4,tzdb_version=$5,last_observed_pg_at=$6,last_processed_slot=$7,
                     skipped_first=$8,skipped_last=$9,skipped_count=$10,skip_reasons=$11,
                     skipped_total=skipped_total+$10,unavailable_reason=NULL
                 WHERE deployment_id=$1 AND tenant_id=$2 AND automation_id=$3",
                &[
                    &self.deployment.as_str(),
                    &self.tenant.as_str(),
                    &id.as_str(),
                    &timezone,
                    &tzdb_version,
                    &now,
                    &slot,
                    &skipped_first,
                    &skipped_last,
                    &skipped_count,
                    &skip_reasons,
                ],
            )
            .await
            .map_err(|_| unavailable())?;
            self.audit(&tx, None, id, "automation_cron_skipped").await?;
        } else {
            tx.execute(
                "UPDATE openbot_internal.automation_cron_progress
                 SET timezone_id=$4,tzdb_version=$5,last_observed_pg_at=$6,last_processed_slot=$7,
                     unavailable_reason=NULL
                 WHERE deployment_id=$1 AND tenant_id=$2 AND automation_id=$3",
                &[
                    &self.deployment.as_str(),
                    &self.tenant.as_str(),
                    &id.as_str(),
                    &timezone,
                    &tzdb_version,
                    &now,
                    &slot,
                ],
            )
            .await
            .map_err(|_| unavailable())?;
        }
        tx.commit().await.map_err(|_| unavailable())?;
        Ok(())
    }
}

#[async_trait]
impl AutomationDispatchQueue for PostgresAutomations {
    async fn maintain(&self) -> Result<(), AppError> {
        let mut client = self.pool.get().await.map_err(|_| unavailable())?;
        let tx = client.transaction().await.map_err(|_| unavailable())?;
        crate::thread_history_writer::CurrentWriterSchema::observe(&tx)
            .await
            .map_err(|_| unavailable())?;
        lock_workspace(&tx, &self.deployment, &self.tenant).await?;
        crate::automation_budget::settle_acknowledged_tool(&tx, &self.deployment, &self.tenant)
            .await?;
        let rows=tx.query("SELECT d.*,v.delegation_revision FROM openbot_internal.automation_definitions d
            JOIN openbot_internal.automation_definition_revisions v ON (v.deployment_id,v.tenant_id,v.automation_id,v.revision)=(d.deployment_id,d.tenant_id,d.automation_id,d.current_revision)
            WHERE d.deployment_id=$1 AND d.tenant_id=$2 AND (d.pending_count>0 OR d.active_count>0) ORDER BY d.automation_id FOR UPDATE OF d",
            &[&self.deployment.as_str(),&self.tenant.as_str()]).await.map_err(|_|unavailable())?;
        for definition in &rows {
            let id = AutomationId::try_from(column::<String>(definition, "automation_id")?)?;
            let expired=tx.execute("UPDATE openbot_internal.automation_occurrences SET state='expired',reason_code='automation_queue_expired',terminal_at=statement_timestamp()
                WHERE deployment_id=$1 AND tenant_id=$2 AND automation_id=$3 AND state IN ('pending','blocked_budget','blocked_model') AND expires_at<=statement_timestamp()",
                &[&self.deployment.as_str(),&self.tenant.as_str(),&id.as_str()]).await.map_err(|_|unavailable())?;
            adjust_pending(
                &tx,
                &self.deployment,
                &self.tenant,
                &id,
                -i64::try_from(expired).map_err(|_| unavailable())?,
            )
            .await?;
            if expired > 0 {
                self.audit(&tx, None, &id, "automation_occurrence_expired")
                    .await?;
            }
            if column::<i64>(definition, "active_count")? > 0 {
                let runs=tx.query("SELECT o.run_id FROM openbot_internal.automation_occurrences o JOIN public.runs r ON r.run_id=o.run_id
                    WHERE o.deployment_id=$1 AND o.tenant_id=$2 AND o.automation_id=$3 AND r.status='running'",
                    &[&self.deployment.as_str(),&self.tenant.as_str(),&id.as_str()]).await.map_err(|_|unavailable())?;
                for row in runs {
                    let run = RunId::new(column::<String>(&row, "run_id")?);
                    match crate::automation_budget::execution_grant(
                        &tx,
                        &self.deployment,
                        &self.tenant,
                        definition,
                        run.as_str(),
                    )
                    .await
                    {
                        Ok(_) => {}
                        Err(AppError::AutomationDelegationInvalid) => {
                            crate::thread_directory::cancel_automation_run(
                                &tx,
                                &self.deployment,
                                &self.tenant,
                                definition,
                                &run,
                            )
                            .await
                            .map_err(|e| e.into_app_error())?;
                        }
                        Err(error) => return Err(error),
                    }
                }
            }
        }
        // Delivery bodies are cleared seven days after their acceptance transaction; the
        // permanent key, fingerprint and receipt remain for exact replay and conflict checks.
        let cleared = tx.query("UPDATE openbot_internal.automation_deliveries SET normalized_data=NULL,data_cleared_at=statement_timestamp()
            WHERE deployment_id=$1 AND tenant_id=$2 AND normalized_data IS NOT NULL AND terminal_at<=statement_timestamp()-interval '7 days'
            RETURNING automation_id",
            &[&self.deployment.as_str(),&self.tenant.as_str()]).await.map_err(|_|unavailable())?;
        let cleared = cleared
            .iter()
            .map(|row| column::<String>(row, "automation_id"))
            .collect::<Result<std::collections::BTreeSet<_>, _>>()?;
        for id in cleared {
            self.audit(
                &tx,
                None,
                &AutomationId::try_from(id)?,
                "automation_event_data_cleared",
            )
            .await?;
        }
        tx.execute("UPDATE public.outbox o SET status='delivered',delivered_at=statement_timestamp(),updated_at=statement_timestamp()
            FROM openbot_internal.automation_occurrences a WHERE o.aggregate_id=a.occurrence_id AND o.destination='automation.dispatch' AND o.status='pending'
              AND a.deployment_id=$1 AND a.tenant_id=$2 AND a.state NOT IN ('pending','blocked_budget','blocked_model')",
            &[&self.deployment.as_str(),&self.tenant.as_str()]).await.map_err(|_|unavailable())?;
        tx.commit().await.map_err(|_| unavailable())?;
        drop(client);
        self.advance_cron_slots().await
    }
    async fn pending(&self) -> Result<Vec<BeginDelegatedThreadRun>, AppError> {
        let client = self.pool.get().await.map_err(|_| unavailable())?;
        let rows=client.query("SELECT DISTINCT ON (a.automation_id) a.automation_id,a.occurrence_id,a.definition_revision,d.thread_id,d.bot_id,
                a.delivery_receipt_id,v.normalized_data
            FROM openbot_internal.automation_occurrences a JOIN openbot_internal.automation_definitions d
              ON (d.deployment_id,d.tenant_id,d.automation_id)=(a.deployment_id,a.tenant_id,a.automation_id)
            LEFT JOIN openbot_internal.automation_deliveries v
              ON (v.deployment_id,v.tenant_id,v.receipt_id)=(a.deployment_id,a.tenant_id,a.delivery_receipt_id)
            WHERE d.deployment_id=$1 AND d.tenant_id=$2 AND d.state='enabled' AND d.current_revision=a.definition_revision
              AND a.trigger_kind IN ('manual','event','cron') AND a.state IN ('pending','blocked_budget','blocked_model') AND a.expires_at>statement_timestamp()
            ORDER BY a.automation_id,a.accepted_at,a.occurrence_id LIMIT 1000",
            &[&self.deployment.as_str(),&self.tenant.as_str()]).await.map_err(|_|unavailable())?;
        rows.iter()
            .map(|row| {
                let id = AutomationId::try_from(column::<String>(row, "automation_id")?)?;
                let occurrence: String = column(row, "occurrence_id")?;
                Ok(BeginDelegatedThreadRun {
                    source: DelegationSource::AutomationDefinition {
                        definition_id: id.as_str().to_owned(),
                    },
                    revision: u64::try_from(column::<i64>(row, "definition_revision")?)
                        .map_err(|_| unavailable())?,
                    run_id: super::dispatch::run_id(&id, &occurrence)?,
                    trigger_id: occurrence,
                    thread_id: ThreadId::new(column::<String>(row, "thread_id")?),
                    bot_id: BotId::new(column::<String>(row, "bot_id")?),
                    // Event data is a separate untrusted user-role message, never the template.
                    untrusted_material: column::<Option<String>>(row, "delivery_receipt_id")?
                        .map(|receipt| {
                            let data: serde_json::Value =
                                column::<Option<_>>(row, "normalized_data")?
                                    .ok_or_else(unavailable)?;
                            Ok::<_, AppError>(DelegatedUntrustedMaterial {
                                source_ref: receipt,
                                text: data.to_string(),
                            })
                        })
                        .transpose()?,
                })
            })
            .collect()
    }
    async fn deferred(
        &self,
        request: &BeginDelegatedThreadRun,
        error: &AppError,
    ) -> Result<(), AppError> {
        let DelegationSource::AutomationDefinition { definition_id } = &request.source else {
            return Err(AppError::AutomationDelegationInvalid);
        };
        let id = AutomationId::try_from(definition_id.clone())?;
        let mut client = self.pool.get().await.map_err(|_| unavailable())?;
        let tx = client.transaction().await.map_err(|_| unavailable())?;
        lock_workspace(&tx, &self.deployment, &self.tenant).await?;
        tx.query_one("SELECT automation_id FROM openbot_internal.automation_definitions WHERE deployment_id=$1 AND tenant_id=$2 AND automation_id=$3 FOR UPDATE",
            &[&self.deployment.as_str(),&self.tenant.as_str(),&id.as_str()]).await.map_err(|_|unavailable())?;
        let (state, reason) = match error {
            AppError::PolicyRefused { rule, .. } if rule == "automation_budget_exceeded" => {
                (Some("blocked_budget"), Some("automation_budget_exceeded"))
            }
            AppError::PolicyRefused { rule, .. }
                if rule == AutomationOccurrenceReason::ModelUnavailable.as_str() =>
            {
                (
                    Some("blocked_model"),
                    Some(AutomationOccurrenceReason::ModelUnavailable.as_str()),
                )
            }
            AppError::PolicyRefused { rule, .. } if rule == "delegation_not_current" => {
                (None, Some("authority_unavailable"))
            }
            AppError::AutomationDelegationInvalid => (None, Some("authority_unavailable")),
            AppError::AutomationCapacityExceeded | AppError::LeaseConflict { .. } => {
                let occupied=tx.query_opt("SELECT r.status FROM public.thread_run_occupancy p JOIN public.runs r ON r.run_id=p.run_id WHERE p.thread_id=$1",&[&request.thread_id.as_str()]).await.map_err(|_|unavailable())?;
                let reason = occupied.map(|r| {
                    if r.get::<_, String>(0) == "reconciliation_required" {
                        "reconciliation_required"
                    } else {
                        "thread_busy"
                    }
                });
                (None, reason)
            }
            // DB/COMMIT uncertainty never proves rejection or changes an accepted input's state.
            _ => return Ok(()),
        };
        tx.execute("UPDATE openbot_internal.automation_occurrences SET state=COALESCE($5,state),reason_code=$6
            WHERE deployment_id=$1 AND tenant_id=$2 AND automation_id=$3 AND occurrence_id=$4 AND state='pending'",
            &[&self.deployment.as_str(),&self.tenant.as_str(),&id.as_str(),&request.trigger_id,&state,&reason]).await.map_err(|_|unavailable())?;
        tx.commit().await.map_err(|_| unavailable())?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::slot_eligible;
    use time::macros::datetime;

    #[test]
    fn on_time_and_five_minute_catch_up_boundaries_are_exact() {
        let slot = datetime!(2026-12-16 10:00:00 UTC);
        // [slot, slot + 60s) is on-time regardless of catchUpLatest.
        assert!(slot_eligible(slot, slot, false));
        assert!(slot_eligible(
            slot,
            datetime!(2026-12-16 10:00:59.999_999 UTC),
            false
        ));
        assert!(!slot_eligible(
            slot,
            datetime!(2026-12-16 10:01:00 UTC),
            false
        ));
        // catchUpLatest includes exact 5 minutes (slot >= now - 5m) and rejects 5m + 1us.
        assert!(slot_eligible(
            slot,
            datetime!(2026-12-16 10:01:00 UTC),
            true
        ));
        assert!(slot_eligible(
            slot,
            datetime!(2026-12-16 10:05:00 UTC),
            true
        ));
        assert!(!slot_eligible(
            slot,
            datetime!(2026-12-16 10:05:00.000_001 UTC),
            true
        ));
    }
}
