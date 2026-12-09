use std::collections::HashMap;
use std::path::Path;
use std::time::{Duration, Instant};

use rusqlite::{Connection, OptionalExtension, params};
use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize};
use uuid::Uuid;

use crate::config::AccountId;
use crate::mail::OutgoingMessage;

const APPROVAL_TTL: Duration = Duration::from_secs(180);
const MAX_PENDING: usize = 32;
const LIMIT_RECEIPTS: u32 = 50;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct IdempotencyKey(String);

impl IdempotencyKey {
    pub fn parse(raw: &str) -> Result<Self, ApprovalError> {
        let valid = !raw.is_empty()
            && raw.len() <= 128
            && raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'));
        if !valid {
            return Err(ApprovalError::InvalidIdempotencyKey);
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for IdempotencyKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

impl JsonSchema for IdempotencyKey {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("IdempotencyKey")
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "minLength": 1,
            "maxLength": 128
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SendStatus {
    AwaitingApproval,
    Approved,
    Denied,
    Expired,
    Dispatching,
    Submitted,
    Unknown,
}

impl SendStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::AwaitingApproval => "awaiting_approval",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Expired => "expired",
            Self::Dispatching => "dispatching",
            Self::Submitted => "submitted",
            Self::Unknown => "unknown",
        }
    }

    fn parse(status: &str) -> rusqlite::Result<Self> {
        match status {
            "awaiting_approval" => Ok(Self::AwaitingApproval),
            "approved" => Ok(Self::Approved),
            "denied" => Ok(Self::Denied),
            "expired" => Ok(Self::Expired),
            "dispatching" => Ok(Self::Dispatching),
            "submitted" => Ok(Self::Submitted),
            "unknown" => Ok(Self::Unknown),
            _ => Err(rusqlite::Error::InvalidQuery),
        }
    }

    fn delivered(self) -> Option<bool> {
        match self {
            Self::Submitted => Some(true),
            Self::Unknown | Self::Dispatching => None,
            Self::AwaitingApproval | Self::Approved | Self::Denied | Self::Expired => Some(false),
        }
    }
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Decision {
    Approve,
    Deny,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct Receipt {
    pub operation_id: Uuid,
    pub account_id: AccountId,
    pub status: SendStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivered: Option<bool>,
    pub message_id: String,
}

impl Receipt {
    fn new(
        operation_id: Uuid,
        account_id: AccountId,
        message_id: String,
        status: SendStatus,
    ) -> Self {
        Self {
            operation_id,
            account_id,
            status,
            delivered: status.delivered(),
            message_id,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum ApprovalError {
    #[error("operation_not_found")]
    NotFound,
    #[error("approval_not_pending")]
    Closed,
    #[error("too_many_pending_approvals")]
    AtCapacity,
    #[error("idempotency_key_conflict")]
    IdempotencyConflict,
    #[error("invalid_idempotency_key")]
    InvalidIdempotencyKey,
    #[error("receipt_store_unavailable")]
    Store(#[from] rusqlite::Error),
}

struct Pending {
    account_id: AccountId,
    content: OutgoingMessage,
    expires: Instant,
}

pub(crate) enum Claim {
    Dispatch {
        operation_id: Uuid,
        message_id: String,
        outgoing: Box<OutgoingMessage>,
    },
    Receipt(Receipt),
}

pub(crate) struct Approvals {
    db: Connection,
    pending: HashMap<Uuid, Pending>,
}

fn parse_receipt_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Receipt> {
    let id =
        Uuid::parse_str(row.get_ref(0)?.as_str()?).map_err(|_| rusqlite::Error::InvalidQuery)?;
    let account_id =
        AccountId::parse(row.get_ref(1)?.as_str()?).map_err(|_| rusqlite::Error::InvalidQuery)?;
    let message_id = row.get::<_, String>(2)?;
    let status = SendStatus::parse(row.get_ref(3)?.as_str()?)?;
    Ok(Receipt::new(id, account_id, message_id, status))
}

impl Approvals {
    pub fn open(path: &Path, recover_in_flight: bool) -> Result<Self, ApprovalError> {
        let db = Connection::open(path)?;
        db.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS send_receipts (
                 id TEXT PRIMARY KEY,
                 account_id TEXT NOT NULL,
                 idempotency_key TEXT,
                 payload_sha256 TEXT NOT NULL,
                 message_id TEXT NOT NULL,
                 status TEXT NOT NULL,
                 UNIQUE(account_id, idempotency_key)
             );",
        )?;
        if recover_in_flight {
            db.execute_batch(
                "UPDATE send_receipts SET status = 'expired'
                 WHERE status IN ('awaiting_approval', 'approved');
                 UPDATE send_receipts SET status = 'unknown'
                 WHERE status = 'dispatching';",
            )?;
        }
        Ok(Self {
            db,
            pending: HashMap::new(),
        })
    }

    pub fn prepare(
        &mut self,
        account_id: &AccountId,
        sender_domain: &str,
        content: OutgoingMessage,
    ) -> Result<Receipt, ApprovalError> {
        self.expire()?;
        if self.pending.len() >= MAX_PENDING {
            return Err(ApprovalError::AtCapacity);
        }
        let id = Uuid::new_v4();
        let message_id = format!("<{id}@{sender_domain}>");
        let payload_sha256 = content.payload_sha256(account_id);
        let status = SendStatus::AwaitingApproval;
        self.db.execute(
            "INSERT INTO send_receipts(id, account_id, idempotency_key, payload_sha256, message_id, status)
             VALUES(?1, ?2, NULL, ?3, ?4, ?5)",
            params![
                id.to_string(),
                account_id.as_str(),
                payload_sha256,
                message_id,
                status.as_str()
            ],
        )?;
        self.pending.insert(
            id,
            Pending {
                account_id: account_id.clone(),
                content,
                expires: Instant::now() + APPROVAL_TTL,
            },
        );
        Ok(Receipt::new(id, account_id.clone(), message_id, status))
    }

    pub fn claim_delegated(
        &mut self,
        account_id: &AccountId,
        idempotency_key: Option<&IdempotencyKey>,
        sender_domain: &str,
        content: OutgoingMessage,
    ) -> Result<Claim, ApprovalError> {
        self.expire()?;
        let payload_sha256 = content.payload_sha256(account_id);
        if let Some(key) = idempotency_key {
            let existing: Option<(Receipt, String)> = self
                .db
                .query_row(
                    "SELECT id, account_id, message_id, status, payload_sha256
                     FROM send_receipts
                     WHERE account_id = ?1 AND idempotency_key = ?2",
                    params![account_id.as_str(), key.as_str()],
                    |row| Ok((parse_receipt_row(row)?, row.get::<_, String>(4)?)),
                )
                .optional()?;
            if let Some((receipt, stored_digest)) = existing {
                if stored_digest != payload_sha256 {
                    return Err(ApprovalError::IdempotencyConflict);
                }
                return Ok(Claim::Receipt(receipt));
            }
        }

        let id = Uuid::new_v4();
        let message_id = format!("<{id}@{sender_domain}>");
        let status = SendStatus::Dispatching;
        self.db.execute(
            "INSERT INTO send_receipts(id, account_id, idempotency_key, payload_sha256, message_id, status)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                id.to_string(),
                account_id.as_str(),
                idempotency_key.map(IdempotencyKey::as_str),
                payload_sha256,
                message_id,
                status.as_str()
            ],
        )?;
        Ok(Claim::Dispatch {
            operation_id: id,
            message_id,
            outgoing: Box::new(content),
        })
    }

    pub fn receipt(
        &self,
        account_filter: Option<&AccountId>,
        id: Uuid,
    ) -> Result<Receipt, ApprovalError> {
        let receipt = self
            .db
            .query_row(
                "SELECT id, account_id, message_id, status FROM send_receipts WHERE id = ?1",
                [id.to_string()],
                parse_receipt_row,
            )
            .optional()?
            .ok_or(ApprovalError::NotFound)?;
        if let Some(expected) = account_filter
            && &receipt.account_id != expected
        {
            return Err(ApprovalError::NotFound);
        }
        Ok(receipt)
    }

    pub fn recent(
        &self,
        account_filter: Option<&AccountId>,
    ) -> Result<Vec<Receipt>, ApprovalError> {
        if let Some(account_id) = account_filter {
            let mut statement = self.db.prepare(
                "SELECT id, account_id, message_id, status
                 FROM send_receipts
                 WHERE account_id = ?1
                 ORDER BY rowid DESC LIMIT ?2",
            )?;
            let rows = statement.query_map(
                params![account_id.as_str(), LIMIT_RECEIPTS],
                parse_receipt_row,
            )?;
            Ok(rows.collect::<Result<Vec<_>, _>>()?)
        } else {
            let mut statement = self.db.prepare(
                "SELECT id, account_id, message_id, status
                 FROM send_receipts
                 ORDER BY rowid DESC LIMIT ?1",
            )?;
            let rows = statement.query_map([LIMIT_RECEIPTS], parse_receipt_row)?;
            Ok(rows.collect::<Result<Vec<_>, _>>()?)
        }
    }

    pub fn preview(
        &self,
        account_filter: Option<&AccountId>,
        id: Uuid,
    ) -> Result<(&AccountId, &OutgoingMessage), ApprovalError> {
        let pending = self.pending.get(&id).ok_or(ApprovalError::Closed)?;
        if let Some(expected) = account_filter
            && &pending.account_id != expected
        {
            return Err(ApprovalError::NotFound);
        }
        Ok((&pending.account_id, &pending.content))
    }

    pub fn decide(
        &mut self,
        account_filter: Option<&AccountId>,
        id: Uuid,
        decision: Decision,
    ) -> Result<Receipt, ApprovalError> {
        self.expire()?;
        let current = self.receipt(account_filter, id)?;
        if current.status != SendStatus::AwaitingApproval {
            return Err(ApprovalError::Closed);
        }
        let status = match decision {
            Decision::Approve => SendStatus::Approved,
            Decision::Deny => SendStatus::Denied,
        };
        self.set_status(id, status)?;
        if status == SendStatus::Denied {
            self.pending.remove(&id);
        }
        Ok(Receipt::new(
            id,
            current.account_id,
            current.message_id,
            status,
        ))
    }

    pub fn claim(&mut self, account_id: &AccountId, id: Uuid) -> Result<Claim, ApprovalError> {
        self.expire()?;
        let receipt = self.receipt(Some(account_id), id)?;
        if receipt.status != SendStatus::Approved {
            return Ok(Claim::Receipt(receipt));
        }
        self.set_status(id, SendStatus::Dispatching)?;
        let pending = self.pending.remove(&id).ok_or(ApprovalError::Closed)?;
        if &pending.account_id != account_id {
            return Err(ApprovalError::NotFound);
        }
        Ok(Claim::Dispatch {
            operation_id: id,
            message_id: receipt.message_id,
            outgoing: Box::new(pending.content),
        })
    }

    pub fn finish(&self, id: Uuid, status: SendStatus) -> Result<Receipt, ApprovalError> {
        self.set_status(id, status)?;
        self.receipt(None, id)
    }

    pub fn expire(&mut self) -> Result<(), ApprovalError> {
        let now = Instant::now();
        let expired: Vec<_> = self
            .pending
            .iter()
            .filter(|(_, pending)| pending.expires <= now)
            .map(|(id, _)| *id)
            .collect();
        for id in expired {
            self.pending.remove(&id);
            self.set_status(id, SendStatus::Expired)?;
        }
        Ok(())
    }

    fn set_status(&self, id: Uuid, status: SendStatus) -> Result<(), ApprovalError> {
        self.db.execute(
            "UPDATE send_receipts SET status = ?2 WHERE id = ?1",
            params![id.to_string(), status.as_str()],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mail::OutgoingInput;

    #[test]
    fn expired_approval_releases_the_preview_and_never_dispatches() {
        let temp = tempfile::TempDir::new().unwrap();
        let mut approvals = Approvals::open(&temp.path().join("receipts.sqlite3"), true).unwrap();
        let acct = AccountId::synthetic_default();
        let email = OutgoingMessage::parse(
            OutgoingInput {
                to: vec!["person@synthetic.invalid".to_owned()],
                cc: Vec::new(),
                bcc: Vec::new(),
                subject: "expiry".to_owned(),
                body: "synthetic content".to_owned(),
                reply_to: None,
            },
            &acct,
        )
        .unwrap();
        let id = approvals
            .prepare(&acct, "synthetic.invalid", email)
            .unwrap()
            .operation_id;
        approvals
            .decide(Some(&acct), id, Decision::Approve)
            .unwrap();
        approvals.pending.get_mut(&id).unwrap().expires = Instant::now();
        let Claim::Receipt(receipt) = approvals.claim(&acct, id).unwrap() else {
            panic!("expired approval dispatched");
        };
        assert_eq!(receipt.status, SendStatus::Expired);
        assert_eq!(receipt.delivered, Some(false));
        assert!(approvals.preview(Some(&acct), id).is_err());
    }
}
