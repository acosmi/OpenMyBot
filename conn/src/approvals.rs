use std::collections::HashMap;
use std::path::Path;
use std::time::{Duration, Instant};

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::mail::Outgoing;

const APPROVAL_TTL: Duration = Duration::from_secs(180);
const MAX_PENDING: usize = 32;
const LIMIT_RECEIPTS: u32 = 50;

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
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
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Decision {
    Approve,
    Deny,
}

#[derive(Serialize)]
pub(crate) struct Receipt {
    pub operation_id: Uuid,
    pub status: SendStatus,
    pub message_id: String,
}

impl Receipt {
    fn new(operation_id: Uuid, status: SendStatus) -> Self {
        Self {
            operation_id,
            status,
            message_id: format!("<{operation_id}@synthetic.invalid>"),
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
    #[error("receipt_store_unavailable")]
    Store(#[from] rusqlite::Error),
}

struct Pending {
    content: Outgoing,
    expires: Instant,
}

pub(crate) enum Claim {
    Dispatch(Outgoing),
    Receipt(Receipt),
}

pub(crate) struct Approvals {
    db: Connection,
    pending: HashMap<Uuid, Pending>,
}

impl Approvals {
    pub fn open(path: &Path) -> Result<Self, ApprovalError> {
        let db = Connection::open(path)?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS send_receipts (
                id TEXT PRIMARY KEY,
                status TEXT NOT NULL
             );
             UPDATE send_receipts SET status = 'expired'
             WHERE status IN ('awaiting_approval', 'approved');
             UPDATE send_receipts SET status = 'unknown'
             WHERE status = 'dispatching';",
        )?;
        Ok(Self {
            db,
            pending: HashMap::new(),
        })
    }

    pub fn prepare(&mut self, content: Outgoing) -> Result<Receipt, ApprovalError> {
        self.expire()?;
        if self.pending.len() >= MAX_PENDING {
            return Err(ApprovalError::AtCapacity);
        }
        let id = Uuid::new_v4();
        let status = SendStatus::AwaitingApproval;
        self.db.execute(
            "INSERT INTO send_receipts(id, status) VALUES(?1, ?2)",
            params![id.to_string(), status.as_str()],
        )?;
        self.pending.insert(
            id,
            Pending {
                content,
                expires: Instant::now() + APPROVAL_TTL,
            },
        );
        Ok(Receipt::new(id, status))
    }

    pub fn receipt(&self, id: Uuid) -> Result<Receipt, ApprovalError> {
        self.db
            .query_row(
                "SELECT status FROM send_receipts WHERE id = ?1",
                [id.to_string()],
                |row| {
                    Ok(Receipt::new(
                        id,
                        SendStatus::parse(row.get_ref(0)?.as_str()?)?,
                    ))
                },
            )
            .optional()?
            .ok_or(ApprovalError::NotFound)
    }

    pub fn recent(&self) -> Result<Vec<Receipt>, ApprovalError> {
        let mut statement = self
            .db
            .prepare("SELECT id, status FROM send_receipts ORDER BY rowid DESC LIMIT ?1")?;
        let rows = statement.query_map([LIMIT_RECEIPTS], |row| {
            let id = Uuid::parse_str(row.get_ref(0)?.as_str()?)
                .map_err(|_| rusqlite::Error::InvalidQuery)?;
            Ok(Receipt::new(
                id,
                SendStatus::parse(row.get_ref(1)?.as_str()?)?,
            ))
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn preview(&self, id: Uuid) -> Result<&Outgoing, ApprovalError> {
        self.pending
            .get(&id)
            .map(|pending| &pending.content)
            .ok_or(ApprovalError::Closed)
    }

    pub fn decide(&mut self, id: Uuid, decision: Decision) -> Result<Receipt, ApprovalError> {
        self.expire()?;
        if self.receipt(id)?.status != SendStatus::AwaitingApproval {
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
        Ok(Receipt::new(id, status))
    }

    pub fn claim(&mut self, id: Uuid) -> Result<Claim, ApprovalError> {
        self.expire()?;
        let receipt = self.receipt(id)?;
        if receipt.status != SendStatus::Approved {
            return Ok(Claim::Receipt(receipt));
        }
        self.set_status(id, SendStatus::Dispatching)?;
        let pending = self.pending.remove(&id).ok_or(ApprovalError::Closed)?;
        Ok(Claim::Dispatch(pending.content))
    }

    pub fn finish(&self, id: Uuid, status: SendStatus) -> Result<Receipt, ApprovalError> {
        self.set_status(id, status)?;
        Ok(Receipt::new(id, status))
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

    #[test]
    fn expired_approval_releases_the_preview_and_never_dispatches() {
        let temp = tempfile::TempDir::new().unwrap();
        let mut approvals = Approvals::open(&temp.path().join("receipts.sqlite3")).unwrap();
        let email = Outgoing {
            to: vec!["person@synthetic.invalid".to_owned()],
            cc: Vec::new(),
            bcc: Vec::new(),
            subject: "expiry".to_owned(),
            body: "synthetic content".to_owned(),
        };
        let id = approvals.prepare(email).unwrap().operation_id;
        approvals.decide(id, Decision::Approve).unwrap();
        approvals.pending.get_mut(&id).unwrap().expires = Instant::now();
        let Claim::Receipt(receipt) = approvals.claim(id).unwrap() else {
            panic!("expired approval dispatched");
        };
        assert!(receipt.status == SendStatus::Expired);
        assert!(approvals.preview(id).is_err());
    }
}
