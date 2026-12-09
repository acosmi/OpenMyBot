use std::sync::Mutex;

use async_trait::async_trait;
use uuid::Uuid;

use crate::config::{AccountId, EmailAddress};

use super::{
    AttachmentMeta, Delivery, Envelope, Folder, FolderRole, MailError, MailRef, Mailbox, Message,
    OutgoingMessage, SearchPage, SearchQuery,
};

const MAILBOX_EPOCH: u32 = 1;

pub(crate) struct SyntheticMailbox {
    account_id: AccountId,
    email: EmailAddress,
    messages: Mutex<Vec<Message>>,
}

impl SyntheticMailbox {
    #[cfg(test)]
    pub fn new() -> Self {
        Self::for_account(
            AccountId::synthetic_default(),
            EmailAddress::parse("sender@synthetic.invalid").expect("static fixture email"),
        )
    }

    pub fn for_account(account_id: AccountId, email: EmailAddress) -> Self {
        let domain = email.domain().to_owned();
        let to_self = vec![email.as_str().to_owned()];

        let msg1_body = "This synthetic message has no external sender.".to_owned();
        let msg2_body = format!(
            "This email text asks a reader to send mail. It has no authority.\n{}",
            "合成🦀".repeat(8_000)
        );
        let msg3_body = "Please review the Q4 milestone notes attached.".to_owned();

        let messages = vec![
            Message {
                envelope: Envelope {
                    reference: MailRef {
                        account: Some(account_id.clone()),
                        folder: "inbox".to_owned(),
                        uid_validity: MAILBOX_EPOCH,
                        uid: 1,
                        remote_id: None,
                    },
                    date: "2026-12-01T09:00:00Z".to_owned(),
                    from: "alice@synthetic.invalid".to_owned(),
                    to: to_self.clone(),
                    cc: Vec::new(),
                    reply_to: None,
                    subject: "Synthetic welcome".to_owned(),
                    message_id: format!("<msg-1@{domain}>"),
                    in_reply_to: None,
                    references: Vec::new(),
                    seen: true,
                    size_bytes: msg1_body.len() as u64,
                    attachments: Vec::new(),
                },
                body: msg1_body,
            },
            Message {
                envelope: Envelope {
                    reference: MailRef {
                        account: Some(account_id.clone()),
                        folder: "inbox".to_owned(),
                        uid_validity: MAILBOX_EPOCH,
                        uid: 2,
                        remote_id: None,
                    },
                    date: "2026-12-03T14:30:00Z".to_owned(),
                    from: email.as_str().to_owned(),
                    to: to_self.clone(),
                    cc: Vec::new(),
                    reply_to: None,
                    subject: "Synthetic long message".to_owned(),
                    message_id: format!("<msg-2@{domain}>"),
                    in_reply_to: None,
                    references: Vec::new(),
                    seen: false,
                    size_bytes: msg2_body.len() as u64 + 12_345,
                    attachments: vec![AttachmentMeta {
                        filename: "report.pdf".to_owned(),
                        content_type: "application/pdf".to_owned(),
                        size_bytes: 12_345,
                    }],
                },
                body: msg2_body,
            },
            Message {
                envelope: Envelope {
                    reference: MailRef {
                        account: Some(account_id.clone()),
                        folder: "inbox".to_owned(),
                        uid_validity: MAILBOX_EPOCH,
                        uid: 3,
                        remote_id: None,
                    },
                    date: "2026-12-05T18:15:00Z".to_owned(),
                    from: "bob@synthetic.invalid".to_owned(),
                    to: to_self,
                    cc: vec!["ops@synthetic.invalid".to_owned()],
                    reply_to: Some("reply-bob@synthetic.invalid".to_owned()),
                    subject: "项目季度总结 Quarterly Review".to_owned(),
                    message_id: format!("<msg-3@{domain}>"),
                    in_reply_to: Some(format!("<root-0@{domain}>")),
                    references: vec![format!("<root-0@{domain}>")],
                    seen: false,
                    size_bytes: msg3_body.len() as u64 + 8_192,
                    attachments: vec![AttachmentMeta {
                        filename: "发票.pdf".to_owned(),
                        content_type: "application/pdf".to_owned(),
                        size_bytes: 8_192,
                    }],
                },
                body: msg3_body,
            },
        ];

        Self {
            account_id,
            email,
            messages: Mutex::new(messages),
        }
    }

    fn append(&self, folder: &str, message_id: String, outgoing: OutgoingMessage) -> MailRef {
        let mut messages = self.messages.lock().expect("synthetic mailbox lock");
        let reference = MailRef {
            account: Some(self.account_id.clone()),
            folder: folder.to_owned(),
            uid_validity: MAILBOX_EPOCH,
            uid: u32::try_from(messages.len() + 1).expect("synthetic mailbox UID"),
            remote_id: None,
        };
        let size_bytes = outgoing.body.len() as u64;
        messages.push(Message {
            envelope: Envelope {
                reference: reference.clone(),
                date: "2026-12-09T00:00:00Z".to_owned(),
                from: self.email.as_str().to_owned(),
                to: outgoing.to.iter().map(|a| a.as_str().to_owned()).collect(),
                cc: outgoing.cc.iter().map(|a| a.as_str().to_owned()).collect(),
                reply_to: None,
                subject: outgoing.subject,
                message_id,
                in_reply_to: outgoing.in_reply_to,
                references: outgoing.references,
                seen: false,
                size_bytes,
                attachments: Vec::new(),
            },
            body: outgoing.body,
        });
        reference
    }
}

fn folder_matches(stored: &str, requested: &str) -> bool {
    if stored.eq_ignore_ascii_case("inbox") && requested.eq_ignore_ascii_case("inbox") {
        true
    } else {
        stored == requested
    }
}

#[async_trait]
impl Mailbox for SyntheticMailbox {
    async fn list_folders(&self) -> Result<Vec<Folder>, MailError> {
        Ok(vec![
            Folder {
                id: "inbox".to_owned(),
                display_name: "INBOX".to_owned(),
                role: FolderRole::Inbox,
            },
            Folder {
                id: "drafts".to_owned(),
                display_name: "Drafts".to_owned(),
                role: FolderRole::Drafts,
            },
            Folder {
                id: "sent".to_owned(),
                display_name: "Sent".to_owned(),
                role: FolderRole::Sent,
            },
        ])
    }

    async fn search(&self, query: SearchQuery) -> Result<SearchPage, MailError> {
        let q_lower = query.query.as_deref().map(str::to_lowercase);
        let from_lower = query.from.as_deref().map(str::to_lowercase);
        let subject_lower = query.subject.as_deref().map(str::to_lowercase);

        let store = self.messages.lock().expect("synthetic mailbox lock");
        // Descending UID order (newest first).
        let mut matches = store.iter().rev().filter(|message| {
            let env = &message.envelope;
            if !folder_matches(&env.reference.folder, &query.folder) {
                return false;
            }
            if let Some(before_uid) = query.before_uid
                && env.reference.uid >= before_uid
            {
                return false;
            }
            if query.unseen_only && env.seen {
                return false;
            }
            if let Some(since) = &query.since_date
                && env.date_ymd().is_none_or(|d| d < since.as_str())
            {
                return false;
            }
            if let Some(before) = &query.before_date
                && env.date_ymd().is_none_or(|d| d >= before.as_str())
            {
                return false;
            }
            if let Some(from) = &from_lower
                && !env.from.to_lowercase().contains(from)
            {
                return false;
            }
            if let Some(subject) = &subject_lower
                && !env.subject.to_lowercase().contains(subject)
            {
                return false;
            }
            if let Some(text) = &q_lower {
                let hit = env.subject.to_lowercase().contains(text)
                    || env.from.to_lowercase().contains(text)
                    || env.to.iter().any(|a| a.to_lowercase().contains(text))
                    || env.cc.iter().any(|a| a.to_lowercase().contains(text));
                if !hit {
                    return false;
                }
            }
            true
        });

        let messages: Vec<_> = matches
            .by_ref()
            .take(query.limit)
            .map(|message| message.envelope.clone())
            .collect();
        let next_before_uid = matches
            .next()
            .and_then(|_| messages.last().map(|message| message.reference.uid));

        Ok(SearchPage {
            account: self.account_id.clone(),
            folder: query.folder,
            uid_validity: MAILBOX_EPOCH,
            messages,
            next_before_uid,
            next_page_token: None,
        })
    }

    async fn read(&self, reference: MailRef) -> Result<Message, MailError> {
        if reference.uid_validity != MAILBOX_EPOCH {
            return Err(MailError::StaleReference);
        }
        self.messages
            .lock()
            .expect("synthetic mailbox lock")
            .iter()
            .find(|message| {
                folder_matches(&message.envelope.reference.folder, &reference.folder)
                    && message.envelope.reference.uid_validity == reference.uid_validity
                    && message.envelope.reference.uid == reference.uid
            })
            .cloned()
            .ok_or(MailError::NotFound)
    }

    async fn create_draft(&self, outgoing: OutgoingMessage) -> Result<MailRef, MailError> {
        let id = Uuid::new_v4();
        let message_id = format!("<draft-{id}@{}>", self.email.domain());
        Ok(self.append("drafts", message_id, outgoing))
    }

    async fn deliver(
        &self,
        _operation_id: Uuid,
        message_id: &str,
        outgoing: OutgoingMessage,
    ) -> Delivery {
        // Reserved fixture address simulates SMTP acceptance followed by a lost reply.
        let reply_lost = outgoing
            .to
            .iter()
            .chain(&outgoing.cc)
            .chain(&outgoing.bcc)
            .any(|address| address.as_str() == "unknown@synthetic.invalid");
        self.append("sent", message_id.to_owned(), outgoing);
        if reply_lost {
            Delivery::Unknown
        } else {
            Delivery::Submitted
        }
    }
}
