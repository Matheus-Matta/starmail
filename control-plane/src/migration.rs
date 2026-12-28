//! Mailbox migration from an external IMAP server into a tenant cell.
//!
//! The worker reads the source with the read-only IMAP client
//! ([`crate::imap`]) and writes into the cell with standard JMAP (RFC 8620,
//! RFC 8621): blob upload, then `Email/import` into the matching mailbox,
//! keeping flags and the received date. It signs in to the cell as the
//! user through the cell's recovery administrator (`user%admin`), so the
//! user's password is never needed, and the messages pass through the
//! worker's memory only: nothing is written to the control plane's
//! database except counters and per-folder checkpoints.

use std::{collections::BTreeMap, time::Duration};

use chrono::{DateTime, NaiveDateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::imap::Folder;

/// Messages larger than this are skipped (and counted), whatever the cell
/// would accept.
pub const MAX_MESSAGE_BYTES: u64 = 50 * 1024 * 1024;
/// A batch of bodies fetched and imported together.
pub const BATCH_MESSAGES: usize = 25;
pub const BATCH_BYTES: u64 = 16 * 1024 * 1024;
const MAX_JMAP_RESPONSE: usize = 8 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum DestinationError {
    #[error("cell request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("the cell refused the migration credentials")]
    Unauthorized,
    #[error("the cell answered HTTP {0}")]
    Status(u16),
    #[error("unexpected cell response: {0}")]
    Protocol(String),
}

/// Where each source folder's progress stands. Stored as JSON in
/// `mail_migrations.checkpoint`, keyed by the folder's raw name.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Checkpoint {
    #[serde(default)]
    pub folders: BTreeMap<String, FolderCheckpoint>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FolderCheckpoint {
    pub uid_validity: u32,
    /// Every message up to this UID was imported or skipped.
    pub last_uid: u32,
    #[serde(default)]
    pub done: bool,
}

/// Folders to copy, INBOX first, then by name; unselectable and excluded
/// ones are left out. `exclude` matches the decoded path (`a/b`), case
/// insensitively, and covers subfolders.
pub fn plan_folders(mut folders: Vec<Folder>, exclude: &[String]) -> Vec<Folder> {
    folders.retain(|folder| {
        let path = folder.display().to_lowercase();
        folder.selectable()
            && !exclude.iter().any(|excluded| {
                let excluded = excluded.trim_matches('/').to_lowercase();
                path == excluded || path.starts_with(&format!("{excluded}/"))
            })
    });
    folders.sort_by(|left, right| {
        right
            .is_inbox()
            .cmp(&left.is_inbox())
            .then_with(|| left.path.cmp(&right.path))
    });
    folders.dedup_by(|left, right| left.raw == right.raw);
    folders
}

/// The JMAP role of a source folder: from its special-use attribute
/// (RFC 6154), else from a well-known top-level name.
pub fn role(folder: &Folder) -> Option<&'static str> {
    if folder.is_inbox() {
        return Some("inbox");
    }
    for attribute in &folder.attributes {
        let role = match attribute.as_str() {
            "\\sent" => "sent",
            "\\drafts" => "drafts",
            "\\trash" => "trash",
            "\\junk" => "junk",
            "\\archive" => "archive",
            _ => continue,
        };
        return Some(role);
    }
    if folder.path.len() != 1 {
        return None;
    }
    match folder.path[0].to_lowercase().as_str() {
        "sent" | "sent items" | "sent messages" | "sent mail" => Some("sent"),
        "drafts" => Some("drafts"),
        "trash" | "deleted items" | "deleted messages" | "bin" => Some("trash"),
        "junk" | "spam" | "junk e-mail" | "junk email" => Some("junk"),
        "archive" | "archives" => Some("archive"),
        _ => None,
    }
}

/// JMAP keywords for IMAP flags. `\Recent` and `\Deleted` are dropped
/// (deleted messages are not copied at all); other keywords are kept when
/// JMAP can carry them.
pub fn keywords(flags: &[String]) -> Vec<String> {
    let mut out: Vec<String> = flags
        .iter()
        .filter_map(|flag| {
            let lower = flag.to_ascii_lowercase();
            match lower.as_str() {
                "\\seen" => Some("$seen".to_owned()),
                "\\answered" => Some("$answered".to_owned()),
                "\\flagged" => Some("$flagged".to_owned()),
                "\\draft" => Some("$draft".to_owned()),
                "\\recent" | "\\deleted" => None,
                _ if lower.starts_with('\\') => None,
                _ if (1..=255).contains(&lower.len())
                    && lower
                        .bytes()
                        .all(|byte| byte.is_ascii_graphic() && !b"(){]%*\"\\".contains(&byte)) =>
                {
                    Some(lower)
                }
                _ => None,
            }
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

pub fn is_deleted(flags: &[String]) -> bool {
    flags
        .iter()
        .any(|flag| flag.eq_ignore_ascii_case("\\deleted"))
}

/// An IMAP INTERNALDATE (`17-Jul-1996 02:44:25 -0700`) in UTC.
pub fn received_at(internal_date: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_str(internal_date.trim(), "%d-%b-%Y %H:%M:%S %z")
        .ok()
        .map(|date| date.with_timezone(&Utc))
        .or_else(|| {
            NaiveDateTime::parse_from_str(internal_date.trim(), "%d-%b-%Y %H:%M:%S")
                .ok()
                .map(|date| date.and_utc())
        })
}

pub struct ImportMessage {
    pub mailbox_id: String,
    pub keywords: Vec<String>,
    pub received_at: Option<DateTime<Utc>>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportOutcome {
    Imported,
    /// The cell refused this message (its reason); the migration goes on.
    Skipped(String),
    /// The mailbox is full: the migration stops.
    OverQuota,
}

/// Where messages are imported: a real cell over JMAP, or nowhere (the
/// mock provisioner, for tests and development without Docker).
pub enum Destination {
    Mock,
    Jmap(Box<JmapDestination>),
}

impl Destination {
    pub fn max_message_bytes(&self) -> u64 {
        match self {
            Self::Mock => MAX_MESSAGE_BYTES,
            Self::Jmap(jmap) => jmap.max_upload.min(MAX_MESSAGE_BYTES),
        }
    }

    /// The id of the mailbox a source folder lands in, created as needed.
    pub async fn mailbox_for(&mut self, folder: &Folder) -> Result<String, DestinationError> {
        match self {
            Self::Mock => Ok(format!("mock:{}", folder.display())),
            Self::Jmap(jmap) => jmap.mailbox_for(&folder.path, role(folder)).await,
        }
    }

    pub async fn import(
        &mut self,
        messages: Vec<ImportMessage>,
    ) -> Result<Vec<ImportOutcome>, DestinationError> {
        match self {
            Self::Mock => Ok(vec![ImportOutcome::Imported; messages.len()]),
            Self::Jmap(jmap) => jmap.import(messages).await,
        }
    }
}

#[derive(Debug, Clone)]
struct CellMailbox {
    id: String,
    name: String,
    parent_id: Option<String>,
    role: Option<String>,
}

pub struct JmapDestination {
    client: reqwest::Client,
    username: String,
    secret: String,
    api_url: String,
    upload_url: String,
    account_id: String,
    max_upload: u64,
    mailboxes: Vec<CellMailbox>,
}

const USING: [&str; 2] = ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"];

impl JmapDestination {
    /// Opens the user's account on the cell at `base_url` (the worker's
    /// management endpoint), signing in as `address%admin_user`.
    pub async fn open(
        base_url: &str,
        address: &str,
        admin_user: &str,
        admin_secret: &str,
    ) -> Result<Self, DestinationError> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(120))
            .connect_timeout(Duration::from_secs(10))
            .build()?;
        let base = base_url.trim_end_matches('/').to_owned();
        let username = format!("{address}%{admin_user}");
        let response = client
            .get(format!("{base}/.well-known/jmap"))
            .basic_auth(&username, Some(admin_secret))
            .send()
            .await?;
        let session = read_json(response).await?;
        let account_id = session
            .pointer("/primaryAccounts/urn:ietf:params:jmap:mail")
            .and_then(Value::as_str)
            .ok_or_else(|| DestinationError::Protocol("no mail account in session".to_owned()))?
            .to_owned();
        // The session names the cell's public URLs; the worker reaches the
        // cell on its management endpoint, so only the paths are kept.
        let api_url = rebase(&base, session_text(&session, "apiUrl")?);
        let upload_url =
            rebase(&base, session_text(&session, "uploadUrl")?).replace("{accountId}", &account_id);
        let max_upload = session
            .pointer("/capabilities/urn:ietf:params:jmap:core/maxSizeUpload")
            .and_then(Value::as_u64)
            .unwrap_or(MAX_MESSAGE_BYTES);
        let mut destination = Self {
            client,
            username,
            secret: admin_secret.to_owned(),
            api_url,
            upload_url,
            account_id,
            max_upload,
            mailboxes: Vec::new(),
        };
        destination.load_mailboxes().await?;
        Ok(destination)
    }

    async fn load_mailboxes(&mut self) -> Result<(), DestinationError> {
        let responses = self
            .call(json!([[
                "Mailbox/get",
                {"accountId": self.account_id, "ids": null,
                 "properties": ["id", "name", "parentId", "role"]},
                "m"
            ]]))
            .await?;
        let list = method_result(&responses, "Mailbox/get")?
            .get("list")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        self.mailboxes = list
            .iter()
            .filter_map(|mailbox| {
                Some(CellMailbox {
                    id: mailbox.get("id")?.as_str()?.to_owned(),
                    name: mailbox.get("name")?.as_str()?.to_owned(),
                    parent_id: mailbox
                        .get("parentId")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    role: mailbox
                        .get("role")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                })
            })
            .collect();
        Ok(())
    }

    async fn mailbox_for(
        &mut self,
        path: &[String],
        role: Option<&str>,
    ) -> Result<String, DestinationError> {
        if let Some(role) = role
            && let Some(existing) = self
                .mailboxes
                .iter()
                .find(|mailbox| mailbox.role.as_deref() == Some(role))
        {
            return Ok(existing.id.clone());
        }
        let mut parent: Option<String> = None;
        for segment in path {
            let existing = self
                .mailboxes
                .iter()
                .find(|mailbox| mailbox.parent_id == parent && mailbox.name == *segment)
                .map(|mailbox| mailbox.id.clone());
            let id = match existing {
                Some(id) => id,
                None => self.create_mailbox(segment, parent.as_deref()).await?,
            };
            parent = Some(id);
        }
        parent.ok_or_else(|| DestinationError::Protocol("empty folder path".to_owned()))
    }

    async fn create_mailbox(
        &mut self,
        name: &str,
        parent_id: Option<&str>,
    ) -> Result<String, DestinationError> {
        let responses = self
            .call(json!([[
                "Mailbox/set",
                {"accountId": self.account_id,
                 "create": {"new": {"name": name, "parentId": parent_id}}},
                "m"
            ]]))
            .await?;
        let result = method_result(&responses, "Mailbox/set")?;
        let id = result
            .pointer("/created/new/id")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                DestinationError::Protocol(format!(
                    "folder {name} was not created: {}",
                    result
                        .pointer("/notCreated/new/type")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown reason")
                ))
            })?
            .to_owned();
        self.mailboxes.push(CellMailbox {
            id: id.clone(),
            name: name.to_owned(),
            parent_id: parent_id.map(str::to_owned),
            role: None,
        });
        Ok(id)
    }

    async fn import(
        &mut self,
        messages: Vec<ImportMessage>,
    ) -> Result<Vec<ImportOutcome>, DestinationError> {
        let mut outcomes = vec![ImportOutcome::Imported; messages.len()];
        let mut emails = serde_json::Map::new();
        for (index, message) in messages.into_iter().enumerate() {
            let response = self
                .client
                .post(&self.upload_url)
                .basic_auth(&self.username, Some(&self.secret))
                .header(reqwest::header::CONTENT_TYPE, "message/rfc822")
                .body(message.body)
                .send()
                .await?;
            if response.status() == reqwest::StatusCode::PAYLOAD_TOO_LARGE {
                outcomes[index] = ImportOutcome::Skipped("tooLarge".to_owned());
                continue;
            }
            let blob = read_json(response).await?;
            let blob_id = blob
                .get("blobId")
                .and_then(Value::as_str)
                .ok_or_else(|| DestinationError::Protocol("upload without blobId".to_owned()))?;
            let mut email = json!({
                "blobId": blob_id,
                "mailboxIds": {message.mailbox_id: true},
                "keywords": message.keywords.iter().map(|keyword| (keyword.clone(), json!(true))).collect::<serde_json::Map<_, _>>(),
            });
            if let Some(received_at) = message.received_at {
                email["receivedAt"] =
                    json!(received_at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
            }
            emails.insert(format!("m{index}"), email);
        }
        if emails.is_empty() {
            return Ok(outcomes);
        }
        let responses = self
            .call(json!([[
                "Email/import",
                {"accountId": self.account_id, "emails": emails},
                "i"
            ]]))
            .await?;
        let result = method_result(&responses, "Email/import")?;
        if let Some(refused) = result.get("notCreated").and_then(Value::as_object) {
            for (key, error) in refused {
                let Some(index) = key
                    .strip_prefix('m')
                    .and_then(|index| index.parse::<usize>().ok())
                    .filter(|index| *index < outcomes.len())
                else {
                    continue;
                };
                let kind = error
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                outcomes[index] = if kind == "overQuota" {
                    ImportOutcome::OverQuota
                } else {
                    ImportOutcome::Skipped(kind.chars().take(60).collect())
                };
            }
        }
        Ok(outcomes)
    }

    async fn call(&self, method_calls: Value) -> Result<Vec<Value>, DestinationError> {
        let response = self
            .client
            .post(&self.api_url)
            .basic_auth(&self.username, Some(&self.secret))
            .json(&json!({"using": USING, "methodCalls": method_calls}))
            .send()
            .await?;
        let body = read_json(response).await?;
        body.get("methodResponses")
            .and_then(Value::as_array)
            .cloned()
            .ok_or_else(|| DestinationError::Protocol("missing methodResponses".to_owned()))
    }
}

fn session_text<'a>(session: &'a Value, field: &str) -> Result<&'a str, DestinationError> {
    session
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| DestinationError::Protocol(format!("session without {field}")))
}

/// `base` followed by the path (and query) of `url`.
fn rebase(base: &str, url: &str) -> String {
    let path = match url.find("://") {
        Some(scheme_end) => {
            let after = &url[scheme_end + 3..];
            after.find('/').map_or("/", |slash| &after[slash..])
        }
        None => url,
    };
    format!("{base}{path}")
}

fn method_result<'a>(responses: &'a [Value], method: &str) -> Result<&'a Value, DestinationError> {
    let response = responses
        .first()
        .and_then(Value::as_array)
        .ok_or_else(|| DestinationError::Protocol("empty methodResponses".to_owned()))?;
    match (response.first().and_then(Value::as_str), response.get(1)) {
        (Some(name), Some(result)) if name == method => Ok(result),
        (Some("error"), Some(error)) => Err(DestinationError::Protocol(format!(
            "{method} failed: {}",
            error
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
        ))),
        _ => Err(DestinationError::Protocol(format!(
            "unexpected answer to {method}"
        ))),
    }
}

async fn read_json(response: reqwest::Response) -> Result<Value, DestinationError> {
    let status = response.status();
    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
        return Err(DestinationError::Unauthorized);
    }
    if !status.is_success() {
        return Err(DestinationError::Status(status.as_u16()));
    }
    let bytes = response.bytes().await?;
    if bytes.len() > MAX_JMAP_RESPONSE {
        return Err(DestinationError::Protocol("response too large".to_owned()));
    }
    serde_json::from_slice(&bytes).map_err(|error| DestinationError::Protocol(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(path: &[&str], attributes: &[&str]) -> Folder {
        Folder {
            raw: path.join("/"),
            path: path.iter().map(|segment| (*segment).to_owned()).collect(),
            attributes: attributes.iter().map(|value| (*value).to_owned()).collect(),
        }
    }

    #[test]
    fn plans_folders_inbox_first_without_excluded_or_unselectable() {
        let planned = plan_folders(
            vec![
                folder(&["Archive"], &[]),
                folder(&["Spam"], &[]),
                folder(&["Spam", "Old"], &[]),
                folder(&["INBOX"], &[]),
                folder(&["[Gmail]"], &["\\noselect"]),
                folder(&["[Gmail]", "Sent Mail"], &["\\sent"]),
            ],
            &["spam".to_owned()],
        );
        let names: Vec<String> = planned.iter().map(Folder::display).collect();
        assert_eq!(names, vec!["INBOX", "Archive", "[Gmail]/Sent Mail"]);
    }

    #[test]
    fn maps_roles_from_attributes_then_names() {
        assert_eq!(role(&folder(&["INBOX"], &[])), Some("inbox"));
        assert_eq!(
            role(&folder(&["[Gmail]", "Sent Mail"], &["\\sent"])),
            Some("sent")
        );
        assert_eq!(role(&folder(&["Deleted Items"], &[])), Some("trash"));
        assert_eq!(role(&folder(&["Projects", "Sent"], &[])), None);
        assert_eq!(role(&folder(&["Projects"], &[])), None);
    }

    #[test]
    fn converts_flags_and_dates() {
        let flags: Vec<String> = [
            "\\Seen",
            "\\Recent",
            "$Forwarded",
            "\\Flagged",
            "Bad(word",
            "\\Custom",
        ]
        .iter()
        .map(|flag| (*flag).to_owned())
        .collect();
        assert_eq!(keywords(&flags), vec!["$flagged", "$forwarded", "$seen"]);
        assert!(is_deleted(&["\\Deleted".to_owned()]));
        assert_eq!(
            received_at("17-Jul-1996 02:44:25 -0700")
                .unwrap()
                .to_rfc3339(),
            "1996-07-17T09:44:25+00:00"
        );
        assert_eq!(
            received_at(" 7-Jan-2025 10:00:00 +0000")
                .unwrap()
                .to_rfc3339(),
            "2025-01-07T10:00:00+00:00"
        );
        assert!(received_at("yesterday").is_none());
    }

    #[test]
    fn rebases_session_urls_onto_the_management_endpoint() {
        assert_eq!(
            rebase("http://cell:8080", "https://mail.example.com/jmap/"),
            "http://cell:8080/jmap/"
        );
        assert_eq!(
            rebase(
                "http://cell:8080",
                "https://mail.example.com/jmap/upload/{accountId}/"
            ),
            "http://cell:8080/jmap/upload/{accountId}/"
        );
        assert_eq!(
            rebase("http://cell:8080", "/jmap/"),
            "http://cell:8080/jmap/"
        );
    }

    #[test]
    fn checkpoints_round_trip() {
        let mut checkpoint = Checkpoint::default();
        checkpoint.folders.insert(
            "INBOX".to_owned(),
            FolderCheckpoint {
                uid_validity: 7,
                last_uid: 42,
                done: false,
            },
        );
        let value = serde_json::to_value(&checkpoint).unwrap();
        assert_eq!(value["folders"]["INBOX"]["lastUid"], 42);
        assert_eq!(
            serde_json::from_value::<Checkpoint>(value).unwrap(),
            checkpoint
        );
    }
}
