//! SCIM 2.0 (RFC 7643, RFC 7644): the parts that need no database. Filters,
//! the User representation and how a request body turns into changes.
//!
//! Written from the RFCs. A SCIM User is a mailbox: `userName` is its
//! address, `active` its enabled state. Attributes the service does not keep
//! (titles, phone numbers, the enterprise extension) are accepted and
//! ignored, so identity providers that send everything they have still work.

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{Map, Value, json};
use uuid::Uuid;

pub const USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
pub const LIST_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
pub const ERROR_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:Error";
pub const PATCH_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
pub const CONTENT_TYPE: &str = "application/scim+json";

/// Most results one page of `GET /Users` returns.
pub const MAX_RESULTS: i64 = 200;
/// Most operations one PATCH request may carry.
pub const MAX_OPERATIONS: usize = 100;

/// A SCIM error (RFC 7644 3.12).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub status: u16,
    pub scim_type: Option<&'static str>,
    pub detail: String,
}

impl Problem {
    pub fn new(status: u16, scim_type: Option<&'static str>, detail: impl Into<String>) -> Self {
        Self {
            status,
            scim_type,
            detail: detail.into(),
        }
    }

    pub fn bad(scim_type: &'static str, detail: impl Into<String>) -> Self {
        Self::new(400, Some(scim_type), detail)
    }

    pub fn body(&self) -> Value {
        let mut body = json!({
            "schemas": [ERROR_SCHEMA],
            "status": self.status.to_string(),
            "detail": self.detail,
        });
        if let Some(scim_type) = self.scim_type {
            body["scimType"] = Value::from(scim_type);
        }
        body
    }
}

// ------------------------------------------------------------------ filters

/// The filters `GET /Users` understands: one equality on an attribute
/// identity providers look users up by (RFC 7644 3.4.2.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Filter {
    UserName(String),
    ExternalId(String),
    Id(String),
    Email(String),
    DisplayName(String),
    Active(bool),
}

/// Attribute names are case-insensitive and may carry the schema URN.
fn attribute_key(path: &str) -> String {
    let lower = path.trim().to_ascii_lowercase();
    let prefix = format!("{}:", USER_SCHEMA.to_ascii_lowercase());
    lower
        .strip_prefix(&prefix)
        .map(str::to_owned)
        .unwrap_or(lower)
}

pub fn parse_filter(input: &str) -> Result<Filter, Problem> {
    let unsupported = || {
        Problem::bad(
            "invalidFilter",
            "supported filters: userName, externalId, id, emails.value, displayName or active, with eq",
        )
    };
    let input = input.trim();
    if input.len() > 1024 {
        return Err(unsupported());
    }
    // The attribute ends at the first space outside a value filter such as
    // emails[type eq "work"].
    let mut depth = 0_i32;
    let mut end = None;
    for (index, character) in input.char_indices() {
        match character {
            '[' => depth += 1,
            ']' => depth -= 1,
            ' ' if depth == 0 => {
                end = Some(index);
                break;
            }
            _ => {}
        }
    }
    let end = end.ok_or_else(unsupported)?;
    let (attribute, rest) = input.split_at(end);
    let rest = rest.trim_start();
    let (operator, value) = rest.split_once(' ').ok_or_else(unsupported)?;
    if !operator.eq_ignore_ascii_case("eq") {
        return Err(unsupported());
    }
    let value: Value = serde_json::from_str(value.trim()).map_err(|_| unsupported())?;
    let key = attribute_key(attribute);
    let key = match key.split_once('[') {
        // emails[type eq "work"].value: any email of the user is its address.
        Some(("emails", tail)) if tail.ends_with("].value") => "emails.value".to_owned(),
        Some(_) => return Err(unsupported()),
        None => key,
    };
    let text = || value.as_str().map(str::to_owned).ok_or_else(unsupported);
    match key.as_str() {
        "username" => Ok(Filter::UserName(text()?)),
        "externalid" => Ok(Filter::ExternalId(text()?)),
        "id" => Ok(Filter::Id(text()?)),
        "emails" | "emails.value" => Ok(Filter::Email(text()?)),
        "displayname" => Ok(Filter::DisplayName(text()?)),
        "active" => value.as_bool().map(Filter::Active).ok_or_else(unsupported),
        _ => Err(unsupported()),
    }
}

// ------------------------------------------------------------------ changes

/// What a request asks to change on a user. `Some(None)` clears a value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Changes {
    pub user_name: Option<String>,
    pub active: Option<bool>,
    pub display_name: Option<Option<String>>,
    pub external_id: Option<Option<String>>,
    pub given_name: Option<Option<String>>,
    pub family_name: Option<Option<String>>,
    pub formatted_name: Option<Option<String>>,
    pub password: Option<String>,
}

impl Changes {
    /// The display name to keep: the one given, else the formatted name, else
    /// given and family names joined.
    pub fn derived_display_name(&self) -> Option<String> {
        if let Some(Some(name)) = &self.display_name {
            return Some(name.clone());
        }
        if let Some(Some(name)) = &self.formatted_name {
            return Some(name.clone());
        }
        let parts: Vec<&str> = [&self.given_name, &self.family_name]
            .into_iter()
            .filter_map(|part| part.as_ref().and_then(|value| value.as_deref()))
            .collect();
        (!parts.is_empty()).then(|| parts.join(" "))
    }
}

fn optional_text(value: &Value, attribute: &str) -> Result<Option<String>, Problem> {
    match value {
        Value::Null => Ok(None),
        Value::String(text) => {
            let text = text.trim();
            Ok((!text.is_empty()).then(|| text.to_owned()))
        }
        _ => Err(Problem::bad(
            "invalidValue",
            format!("{attribute} must be a string"),
        )),
    }
}

/// Booleans, and the strings "True"/"False" some providers send.
fn boolean(value: &Value) -> Result<bool, Problem> {
    match value {
        Value::Bool(flag) => Ok(*flag),
        Value::String(text) if text.eq_ignore_ascii_case("true") => Ok(true),
        Value::String(text) if text.eq_ignore_ascii_case("false") => Ok(false),
        _ => Err(Problem::bad("invalidValue", "active must be a boolean")),
    }
}

fn object_get<'a>(object: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    object
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value)
}

/// Sets one attribute (by its lower-case path) from a value. Paths the
/// service does not keep are ignored.
fn set(changes: &mut Changes, key: &str, value: &Value) -> Result<(), Problem> {
    match key {
        "username" => {
            changes.user_name = optional_text(value, "userName")?;
        }
        "active" => changes.active = Some(boolean(value)?),
        "displayname" => changes.display_name = Some(optional_text(value, "displayName")?),
        "externalid" => changes.external_id = Some(optional_text(value, "externalId")?),
        "password" => {
            changes.password = optional_text(value, "password")?;
        }
        "name.givenname" => changes.given_name = Some(optional_text(value, "name.givenName")?),
        "name.familyname" => {
            changes.family_name = Some(optional_text(value, "name.familyName")?);
        }
        "name.formatted" => {
            changes.formatted_name = Some(optional_text(value, "name.formatted")?);
        }
        "name" => match value {
            Value::Object(name) => {
                for (sub, sub_value) in name {
                    set(
                        changes,
                        &format!("name.{}", sub.to_ascii_lowercase()),
                        sub_value,
                    )?;
                }
            }
            Value::Null => {
                changes.given_name = Some(None);
                changes.family_name = Some(None);
                changes.formatted_name = Some(None);
            }
            _ => return Err(Problem::bad("invalidValue", "name must be an object")),
        },
        _ => {}
    }
    Ok(())
}

/// A whole user, as POST and PUT send it. With `replace`, attributes left
/// out are cleared (PUT), except `active` and `password`, which stay as
/// they are.
pub fn user_changes(body: &Value, replace: bool) -> Result<Changes, Problem> {
    let object = body
        .as_object()
        .ok_or_else(|| Problem::bad("invalidSyntax", "the body must be a JSON object"))?;
    let mut changes = Changes::default();
    if replace {
        changes.display_name = Some(None);
        changes.external_id = Some(None);
        changes.given_name = Some(None);
        changes.family_name = Some(None);
        changes.formatted_name = Some(None);
    }
    for (key, value) in object {
        let key = attribute_key(key);
        if key == "schemas" || key == "id" || key == "meta" {
            continue;
        }
        set(&mut changes, &key, value)?;
    }
    if changes.user_name.is_none() {
        return Err(Problem::bad("invalidValue", "userName is required"));
    }
    Ok(changes)
}

/// A PatchOp request (RFC 7644 3.5.2).
pub fn patch_changes(body: &Value) -> Result<Changes, Problem> {
    let schemas_ok = body
        .get("schemas")
        .and_then(Value::as_array)
        .is_some_and(|schemas| schemas.iter().any(|schema| schema == PATCH_SCHEMA));
    if !schemas_ok {
        return Err(Problem::bad(
            "invalidSyntax",
            format!("schemas must contain {PATCH_SCHEMA}"),
        ));
    }
    let operations = body
        .as_object()
        .and_then(|object| object_get(object, "Operations"))
        .and_then(Value::as_array)
        .filter(|operations| !operations.is_empty())
        .ok_or_else(|| Problem::bad("invalidSyntax", "Operations must be a non-empty array"))?;
    if operations.len() > MAX_OPERATIONS {
        return Err(Problem::new(
            413,
            None,
            format!("at most {MAX_OPERATIONS} operations per request"),
        ));
    }
    let mut changes = Changes::default();
    for operation in operations {
        let operation = operation
            .as_object()
            .ok_or_else(|| Problem::bad("invalidSyntax", "each operation must be an object"))?;
        let op = object_get(operation, "op")
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase)
            .ok_or_else(|| Problem::bad("invalidSyntax", "each operation needs op"))?;
        let path = match object_get(operation, "path") {
            None | Some(Value::Null) => None,
            Some(Value::String(path)) => Some(attribute_key(path)),
            Some(_) => return Err(Problem::bad("invalidPath", "path must be a string")),
        };
        let value = object_get(operation, "value").unwrap_or(&Value::Null);
        match (op.as_str(), path) {
            ("add" | "replace", Some(path)) => set(&mut changes, &path, value)?,
            ("add" | "replace", None) => {
                let object = value.as_object().ok_or_else(|| {
                    Problem::bad(
                        "invalidValue",
                        "an operation without path needs an object value",
                    )
                })?;
                for (key, value) in object {
                    set(&mut changes, &attribute_key(key), value)?;
                }
            }
            ("remove", None) => {
                return Err(Problem::bad("noTarget", "remove needs a path"));
            }
            ("remove", Some(path)) => match path.as_str() {
                "username" => {
                    return Err(Problem::bad("mutability", "userName cannot be removed"));
                }
                "active" | "password" => {
                    return Err(Problem::bad(
                        "mutability",
                        format!("{path} cannot be removed"),
                    ));
                }
                _ => set(&mut changes, &path, &Value::Null)?,
            },
            _ => {
                return Err(Problem::bad(
                    "invalidSyntax",
                    "op must be add, replace or remove",
                ));
            }
        }
    }
    Ok(changes)
}

// ------------------------------------------------------------------ resources

/// A mailbox as SCIM sees it.
#[derive(Debug, Clone)]
pub struct UserRecord {
    pub id: Uuid,
    pub address: String,
    pub display_name: Option<String>,
    pub external_id: Option<String>,
    pub given_name: Option<String>,
    pub family_name: Option<String>,
    pub active: bool,
    pub version: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

pub fn etag(version: i64) -> String {
    format!("W/\"{version}\"")
}

/// Does an If-Match header allow writing at `version`? Absent means yes.
pub fn if_match_allows(header: Option<&str>, version: i64) -> bool {
    let Some(header) = header else {
        return true;
    };
    header.split(',').any(|candidate| {
        let candidate = candidate.trim();
        candidate == "*"
            || candidate.trim_start_matches("W/").trim_matches('"') == version.to_string()
    })
}

pub fn user_resource(user: &UserRecord, base: &str) -> Value {
    let mut resource = json!({
        "schemas": [USER_SCHEMA],
        "id": user.id,
        "userName": user.address,
        "active": user.active,
        "emails": [{"value": user.address, "type": "work", "primary": true}],
        "meta": {
            "resourceType": "User",
            "created": user.created_at.to_rfc3339_opts(SecondsFormat::Millis, true),
            "lastModified": user.updated_at.to_rfc3339_opts(SecondsFormat::Millis, true),
            "location": format!("{base}/Users/{}", user.id),
            "version": etag(user.version),
        },
    });
    if let Some(external_id) = &user.external_id {
        resource["externalId"] = Value::from(external_id.as_str());
    }
    if let Some(display_name) = &user.display_name {
        resource["displayName"] = Value::from(display_name.as_str());
    }
    let mut name = Map::new();
    if let Some(given) = &user.given_name {
        name.insert("givenName".into(), Value::from(given.as_str()));
    }
    if let Some(family) = &user.family_name {
        name.insert("familyName".into(), Value::from(family.as_str()));
    }
    if !name.is_empty() {
        resource["name"] = Value::Object(name);
    }
    resource
}

pub fn list_response(resources: Vec<Value>, total: i64, start_index: i64) -> Value {
    json!({
        "schemas": [LIST_SCHEMA],
        "totalResults": total,
        "startIndex": start_index,
        "itemsPerPage": resources.len(),
        "Resources": resources,
    })
}

/// RFC 7643 5.
pub fn service_provider_config(base: &str) -> Value {
    json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
        "documentationUri": "https://datatracker.ietf.org/doc/html/rfc7644",
        "patch": {"supported": true},
        "bulk": {"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
        "filter": {"supported": true, "maxResults": MAX_RESULTS},
        "changePassword": {"supported": true},
        "sort": {"supported": false},
        "etag": {"supported": true},
        "authenticationSchemes": [{
            "type": "oauthbearertoken",
            "name": "Bearer token",
            "description": "A tenant SCIM token, sent as Authorization: Bearer",
            "primary": true
        }],
        "meta": {"resourceType": "ServiceProviderConfig", "location": format!("{base}/ServiceProviderConfig")}
    })
}

pub fn resource_types(base: &str) -> Value {
    json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
        "id": "User",
        "name": "User",
        "endpoint": "/Users",
        "description": "A mailbox of the tenant; userName is its address",
        "schema": USER_SCHEMA,
        "meta": {"resourceType": "ResourceType", "location": format!("{base}/ResourceTypes/User")}
    })
}

fn attribute(name: &str, kind: &str, extra: Value) -> Value {
    let mut attribute = json!({
        "name": name,
        "type": kind,
        "multiValued": false,
        "required": false,
        "caseExact": false,
        "mutability": "readWrite",
        "returned": "default",
        "uniqueness": "none",
    });
    if let (Some(target), Some(extra)) = (attribute.as_object_mut(), extra.as_object()) {
        for (key, value) in extra {
            target.insert(key.clone(), value.clone());
        }
    }
    attribute
}

/// The User schema as this service keeps it (RFC 7643 7).
pub fn user_schema(base: &str) -> Value {
    json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Schema"],
        "id": USER_SCHEMA,
        "name": "User",
        "description": "A mailbox of the tenant",
        "attributes": [
            attribute("userName", "string", json!({
                "required": true, "mutability": "immutable", "uniqueness": "server",
                "description": "The mailbox address, on a verified domain of the tenant"
            })),
            attribute("externalId", "string", json!({"caseExact": true})),
            attribute("displayName", "string", json!({})),
            attribute("name", "complex", json!({"subAttributes": [
                attribute("givenName", "string", json!({})),
                attribute("familyName", "string", json!({})),
                attribute("formatted", "string", json!({"returned": "never"})),
            ]})),
            attribute("active", "boolean", json!({})),
            attribute("password", "string", json!({"mutability": "writeOnly", "returned": "never"})),
            attribute("emails", "complex", json!({
                "multiValued": true, "mutability": "readOnly",
                "description": "The mailbox address; change userName instead"
            })),
        ],
        "meta": {"resourceType": "Schema", "location": format!("{base}/Schemas/{USER_SCHEMA}")}
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_identity_providers_send() {
        assert_eq!(
            parse_filter(r#"userName eq "Alice@Acme.example""#).unwrap(),
            Filter::UserName("Alice@Acme.example".into())
        );
        assert_eq!(
            parse_filter(r#"USERNAME EQ "a@b.c""#).unwrap(),
            Filter::UserName("a@b.c".into())
        );
        assert_eq!(
            parse_filter(&format!(r#"{USER_SCHEMA}:userName eq "a@b.c""#)).unwrap(),
            Filter::UserName("a@b.c".into())
        );
        assert_eq!(
            parse_filter(r#"externalId eq "00u1 \"x\"""#).unwrap(),
            Filter::ExternalId("00u1 \"x\"".into())
        );
        assert_eq!(
            parse_filter(r#"emails[type eq "work"].value eq "a@b.c""#).unwrap(),
            Filter::Email("a@b.c".into())
        );
        assert_eq!(
            parse_filter(r#"emails.value eq "a@b.c""#).unwrap(),
            Filter::Email("a@b.c".into())
        );
        assert_eq!(
            parse_filter("active eq false").unwrap(),
            Filter::Active(false)
        );
        for bad in [
            "",
            "userName",
            r#"userName co "a""#,
            r#"userName eq "a" and active eq true"#,
            r#"title eq "x""#,
            "userName eq 3",
            r#"active eq "yes""#,
            r#"phoneNumbers[type eq "work"].value eq "1""#,
            r#"userName eq "unterminated"#,
        ] {
            let error = parse_filter(bad).unwrap_err();
            assert_eq!(
                (error.status, error.scim_type),
                (400, Some("invalidFilter")),
                "{bad}"
            );
        }
    }

    #[test]
    fn post_and_put_read_a_whole_user() {
        let body = json!({
            "schemas": [USER_SCHEMA],
            "UserName": "alice@acme.example",
            "externalId": "00u1",
            "name": {"givenName": "Alice", "familyName": "Liddell", "formatted": "Alice L."},
            "active": true,
            "password": "Sup3r-Secret-Passw0rd",
            "title": "Engineer",
            "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {"department": "R&D"},
            "emails": [{"value": "alice@acme.example", "primary": true}]
        });
        let changes = user_changes(&body, false).unwrap();
        assert_eq!(changes.user_name.as_deref(), Some("alice@acme.example"));
        assert_eq!(changes.external_id, Some(Some("00u1".into())));
        assert_eq!(changes.given_name, Some(Some("Alice".into())));
        assert_eq!(changes.active, Some(true));
        assert_eq!(changes.password.as_deref(), Some("Sup3r-Secret-Passw0rd"));
        assert_eq!(changes.display_name, None);
        assert_eq!(changes.derived_display_name().as_deref(), Some("Alice L."));

        let replaced = user_changes(&json!({"userName": "alice@acme.example"}), true).unwrap();
        assert_eq!(replaced.display_name, Some(None));
        assert_eq!(replaced.external_id, Some(None));
        assert_eq!(replaced.given_name, Some(None));
        assert_eq!(replaced.active, None, "PUT without active leaves it");
        assert_eq!(replaced.derived_display_name(), None);

        let joined = user_changes(
            &json!({"userName": "b@acme.example", "name": {"givenName": "Bob", "familyName": "Ross"}}),
            false,
        )
        .unwrap();
        assert_eq!(joined.derived_display_name().as_deref(), Some("Bob Ross"));

        assert_eq!(
            user_changes(&json!({}), false).unwrap_err().scim_type,
            Some("invalidValue")
        );
        assert_eq!(
            user_changes(&json!({"userName": "a@b.c", "displayName": 3}), false)
                .unwrap_err()
                .scim_type,
            Some("invalidValue")
        );
        assert!(user_changes(&json!([1]), false).is_err());
    }

    fn patch(operations: Value) -> Result<Changes, Problem> {
        patch_changes(&json!({"schemas": [PATCH_SCHEMA], "Operations": operations}))
    }

    #[test]
    fn patch_follows_rfc_7644_and_common_provider_habits() {
        // Okta: replace without path, value object.
        let okta = patch(json!([{"op": "replace", "value": {"active": false}}])).unwrap();
        assert_eq!(okta.active, Some(false));
        // Entra ID: capitalised op, path, string booleans.
        let entra = patch(json!([
            {"op": "Replace", "path": "active", "value": "False"},
            {"op": "Add", "path": "displayName", "value": "Alice Liddell"},
            {"op": "Replace", "path": "name.familyName", "value": "Liddell"},
            {"op": "Replace", "path": "urn:ietf:params:scim:schemas:core:2.0:User:externalId", "value": "e-1"},
            {"op": "Add", "path": "title", "value": "ignored"},
            {"op": "Replace", "path": "emails[type eq \"work\"].value", "value": "ignored@acme.example"}
        ]))
        .unwrap();
        assert_eq!(entra.active, Some(false));
        assert_eq!(entra.display_name, Some(Some("Alice Liddell".into())));
        assert_eq!(entra.family_name, Some(Some("Liddell".into())));
        assert_eq!(entra.external_id, Some(Some("e-1".into())));
        assert_eq!(entra.user_name, None);

        let removed = patch(json!([
            {"op": "remove", "path": "externalId"},
            {"op": "remove", "path": "name"}
        ]))
        .unwrap();
        assert_eq!(removed.external_id, Some(None));
        assert_eq!(removed.given_name, Some(None));

        let password =
            patch(json!([{"op": "replace", "path": "password", "value": "N3w-Secret-Passw0rd"}]))
                .unwrap();
        assert_eq!(password.password.as_deref(), Some("N3w-Secret-Passw0rd"));

        for (operations, scim_type) in [
            (json!([{"op": "remove"}]), "noTarget"),
            (json!([{"op": "remove", "path": "userName"}]), "mutability"),
            (json!([{"op": "remove", "path": "active"}]), "mutability"),
            (
                json!([{"op": "move", "path": "active", "value": true}]),
                "invalidSyntax",
            ),
            (
                json!([{"op": "replace", "path": "active", "value": "maybe"}]),
                "invalidValue",
            ),
            (json!([{"op": "replace", "value": "x"}]), "invalidValue"),
            (json!([{"path": "active"}]), "invalidSyntax"),
            (json!([]), "invalidSyntax"),
        ] {
            assert_eq!(
                patch(operations.clone()).unwrap_err().scim_type,
                Some(scim_type),
                "{operations}"
            );
        }
        assert_eq!(
            patch_changes(&json!({"Operations": [{"op": "replace", "value": {"active": true}}]}))
                .unwrap_err()
                .scim_type,
            Some("invalidSyntax"),
            "the PatchOp schema is required"
        );
        let many: Vec<Value> = (0..=MAX_OPERATIONS)
            .map(|_| json!({"op": "add", "path": "title", "value": "x"}))
            .collect();
        assert_eq!(patch(Value::Array(many)).unwrap_err().status, 413);
    }

    #[test]
    fn etags_and_resources() {
        assert!(if_match_allows(None, 3));
        assert!(if_match_allows(Some("W/\"3\""), 3));
        assert!(if_match_allows(Some("\"3\""), 3));
        assert!(if_match_allows(Some("*"), 3));
        assert!(if_match_allows(Some("W/\"2\", W/\"3\""), 3));
        assert!(!if_match_allows(Some("W/\"2\""), 3));

        let now = Utc::now();
        let user = UserRecord {
            id: Uuid::nil(),
            address: "alice@acme.example".into(),
            display_name: Some("Alice".into()),
            external_id: None,
            given_name: Some("Alice".into()),
            family_name: None,
            active: true,
            version: 4,
            created_at: now,
            updated_at: now,
        };
        let resource = user_resource(&user, "/scim/v2/tenants/t");
        assert_eq!(resource["userName"], "alice@acme.example");
        assert_eq!(resource["meta"]["version"], "W/\"4\"");
        assert_eq!(
            resource["meta"]["location"],
            format!("/scim/v2/tenants/t/Users/{}", Uuid::nil())
        );
        assert_eq!(resource["name"], json!({"givenName": "Alice"}));
        assert!(resource.get("externalId").is_none() && resource.get("password").is_none());
        let problem = Problem::bad("uniqueness", "taken").body();
        assert_eq!(problem["status"], "400");
        assert_eq!(problem["scimType"], "uniqueness");
    }
}
