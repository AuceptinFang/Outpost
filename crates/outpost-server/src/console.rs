//! Authenticated console API. Nothing in this module grants network access.
use crate::auth::Viewer;
use crate::devices::{Change, Changes};
use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use outpost_protocol::{HostError, Range, Target, parse_targets, resolved};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, Sqlite, SqliteConnection, SqlitePool, Transaction};
use std::{collections::BTreeSet, net::IpAddr, time::Duration};

const LOCAL_ISSUER: &str = "urn:outpost:local";
const AGREEMENT: &str = "v1";
/// Host names per report, and how long all their lookups may take together.
const MAX_HOSTS: usize = 16;
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

pub fn router() -> Router<SqlitePool> {
    Router::new()
        .merge(crate::devices::console_routes())
        .merge(crate::agent::routes())
        .route("/api/v1/console", get(snapshot))
        .route("/api/v1/audit", get(crate::audit::list))
        .route("/api/v1/settings", put(update_settings))
        .route("/api/v1/applications", post(submit))
        .route("/api/v1/applications/{id}/revoke", post(revoke))
        .route("/api/v1/users/{id}/status", put(user_status))
        .layer(DefaultBodyLimit::max(16384))
}

pub(crate) struct Error(pub StatusCode, pub &'static str);
pub(crate) type Api<T> = Result<T, Error>;

impl From<sqlx::Error> for Error {
    fn from(err: sqlx::Error) -> Self {
        eprintln!("console database error: {err}");
        Self(StatusCode::SERVICE_UNAVAILABLE, "unavailable")
    }
}
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        (self.0, self.1).into_response()
    }
}

#[derive(Serialize, Deserialize, FromRow)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    max_hours: u32,
    default_hours: u32,
    pub audit_minutes: u32,
    enrollment_open: bool,
    gateway_endpoint: String,
    gateway_public_key: String,
    revision: i64,
}

pub async fn settings(pool: &SqlitePool) -> Result<Settings, sqlx::Error> {
    sqlx::query_as("SELECT * FROM console_settings WHERE id=1")
        .fetch_one(pool)
        .await
}

#[derive(Serialize, FromRow)]
struct Application {
    id: i64,
    user_id: i64,
    reason: String,
    submitted_at: i64,
    expires_at: i64,
    invalidated_at: Option<i64>,
    agreement_version: String,
    #[sqlx(skip)]
    targets: Vec<String>,
    #[sqlx(skip)]
    hosts: Vec<Host>,
}
/// A submitted host name and the addresses it resolved to at that time.
#[derive(Serialize)]
struct Host {
    name: String,
    addresses: Vec<String>,
}
#[derive(Serialize, FromRow)]
struct User {
    id: i64,
    subject: String,
    local: bool,
    disabled_at: Option<i64>,
}
#[derive(Serialize, FromRow)]
struct Device {
    id: i64,
    user_id: i64,
    name: String,
    platform: String,
    last_seen_at: Option<i64>,
    online: bool,
    registered_at: i64,
    revoked_at: Option<i64>,
}
#[derive(Serialize, FromRow)]
struct Event {
    id: i64,
    occurred_at: i64,
    action: String,
    object_id: i64,
    actor_id: i64,
}
#[derive(Serialize)]
struct Snapshot {
    viewer: Viewer,
    version: &'static str,
    now: i64,
    agreement: &'static str,
    settings: Settings,
    applications: Vec<Application>,
    users: Vec<User>,
    devices: Vec<Device>,
    events: Vec<Event>,
    /// The viewer's unexpired agent tokens.
    agent_tokens: i64,
}

async fn snapshot(
    State(pool): State<SqlitePool>,
    Extension(viewer): Extension<Viewer>,
) -> Api<Json<Snapshot>> {
    let mut tx = pool.begin().await?;
    let scope = if viewer.admin {
        None
    } else {
        Some(viewer.id.ok_or(Error(StatusCode::FORBIDDEN, "forbidden"))?)
    };
    let settings = sqlx::query_as("SELECT * FROM console_settings WHERE id=1")
        .fetch_one(&mut *tx)
        .await?;
    let mut applications: Vec<Application> = sqlx::query_as(
        "SELECT * FROM applications WHERE ?1 IS NULL OR user_id=?1 ORDER BY id DESC",
    )
    .bind(scope)
    .fetch_all(&mut *tx)
    .await?;
    let targets: Vec<(i64, Vec<u8>, u8)> = sqlx::query_as(
        "SELECT application_id,network,prefix FROM application_targets t JOIN applications a ON a.id=t.application_id WHERE ?1 IS NULL OR a.user_id=?1 ORDER BY application_id DESC,network,prefix"
    ).bind(scope).fetch_all(&mut *tx).await?;
    for (id, network, prefix) in targets {
        let Some(range) = Range::from_bytes(&network, prefix) else {
            continue;
        };
        if let Ok(index) = applications.binary_search_by(|row| id.cmp(&row.id)) {
            applications[index].targets.push(range.to_string());
        }
    }
    let hosts: Vec<(i64, String, Vec<u8>)> = sqlx::query_as(
        "SELECT application_id,name,address FROM application_hosts h JOIN applications a ON a.id=h.application_id WHERE ?1 IS NULL OR a.user_id=?1 ORDER BY application_id DESC,name,address"
    ).bind(scope).fetch_all(&mut *tx).await?;
    for (id, name, address) in hosts {
        let Some(range) = Range::from_bytes(&address, 128) else {
            continue;
        };
        let Ok(index) = applications.binary_search_by(|row| id.cmp(&row.id)) else {
            continue;
        };
        let list = &mut applications[index].hosts;
        if list.last().is_none_or(|host| host.name != name) {
            list.push(Host {
                name,
                addresses: vec![],
            });
        }
        if let Some(host) = list.last_mut() {
            host.addresses.push(range.net().addr().to_string());
        }
    }
    let users =
        sqlx::query_as("SELECT id,subject,issuer=? AS local,disabled_at FROM users WHERE ?2 IS NULL OR id=?2 ORDER BY id")
            .bind(LOCAL_ISSUER).bind(scope)
            .fetch_all(&mut *tx)
            .await?;
    let devices = sqlx::query_as(
        "SELECT id,user_id,registered_at,revoked_at,name,platform,last_seen_at,
        (revoked_at IS NULL AND coalesce(online_until,0)>unixepoch()) AS online
        FROM devices WHERE ?1 IS NULL OR user_id=?1 ORDER BY id DESC",
    )
    .bind(scope)
    .fetch_all(&mut *tx)
    .await?;
    let events = sqlx::query_as("SELECT * FROM console_events WHERE ? ORDER BY id DESC LIMIT 200")
        .bind(viewer.admin)
        .fetch_all(&mut *tx)
        .await?;
    let now = sqlx::query_scalar("SELECT unixepoch()")
        .fetch_one(&mut *tx)
        .await?;
    let agent_tokens = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agent_tokens WHERE user_id=? AND expires_at>unixepoch()",
    )
    .bind(viewer.id)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(Snapshot {
        viewer,
        version: env!("CARGO_PKG_VERSION"),
        now,
        agreement: AGREEMENT,
        settings,
        applications,
        users,
        devices,
        events,
        agent_tokens,
    }))
}

async fn operator(conn: &mut SqliteConnection, viewer: &Viewer) -> Api<i64> {
    if !viewer.local {
        return sqlx::query_scalar("SELECT id FROM users WHERE id=? AND disabled_at IS NULL")
            .bind(viewer.id)
            .fetch_optional(conn)
            .await?
            .ok_or(Error(StatusCode::FORBIDDEN, "forbidden"));
    }
    sqlx::query("INSERT INTO users(issuer,subject) VALUES (?,'local') ON CONFLICT DO NOTHING")
        .bind(LOCAL_ISSUER)
        .execute(&mut *conn)
        .await?;
    sqlx::query_scalar(
        "SELECT id FROM users WHERE issuer=? AND subject='local' AND disabled_at IS NULL",
    )
    .bind(LOCAL_ISSUER)
    .fetch_optional(conn)
    .await?
    .ok_or(Error(StatusCode::FORBIDDEN, "forbidden"))
}

pub(crate) async fn finish(
    mut tx: Transaction<'_, Sqlite>,
    actor: i64,
    action: &str,
    object: i64,
) -> Api<StatusCode> {
    sqlx::query("INSERT INTO console_events(actor_id,action,object_id) VALUES(?,?,?)")
        .bind(actor)
        .bind(action)
        .bind(object)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn update_settings(
    Extension(changes): Extension<Changes>,
    Extension(viewer): Extension<Viewer>,
    State(pool): State<SqlitePool>,
    Json(s): Json<Settings>,
) -> Api<StatusCode> {
    if !viewer.admin {
        return Err(Error(StatusCode::FORBIDDEN, "forbidden"));
    }
    if !crate::devices::valid_gateway(&s.gateway_endpoint, &s.gateway_public_key) {
        return Err(Error(StatusCode::BAD_REQUEST, "invalidGateway"));
    }
    if !(1..=24).contains(&s.max_hours)
        || !(1..=s.max_hours).contains(&s.default_hours)
        || !(1..=1440).contains(&s.audit_minutes)
    {
        return Err(Error(StatusCode::BAD_REQUEST, "invalidSettings"));
    }
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let actor = operator(&mut tx, &viewer).await?;
    let gateway_changed: bool = sqlx::query_scalar(
        "SELECT gateway_endpoint<>? OR gateway_public_key<>? FROM console_settings WHERE id=1",
    )
    .bind(&s.gateway_endpoint)
    .bind(&s.gateway_public_key)
    .fetch_one(&mut *tx)
    .await?;
    let changed = sqlx::query(
        "UPDATE console_settings SET max_hours=?, default_hours=?, audit_minutes=?,
            enrollment_open=?, gateway_endpoint=?, gateway_public_key=?,
            revision=revision+1 WHERE id=1 AND revision=?",
    )
    .bind(s.max_hours)
    .bind(s.default_hours)
    .bind(s.audit_minutes)
    .bind(s.enrollment_open)
    .bind(s.gateway_endpoint)
    .bind(s.gateway_public_key)
    .bind(s.revision)
    .execute(&mut *tx)
    .await?;
    if changed.rows_affected() != 1 {
        return Err(Error(StatusCode::CONFLICT, "stale"));
    }
    if !s.enrollment_open {
        sqlx::query("DELETE FROM device_pairings")
            .execute(&mut *tx)
            .await?;
    }
    let status = finish(tx, actor, "settings", s.revision + 1).await?;
    if gateway_changed {
        changes.send(Change::Settings);
    }
    Ok(status)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Submission {
    targets: String,
    reason: String,
    hours: u32,
    accepted_version: String,
}

async fn submit(
    Extension(targets): Extension<crate::audit::Targets>,
    Extension(changes): Extension<Changes>,
    Extension(viewer): Extension<Viewer>,
    State(pool): State<SqlitePool>,
    Json(body): Json<Submission>,
) -> Api<StatusCode> {
    let mut blocks = BTreeSet::new();
    let mut names = vec![];
    for target in
        parse_targets(&body.targets).map_err(|_| Error(StatusCode::BAD_REQUEST, "invalidCidr"))?
    {
        match target {
            Target::Block(range) => {
                blocks.insert(range);
            }
            Target::Host(name) => names.push(name),
        }
    }
    if names.len() > MAX_HOSTS {
        return Err(Error(StatusCode::BAD_REQUEST, "invalidCidr"));
    }
    let reason = body.reason.trim();
    if reason.is_empty() || reason.chars().count() > 500 {
        return Err(Error(StatusCode::BAD_REQUEST, "invalidReason"));
    }
    if body.accepted_version != AGREEMENT {
        return Err(Error(StatusCode::BAD_REQUEST, "agreementRequired"));
    }
    // Resolve before the transaction so no lookup holds the database.
    let hosts = resolve(&names).await?;
    blocks.extend(hosts.iter().flat_map(|(_, found)| found.iter().copied()));
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let actor = operator(&mut tx, &viewer).await?;
    let max_hours: u32 = sqlx::query_scalar("SELECT max_hours FROM console_settings WHERE id=1")
        .fetch_one(&mut *tx)
        .await?;
    if !(1..=max_hours).contains(&body.hours) {
        return Err(Error(StatusCode::BAD_REQUEST, "invalidHours"));
    }
    let id=sqlx::query("INSERT INTO applications(user_id,reason,agreement_version,accepted_at,submitted_at,expires_at)
        VALUES(?,?,?,unixepoch(),unixepoch(),unixepoch()+?)")
        .bind(actor).bind(reason).bind(AGREEMENT).bind(body.hours*3600)
        .execute(&mut *tx).await?.last_insert_rowid();
    for block in blocks {
        sqlx::query(
            "INSERT INTO application_targets(application_id,network,last,prefix) VALUES(?,?,?,?)",
        )
        .bind(id)
        .bind(block.first_bytes().as_slice())
        .bind(block.last_bytes().as_slice())
        .bind(block.prefix())
        .execute(&mut *tx)
        .await?;
    }
    for (name, found) in &hosts {
        for block in found {
            sqlx::query("INSERT INTO application_hosts(application_id,name,address) VALUES(?,?,?)")
                .bind(id)
                .bind(name)
                .bind(block.first_bytes().as_slice())
                .execute(&mut *tx)
                .await?;
        }
    }
    crate::audit::report(&mut tx, targets, id, "submitted").await?;
    let status = finish(tx, actor, "submitted", id).await?;
    let _ = changes.send(Change::User(actor));
    Ok(status)
}

/// Resolve every name once. Only IPv4 answers can become report targets.
async fn resolve(names: &[String]) -> Api<Vec<(String, Vec<Range>)>> {
    let lookups = async {
        let mut hosts = vec![];
        for name in names {
            let found: Vec<IpAddr> = tokio::net::lookup_host((name.as_str(), 0))
                .await
                .map(|addresses| addresses.map(|a| a.ip()).collect())
                .unwrap_or_default();
            let blocks = resolved(found).map_err(|error| {
                Error(
                    StatusCode::BAD_REQUEST,
                    match error {
                        HostError::Unresolved => "unresolvedHost",
                        HostError::NotPublic => "privateHost",
                    },
                )
            })?;
            hosts.push((name.clone(), blocks));
        }
        Ok(hosts)
    };
    tokio::time::timeout(LOOKUP_TIMEOUT, lookups)
        .await
        .unwrap_or(Err(Error(StatusCode::BAD_REQUEST, "unresolvedHost")))
}

async fn revoke(
    Extension(targets): Extension<crate::audit::Targets>,
    Extension(changes): Extension<Changes>,
    Extension(viewer): Extension<Viewer>,
    State(pool): State<SqlitePool>,
    Path(id): Path<i64>,
) -> Api<StatusCode> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let actor = operator(&mut tx, &viewer).await?;
    let result=sqlx::query("UPDATE applications SET invalidated_at=unixepoch() WHERE id=? AND user_id=? AND invalidated_at IS NULL AND expires_at>unixepoch()")
        .bind(id).bind(actor).execute(&mut *tx).await?;
    if result.rows_affected() != 1 {
        return Err(Error(StatusCode::CONFLICT, "stale"));
    }
    crate::audit::report(&mut tx, targets, id, "revoked").await?;
    let status = finish(tx, actor, "revoked", id).await?;
    let _ = changes.send(Change::User(actor));
    Ok(status)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UserStatus {
    disabled: bool,
}

async fn user_status(
    Extension(changes): Extension<Changes>,
    Extension(viewer): Extension<Viewer>,
    State(pool): State<SqlitePool>,
    Path(id): Path<i64>,
    Json(body): Json<UserStatus>,
) -> Api<StatusCode> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let actor = operator(&mut tx, &viewer).await?;
    if !viewer.admin || actor == id {
        return Err(Error(StatusCode::FORBIDDEN, "forbidden"));
    }
    let changed = sqlx::query(
        "UPDATE users SET disabled_at=CASE WHEN ? THEN unixepoch() END
        WHERE id=? AND issuer<>? AND (disabled_at IS NULL)=?",
    )
    .bind(body.disabled)
    .bind(id)
    .bind(LOCAL_ISSUER)
    .bind(body.disabled)
    .execute(&mut *tx)
    .await?;
    if changed.rows_affected() != 1 {
        return Err(Error(StatusCode::CONFLICT, "stale"));
    }
    let status = finish(
        tx,
        actor,
        if body.disabled { "disabled" } else { "enabled" },
        id,
    )
    .await?;
    let _ = changes.send(Change::User(id));
    Ok(status)
}
