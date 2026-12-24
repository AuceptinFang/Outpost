//! Authenticated console API. Nothing in this module grants network access.
use crate::auth::Viewer;
use crate::devices::{Change, Changes};
use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, Path, Query, State},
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
const TARGETS_PER_REPORT: usize = 128;
const TARGETS_PER_DAY: i64 = 1024;
const REPORTS_PER_MINUTE: i64 = 20;
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

pub fn router() -> Router<SqlitePool> {
    Router::new()
        .merge(crate::devices::console_routes())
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
    username: Option<String>,
    local: bool,
    disabled_at: Option<i64>,
}
#[derive(Serialize, FromRow)]
struct Device {
    id: i64,
    user_id: i64,
    name: String,
    platform: String,
    last_sync_at: Option<i64>,
    last_proxy_at: Option<i64>,
    paused: bool,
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
    next: Cursors,
}

#[derive(Deserialize, PartialEq, Default)]
#[serde(rename_all = "lowercase")]
enum Section {
    #[default]
    All,
    Mine,
    Applications,
    Devices,
    Users,
    Events,
    Meta,
}

#[derive(Default, Deserialize)]
struct Page {
    #[serde(default)]
    section: Section,
    before: Option<i64>,
    limit: Option<usize>,
}

#[derive(Default, Serialize)]
struct Cursors {
    applications: Option<i64>,
    users: Option<i64>,
    devices: Option<i64>,
    events: Option<i64>,
}

fn cursor<T>(items: &mut Vec<T>, limit: usize, id: impl Fn(&T) -> i64) -> Option<i64> {
    if items.len() <= limit {
        return None;
    }
    items.truncate(limit);
    items.last().map(id)
}

async fn snapshot(
    State(pool): State<SqlitePool>,
    Extension(viewer): Extension<Viewer>,
    Query(page): Query<Page>,
) -> Api<Json<Snapshot>> {
    let limit = page.limit.unwrap_or(100);
    if !(1..=200).contains(&limit) {
        return Err(Error(StatusCode::BAD_REQUEST, "invalidLimit"));
    }
    let fetch = (limit + 1) as i64;
    let before = page.before.unwrap_or(i64::MAX);
    let mut next = Cursors::default();
    let mut tx = pool.begin().await?;
    let scope = if viewer.admin && (page.section != Section::Mine || viewer.local) {
        None
    } else {
        Some(viewer.id.ok_or(Error(StatusCode::FORBIDDEN, "forbidden"))?)
    };
    let settings = sqlx::query_as("SELECT * FROM console_settings WHERE id=1")
        .fetch_one(&mut *tx)
        .await?;
    let mut applications: Vec<Application> = vec![];
    if matches!(
        page.section,
        Section::All | Section::Mine | Section::Applications
    ) {
        let query = match scope {
            Some(id) => sqlx::query_as(
                "SELECT * FROM applications WHERE user_id=? AND id<? ORDER BY id DESC LIMIT ?",
            )
            .bind(id),
            None => {
                sqlx::query_as("SELECT * FROM applications WHERE id<? ORDER BY id DESC LIMIT ?")
            }
        };
        applications = query.bind(before).bind(fetch).fetch_all(&mut *tx).await?;
        next.applications = cursor(&mut applications, limit, |r| r.id);
    }
    if !applications.is_empty() {
        let ids =
            serde_json::to_string(&applications.iter().map(|r| r.id).collect::<Vec<_>>()).unwrap();
        let targets: Vec<(i64, Vec<u8>, u8)> = sqlx::query_as(
            "SELECT application_id,network,prefix FROM application_targets
             WHERE application_id IN (SELECT value FROM json_each(?))
             ORDER BY application_id DESC,network,prefix",
        )
        .bind(&ids)
        .fetch_all(&mut *tx)
        .await?;
        for (id, network, prefix) in targets {
            let Some(range) = Range::from_bytes(&network, prefix) else {
                continue;
            };
            if let Ok(index) = applications.binary_search_by(|row| id.cmp(&row.id)) {
                applications[index].targets.push(range.to_string());
            }
        }
        let hosts: Vec<(i64, String, Vec<u8>)> = sqlx::query_as(
            "SELECT application_id,name,address FROM application_hosts
             WHERE application_id IN (SELECT value FROM json_each(?))
             ORDER BY application_id DESC,name,address",
        )
        .bind(&ids)
        .fetch_all(&mut *tx)
        .await?;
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
    }
    let now: i64 = sqlx::query_scalar("SELECT unixepoch()")
        .fetch_one(&mut *tx)
        .await?;
    let mut devices: Vec<Device> = vec![];
    if matches!(page.section, Section::All | Section::Devices) {
        let query = match scope {
            Some(id) => sqlx::query_as(
                "SELECT id,user_id,registered_at,revoked_at,name,platform,last_sync_at,last_proxy_at,paused
                FROM devices WHERE user_id=? AND id<? ORDER BY id DESC LIMIT ?",
            )
            .bind(id),
            None => sqlx::query_as(
                "SELECT id,user_id,registered_at,revoked_at,name,platform,last_sync_at,last_proxy_at,paused
                FROM devices WHERE id<? ORDER BY id DESC LIMIT ?",
            ),
        };
        devices = query.bind(before).bind(fetch).fetch_all(&mut *tx).await?;
        next.devices = cursor(&mut devices, limit, |d| d.id);
    }
    let mut events: Vec<Event> = vec![];
    if viewer.admin && matches!(page.section, Section::All | Section::Events) {
        events = sqlx::query_as("SELECT * FROM console_events WHERE id<? ORDER BY id DESC LIMIT ?")
            .bind(before)
            .bind(fetch)
            .fetch_all(&mut *tx)
            .await?;
        next.events = cursor(&mut events, limit, |e| e.id);
    }
    let mut users: Vec<User> = if let Some(user) = scope {
        sqlx::query_as(
            "SELECT id,subject,username,issuer=? AS local,disabled_at FROM users WHERE id=?",
        )
        .bind(LOCAL_ISSUER)
        .bind(user)
        .fetch_all(&mut *tx)
        .await?
    } else if matches!(page.section, Section::All | Section::Users) {
        sqlx::query_as(
            "SELECT id,subject,username,issuer=? AS local,disabled_at FROM users WHERE id<? ORDER BY id DESC LIMIT ?",
        )
        .bind(LOCAL_ISSUER)
        .bind(before)
        .bind(fetch)
        .fetch_all(&mut *tx)
        .await?
    } else {
        // Hydrate only the accounts referenced by this page, including disabled accounts.
        let mut ids = BTreeSet::new();
        ids.extend(applications.iter().map(|r| r.user_id));
        ids.extend(devices.iter().map(|r| r.user_id));
        for e in &events {
            ids.insert(e.actor_id);
            if matches!(e.action.as_str(), "enabled" | "disabled") {
                ids.insert(e.object_id);
            }
        }
        sqlx::query_as(
            "SELECT id,subject,username,issuer=? AS local,disabled_at FROM users WHERE id IN (SELECT value FROM json_each(?))",
        )
        .bind(LOCAL_ISSUER)
        .bind(serde_json::to_string(&ids).unwrap())
        .fetch_all(&mut *tx)
        .await?
    };
    if matches!(page.section, Section::All | Section::Users) {
        next.users = cursor(&mut users, limit, |u| u.id);
    }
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
        next,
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
    mut tx: Transaction<'static, Sqlite>,
    changes: Changes,
    change: Change,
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
    // A disconnected HTTP caller must not cancel notification after commit.
    tokio::spawn(async move {
        tx.commit().await?;
        let _ = changes.send(change);
        Ok::<_, sqlx::Error>(())
    })
    .await
    .map_err(|_| Error(StatusCode::SERVICE_UNAVAILABLE, "unavailable"))??;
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
    let (gateway_changed, audit_changed): (bool, bool) = sqlx::query_as(
        "SELECT gateway_endpoint<>? OR gateway_public_key<>?, audit_minutes<>?
         FROM console_settings WHERE id=1",
    )
    .bind(&s.gateway_endpoint)
    .bind(&s.gateway_public_key)
    .bind(s.audit_minutes)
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
    if gateway_changed {
        return finish(
            tx,
            changes,
            Change::Settings,
            actor,
            "settings",
            s.revision + 1,
        )
        .await;
    }
    sqlx::query("INSERT INTO console_events(actor_id,action,object_id) VALUES(?,?,?)")
        .bind(actor)
        .bind("settings")
        .bind(s.revision + 1)
        .execute(&mut *tx)
        .await?;
    tokio::spawn(async move {
        tx.commit().await?;
        if audit_changed {
            changes.notify_gateway(Change::Settings);
        }
        Ok::<_, sqlx::Error>(())
    })
    .await
    .map_err(|_| Error(StatusCode::SERVICE_UNAVAILABLE, "unavailable"))??;
    Ok(StatusCode::NO_CONTENT)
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
    if names.len() > MAX_HOSTS || blocks.len() + names.len() > TARGETS_PER_REPORT {
        return Err(Error(StatusCode::BAD_REQUEST, "tooManyTargets"));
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
    if blocks.len() > TARGETS_PER_REPORT {
        return Err(Error(StatusCode::BAD_REQUEST, "tooManyTargets"));
    }
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let actor = operator(&mut tx, &viewer).await?;
    let max_hours: u32 = sqlx::query_scalar("SELECT max_hours FROM console_settings WHERE id=1")
        .fetch_one(&mut *tx)
        .await?;
    if !(1..=max_hours).contains(&body.hours) {
        return Err(Error(StatusCode::BAD_REQUEST, "invalidHours"));
    }
    // Count inside the write transaction. Expired/revoked overlays are still
    // sent for 24h, so revocation must not free their slots prematurely.
    let recent: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM applications WHERE user_id=? AND submitted_at>unixepoch()-60",
    )
    .bind(actor)
    .fetch_one(&mut *tx)
    .await?;
    if recent >= REPORTS_PER_MINUTE {
        return Err(Error(StatusCode::TOO_MANY_REQUESTS, "submissionRateLimit"));
    }
    let used: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM (SELECT 1 FROM applications a INDEXED BY applications_by_user
         JOIN application_targets t ON t.application_id=a.id
         WHERE a.user_id=? AND a.submitted_at>unixepoch()-86400 LIMIT ?)",
    )
    .bind(actor)
    .bind(TARGETS_PER_DAY)
    .fetch_one(&mut *tx)
    .await?;
    if used + blocks.len() as i64 > TARGETS_PER_DAY {
        return Err(Error(StatusCode::TOO_MANY_REQUESTS, "targetQuotaExceeded"));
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
    crate::audit::report(&mut tx, targets, id, actor, "submitted").await?;
    finish(tx, changes, Change::User(actor), actor, "submitted", id).await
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
    let owner: i64 = sqlx::query_scalar(
        "UPDATE applications SET invalidated_at=unixepoch()
         WHERE id=? AND (user_id=? OR ?) AND invalidated_at IS NULL AND expires_at>unixepoch()
         RETURNING user_id",
    )
    .bind(id)
    .bind(actor)
    .bind(viewer.admin)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(Error(StatusCode::CONFLICT, "stale"))?;
    crate::audit::report(&mut tx, targets, id, actor, "revoked").await?;
    finish(tx, changes, Change::User(owner), actor, "revoked", id).await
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
    finish(
        tx,
        changes,
        Change::User(id),
        actor,
        if body.disabled { "disabled" } else { "enabled" },
        id,
    )
    .await
}

#[tokio::test]
async fn pages_are_scoped_before_loading_targets() -> anyhow::Result<()> {
    let tmp = tempfile::tempdir()?;
    let db = crate::db::open(&tmp.path().join("pages.db")).await?;
    sqlx::raw_sql(
        "INSERT INTO users(issuer,subject) VALUES ('test','one'),('test','two');
         WITH RECURSIVE ids(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM ids WHERE i<205)
         INSERT INTO applications(id,user_id,reason,agreement_version,accepted_at,submitted_at,expires_at)
             SELECT i,1+i%2,'test','v1',0,1,10 FROM ids;
         INSERT INTO application_targets(application_id,network,last,prefix)
             SELECT id,x'00000000000000000000ffffc0000201',x'00000000000000000000ffffc0000201',128
             FROM applications;
         INSERT INTO application_hosts(application_id,name,address)
             SELECT application_id,'test.example',network FROM application_targets;"
    ).execute(&db).await?;
    let load = |admin, section, before, limit| {
        snapshot(
            State(db.clone()),
            Extension(Viewer {
                id: Some(1),
                subject: "one".into(),
                username: None,
                local: false,
                admin,
            }),
            Query(Page {
                section,
                before,
                limit,
            }),
        )
    };
    let Json(a) = load(false, Section::All, None, None).await.ok().unwrap();
    assert_eq!(a.applications.len(), 100);
    assert_eq!(a.users.len(), 1);
    assert_eq!(a.next.applications, Some(6));
    assert!(
        a.applications
            .iter()
            .all(|r| r.user_id == 1 && r.targets.len() == 1 && r.hosts.len() == 1)
    );
    let Json(b) = load(false, Section::Applications, a.next.applications, None)
        .await
        .ok()
        .unwrap();
    assert_eq!(
        b.applications.iter().map(|r| r.id).collect::<Vec<_>>(),
        vec![4, 2]
    );
    assert_eq!(b.next.applications, None);
    let Json(c) = load(true, Section::Mine, None, Some(1)).await.ok().unwrap();
    assert_eq!(c.applications[0].id, 204);
    let Json(d) = load(true, Section::Applications, None, Some(1))
        .await
        .ok()
        .unwrap();
    assert_eq!((d.applications[0].id, d.users[0].id), (205, 2));
    assert!(matches!(
        load(false, Section::All, None, Some(201)).await,
        Err(Error(StatusCode::BAD_REQUEST, _))
    ));
    Ok(())
}
