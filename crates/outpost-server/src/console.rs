//! Local operator API. Nothing in this module grants network access.
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode, header, uri::Authority},
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use outpost_protocol::parse_targets;
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, Sqlite, SqliteConnection, SqlitePool, Transaction};
use std::net::Ipv4Addr;

const LOCAL_ISSUER: &str = "urn:outpost:local";
const AGREEMENT: &str = "v1";

pub fn router() -> Router<SqlitePool> {
    Router::new()
        .route("/api/v1/console", get(snapshot))
        .route("/api/v1/settings", put(update_settings))
        .route("/api/v1/applications", post(submit))
        .route("/api/v1/applications/{id}/revoke", post(revoke))
        .route("/api/v1/users/{id}/status", put(user_status))
        .layer(DefaultBodyLimit::max(16384))
        .layer(middleware::from_fn(local_only))
}

async fn local_only(req: axum::extract::Request, next: middleware::Next) -> Response {
    let headers = req.headers();
    if !local_request(headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let mut response = next.run(req).await;
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}

fn local_request(headers: &HeaderMap) -> bool {
    let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Ok(authority) = host.parse::<Authority>() else {
        return false;
    };
    matches!(authority.host(), "127.0.0.1" | "localhost")
        && headers.get("x-outpost-console").is_some_and(|v| v == "1")
        && headers
            .get(header::ORIGIN)
            .is_none_or(|v| *v == format!("http://{host}"))
}

struct Error(StatusCode, &'static str);
type Api<T> = Result<T, Error>;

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
    version: &'static str,
    now: i64,
    agreement: &'static str,
    settings: Settings,
    applications: Vec<Application>,
    users: Vec<User>,
    devices: Vec<Device>,
    events: Vec<Event>,
}

async fn snapshot(State(pool): State<SqlitePool>) -> Api<Json<Snapshot>> {
    let mut tx = pool.begin().await?;
    let settings = sqlx::query_as("SELECT * FROM console_settings WHERE id=1")
        .fetch_one(&mut *tx)
        .await?;
    let mut applications: Vec<Application> =
        sqlx::query_as("SELECT * FROM applications ORDER BY id DESC")
            .fetch_all(&mut *tx)
            .await?;
    let targets: Vec<(i64,u32,u8)> = sqlx::query_as(
        "SELECT application_id,network,prefix FROM application_targets ORDER BY application_id DESC,network,prefix"
    ).fetch_all(&mut *tx).await?;
    for (id, network, prefix) in targets {
        if let Ok(index) = applications.binary_search_by(|row| id.cmp(&row.id)) {
            applications[index]
                .targets
                .push(format!("{}/{prefix}", Ipv4Addr::from(network)));
        }
    }
    let users =
        sqlx::query_as("SELECT id,subject,issuer=? AS local,disabled_at FROM users ORDER BY id")
            .bind(LOCAL_ISSUER)
            .fetch_all(&mut *tx)
            .await?;
    let devices =
        sqlx::query_as("SELECT id,user_id,registered_at,revoked_at FROM devices ORDER BY id DESC")
            .fetch_all(&mut *tx)
            .await?;
    let events = sqlx::query_as("SELECT * FROM console_events ORDER BY id DESC LIMIT 200")
        .fetch_all(&mut *tx)
        .await?;
    let now = sqlx::query_scalar("SELECT unixepoch()")
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Json(Snapshot {
        version: env!("CARGO_PKG_VERSION"),
        now,
        agreement: AGREEMENT,
        settings,
        applications,
        users,
        devices,
        events,
    }))
}

async fn operator(conn: &mut SqliteConnection) -> Api<i64> {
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

async fn finish(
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
    State(pool): State<SqlitePool>,
    Json(s): Json<Settings>,
) -> Api<StatusCode> {
    if !(1..=24).contains(&s.max_hours)
        || !(1..=s.max_hours).contains(&s.default_hours)
        || !(1..=1440).contains(&s.audit_minutes)
    {
        return Err(Error(StatusCode::BAD_REQUEST, "invalidSettings"));
    }
    let mut tx = pool.begin().await?;
    let actor = operator(&mut tx).await?;
    let changed=sqlx::query("UPDATE console_settings SET max_hours=?,default_hours=?,audit_minutes=?,revision=revision+1 WHERE id=1 AND revision=?")
        .bind(s.max_hours).bind(s.default_hours).bind(s.audit_minutes).bind(s.revision)
        .execute(&mut *tx).await?;
    if changed.rows_affected() != 1 {
        return Err(Error(StatusCode::CONFLICT, "stale"));
    }
    finish(tx, actor, "settings", s.revision + 1).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Submission {
    targets: String,
    reason: String,
    hours: u32,
    accepted_version: String,
}

async fn submit(State(pool): State<SqlitePool>, Json(body): Json<Submission>) -> Api<StatusCode> {
    let targets =
        parse_targets(&body.targets).map_err(|_| Error(StatusCode::BAD_REQUEST, "invalidCidr"))?;
    let reason = body.reason.trim();
    if reason.is_empty() || reason.chars().count() > 500 {
        return Err(Error(StatusCode::BAD_REQUEST, "invalidReason"));
    }
    if body.accepted_version != AGREEMENT {
        return Err(Error(StatusCode::BAD_REQUEST, "agreementRequired"));
    }
    let mut tx = pool.begin().await?;
    let actor = operator(&mut tx).await?;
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
    for target in targets {
        sqlx::query("INSERT INTO application_targets(application_id,network,prefix) VALUES(?,?,?)")
            .bind(id)
            .bind(u32::from(target.network()))
            .bind(target.prefix_len())
            .execute(&mut *tx)
            .await?;
    }
    finish(tx, actor, "submitted", id).await
}

async fn revoke(State(pool): State<SqlitePool>, Path(id): Path<i64>) -> Api<StatusCode> {
    let mut tx = pool.begin().await?;
    let actor = operator(&mut tx).await?;
    let result=sqlx::query("UPDATE applications SET invalidated_at=unixepoch() WHERE id=? AND user_id=? AND invalidated_at IS NULL AND expires_at>unixepoch()")
        .bind(id).bind(actor).execute(&mut *tx).await?;
    if result.rows_affected() != 1 {
        return Err(Error(StatusCode::CONFLICT, "stale"));
    }
    finish(tx, actor, "revoked", id).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UserStatus {
    disabled: bool,
}

async fn user_status(
    State(pool): State<SqlitePool>,
    Path(id): Path<i64>,
    Json(body): Json<UserStatus>,
) -> Api<StatusCode> {
    let mut tx = pool.begin().await?;
    let actor = operator(&mut tx).await?;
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
        actor,
        if body.disabled { "disabled" } else { "enabled" },
        id,
    )
    .await
}
