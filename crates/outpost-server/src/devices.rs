//! Browser approval binds a pending device to an authenticated user.
//! Device credentials cannot be used for browser or administrative actions.
use crate::{
    admission::{Admission, trust_real_ip},
    auth::{Auth, Viewer},
    console::{Api, Error, finish},
};
use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{
        IntoResponse, Response,
        sse::{Event, Sse},
    },
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use futures_util::{StreamExt, stream};
use openidconnect::CsrfToken;
use outpost_protocol::{
    Range,
    device::{
        DeviceConfig, GatewayIdentity, KEEPALIVE_SECONDS, POLICY_VERSION, Pairing, Registration,
        Scope,
    },
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{SqliteConnection, SqlitePool};
use std::{
    sync::{Arc, Mutex},
    time::Instant,
};

mod streams;
pub use streams::{Change, Changes};

pub fn console_routes() -> Router<SqlitePool> {
    Router::new()
        .route("/api/v1/devices/preview", post(preview))
        .route("/api/v1/devices/approve", post(approve))
        .route("/api/v1/devices/{id}/revoke", post(revoke))
}

pub fn client_routes(auth: Auth) -> Router<SqlitePool> {
    Router::new()
        .route("/api/v1/client/register", post(register_request))
        .route("/api/v1/client/sync", post(sync))
        .route("/api/v1/client/watch", get(watch))
        .route("/api/v1/client/pause", post(pause))
        .route("/api/v1/client/logout", post(logout))
        .layer(Extension(Arc::new(Mutex::new(Admission::new(
            trust_real_ip(),
        )))))
        .layer(Extension(auth))
        .layer(DefaultBodyLimit::max(2048))
        .layer(axum::middleware::from_fn(
            |req: axum::extract::Request, next: axum::middleware::Next| async move {
                // Browser sessions never authorize the machine endpoints.
                if req.headers().contains_key(header::ORIGIN) {
                    return StatusCode::FORBIDDEN.into_response();
                }
                let mut res = next.run(req).await;
                res.headers_mut().insert(
                    header::CACHE_CONTROL,
                    header::HeaderValue::from_static("no-store"),
                );
                res
            },
        ))
}

fn digest(value: &str) -> Vec<u8> {
    Sha256::digest(value.as_bytes()).to_vec()
}
fn bearer(headers: &HeaderMap) -> Api<Vec<u8>> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|s| s.len() == 43)
        .map(digest)
        .ok_or(Error(StatusCode::UNAUTHORIZED, "deviceUnauthorized"))
}
const INVALID: Error = Error(StatusCode::CONFLICT, "invalidPairing");

// Check the assigned row ID inside the transaction so an unusable device is never bound.
fn require_tunnel_address(id: i64) -> Api<()> {
    if outpost_protocol::device::tunnel_ipv4(id).is_none() {
        return Err(Error(
            StatusCode::INSUFFICIENT_STORAGE,
            "tunnelPoolExhausted",
        ));
    }
    Ok(())
}

fn actor(viewer: &Viewer) -> Api<i64> {
    viewer
        .id
        .filter(|_| !viewer.local)
        .ok_or(Error(StatusCode::FORBIDDEN, "forbidden"))
}

async fn register_request(
    changes: Extension<Changes>,
    pool: State<SqlitePool>,
    auth: Extension<Auth>,
    Extension(admission): Extension<Arc<Mutex<Admission>>>,
    headers: HeaderMap,
    registration: Json<Registration>,
) -> Api<Json<Pairing>> {
    register(
        changes,
        pool,
        Some(auth),
        registration,
        &admission,
        &headers,
    )
    .await
}

async fn register(
    Extension(changes): Extension<Changes>,
    State(pool): State<SqlitePool>,
    auth: Option<Extension<Auth>>,
    Json(r): Json<Registration>,
    admission: &Mutex<Admission>,
    headers: &HeaderMap,
) -> Api<Json<Pairing>> {
    let key = STANDARD
        .decode(&r.public_key)
        .map_err(|_| Error(StatusCode::BAD_REQUEST, "invalidKey"))?;
    if key.len() != 32
        || key.iter().all(|v| *v == 0)
        || r.name.trim().is_empty()
        || r.name.chars().count() > 64
        || r.name.chars().any(char::is_control)
        || !matches!(r.platform.as_str(), "windows" | "macos" | "linux")
    {
        return Err(Error(StatusCode::BAD_REQUEST, "invalidDevice"));
    }

    // Zero-click PKCE CLI grant path: immediately bind device to the authenticated user.
    if r.grant.is_some() || r.verifier.is_some() {
        let (Some(grant), Some(verifier), Some(Extension(auth))) = (r.grant, r.verifier, auth)
        else {
            return Err(Error(StatusCode::UNAUTHORIZED, "invalidGrant"));
        };
        let reservation = auth
            .reserve_cli_grant(grant, &verifier)
            .ok_or(Error(StatusCode::UNAUTHORIZED, "invalidGrant"))?;
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
        let open: bool =
            sqlx::query_scalar("SELECT enrollment_open FROM console_settings WHERE id=1")
                .fetch_one(&mut *tx)
                .await?;
        if !open {
            return Err(Error(StatusCode::FORBIDDEN, "enrollmentClosed"));
        }
        let user_id = reservation
            .user_id()
            .ok_or(Error(StatusCode::UNAUTHORIZED, "invalidGrant"))?;
        let token = CsrfToken::new_random_len(32).secret().clone();
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO devices(user_id,name,platform,public_key,token_digest,registered_at)
             SELECT ?,?,?,?,?,unixepoch()
             WHERE EXISTS(SELECT 1 FROM users WHERE id=? AND disabled_at IS NULL)
               AND NOT EXISTS(SELECT 1 FROM devices WHERE public_key=?)
               AND NOT EXISTS(SELECT 1 FROM device_pairings WHERE public_key=? AND expires_at>unixepoch())
             RETURNING id",
        )
        .bind(user_id)
        .bind(r.name.trim())
        .bind(&r.platform)
        .bind(&key)
        .bind(digest(&token))
        .bind(user_id)
        .bind(&key)
        .bind(&key)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(INVALID)?;
        require_tunnel_address(id)?;
        // Finish the transaction, notification and grant together even if the HTTP client disconnects.
        tokio::spawn(async move {
            finish(tx, changes, Change::Device(id), user_id, "device_added", id).await?;
            reservation.commit();
            Ok::<_, Error>(())
        })
        .await
        .map_err(|_| Error(StatusCode::SERVICE_UNAVAILABLE, "unavailable"))??;
        return Ok(Json(Pairing {
            token,
            code: String::new(),
            expires_at: 0,
            approved: true,
        }));
    }

    admission
        .lock()
        .map_err(|_| Error(StatusCode::SERVICE_UNAVAILABLE, "unavailable"))?
        .admit(headers, Instant::now())
        .map_err(|status| match status {
            StatusCode::BAD_REQUEST => Error(status, "missingClientIp"),
            _ => Error(status, "busy"),
        })?;
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let open: bool = sqlx::query_scalar("SELECT enrollment_open FROM console_settings WHERE id=1")
        .fetch_one(&mut *tx)
        .await?;
    if !open {
        return Err(Error(StatusCode::FORBIDDEN, "enrollmentClosed"));
    }
    // The unique public key protects a pending pairing until approval or expiry.
    sqlx::query("DELETE FROM device_pairings WHERE expires_at<=unixepoch()")
        .execute(&mut *tx)
        .await?;
    let token = CsrfToken::new_random_len(32).secret().clone();
    let random = CsrfToken::new_random_len(32);
    let code = format!("{:X}", Sha256::digest(random.secret().as_bytes()))[..12].to_owned();
    let expires_at = sqlx::query_scalar(
        "INSERT INTO device_pairings
        (code_digest,token_digest,public_key,name,platform,expires_at)
        SELECT ?,?,?,?,?,unixepoch()+300 WHERE NOT EXISTS(SELECT 1 FROM devices WHERE public_key=?)
        ON CONFLICT DO NOTHING RETURNING expires_at",
    )
    .bind(digest(&code))
    .bind(digest(&token))
    .bind(&key)
    .bind(r.name.trim())
    .bind(r.platform)
    .bind(&key)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(INVALID)?;
    tx.commit().await?;
    Ok(Json(Pairing {
        code,
        token,
        expires_at,
        approved: false,
    }))
}

#[derive(Deserialize)]
struct Code {
    code: String,
}
impl Code {
    fn digest(&self) -> Api<Vec<u8>> {
        let text = self.code.replace([' ', '-'], "").to_ascii_uppercase();
        if text.len() != 12 || !text.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(INVALID);
        }
        Ok(digest(&text))
    }
}

#[derive(Serialize)]
struct Preview {
    name: String,
    platform: String,
    public_key: String,
}
async fn preview(
    State(pool): State<SqlitePool>,
    Extension(v): Extension<Viewer>,
    Json(code): Json<Code>,
) -> Api<Json<Preview>> {
    actor(&v)?;
    let (name, platform, key): (String,String,Vec<u8>) = sqlx::query_as(
        "SELECT name,platform,public_key FROM device_pairings WHERE code_digest=? AND expires_at>unixepoch()")
        .bind(code.digest()?).fetch_optional(&pool).await?.ok_or(INVALID)?;
    Ok(Json(Preview {
        name,
        platform,
        public_key: STANDARD.encode(key),
    }))
}

#[derive(Deserialize)]
struct Confirmation {
    code: String,
    public_key: String,
}
async fn approve(
    Extension(changes): Extension<Changes>,
    State(pool): State<SqlitePool>,
    Extension(v): Extension<Viewer>,
    Json(req): Json<Confirmation>,
) -> Api<StatusCode> {
    let user = actor(&v)?;
    let key = STANDARD.decode(req.public_key).map_err(|_| INVALID)?;
    let mut tx = pool.begin().await?;
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO devices(user_id,name,platform,public_key,token_digest,registered_at)
        SELECT ?,name,platform,public_key,token_digest,unixepoch() FROM device_pairings
        WHERE code_digest=? AND public_key=? AND expires_at>unixepoch()
        AND EXISTS(SELECT 1 FROM users WHERE id=? AND disabled_at IS NULL)
        AND (SELECT enrollment_open FROM console_settings WHERE id=1)
        RETURNING id",
    )
    .bind(user)
    .bind(Code { code: req.code }.digest()?)
    .bind(&key)
    .bind(user)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(INVALID)?;
    require_tunnel_address(id)?;
    sqlx::query("DELETE FROM device_pairings WHERE public_key=?")
        .bind(key)
        .execute(&mut *tx)
        .await?;
    finish(tx, changes, Change::Device(id), user, "device_added", id).await
}
async fn revoke(
    Extension(changes): Extension<Changes>,
    State(pool): State<SqlitePool>,
    Extension(v): Extension<Viewer>,
    Path(id): Path<i64>,
) -> Api<StatusCode> {
    let user = actor(&v)?;
    let mut tx = pool.begin().await?;
    let result = sqlx::query(
        "UPDATE devices SET revoked_at=max(registered_at,unixepoch()),token_digest=NULL
        WHERE id=? AND (user_id=? OR ?) AND revoked_at IS NULL AND EXISTS(SELECT 1 FROM users WHERE id=? AND disabled_at IS NULL)")
        .bind(id).bind(user).bind(v.admin).bind(user).execute(&mut *tx).await?;
    if result.rows_affected() != 1 {
        return Err(Error(StatusCode::CONFLICT, "stale"));
    }
    finish(tx, changes, Change::Device(id), user, "device_revoked", id).await
}

async fn logout(
    Extension(changes): Extension<Changes>,
    State(pool): State<SqlitePool>,
    headers: HeaderMap,
) -> Api<StatusCode> {
    let token = bearer(&headers)?;
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM device_pairings WHERE token_digest=?")
        .bind(&token)
        .execute(&mut *tx)
        .await?;
    let device: Option<(i64, i64)> = sqlx::query_as(
        "UPDATE devices SET revoked_at=max(registered_at,unixepoch()),token_digest=NULL
        WHERE token_digest=? RETURNING user_id,id",
    )
    .bind(token)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some((user, id)) = device {
        return finish(tx, changes, Change::Device(id), user, "device_logout", id).await;
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn pause(
    State(pool): State<SqlitePool>,
    Extension(changes): Extension<Changes>,
    headers: HeaderMap,
) -> Api<StatusCode> {
    if let Some(id) = sqlx::query_scalar(
        "UPDATE devices SET paused=1
         WHERE token_digest=? RETURNING id",
    )
    .bind(bearer(&headers)?)
    .fetch_optional(&pool)
    .await?
    {
        changes.pause(id);
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(sqlx::FromRow)]
struct SyncRow {
    gateway_endpoint: String,
    gateway_public_key: String,
    device_id: i64,
    user_id: i64,
    subject: String,
    username: Option<String>,
    revision: i64,
    policy_revision: i64,
    server_time: i64,
    paused: bool,
}

impl SyncRow {
    fn version(&self) -> String {
        format!("{}-{}", self.revision, self.policy_revision)
    }
}

async fn lookup(conn: &mut SqliteConnection, token: &[u8]) -> Api<Option<SyncRow>> {
    Ok(sqlx::query_as(
        "SELECT d.id AS device_id,d.user_id,u.subject,u.username,u.policy_revision,s.gateway_revision AS revision,d.paused,s.gateway_endpoint,s.gateway_public_key,unixepoch() AS server_time
        FROM devices d JOIN users u ON d.user_id=u.id JOIN auth_mode m ON m.issuer=u.issuer
        JOIN console_settings s ON s.id=1 WHERE d.token_digest=? AND d.revoked_at IS NULL AND u.disabled_at IS NULL")
        .bind(token).fetch_optional(conn).await?)
}

async fn policy(pool: &SqlitePool, token: &[u8]) -> Api<SyncRow> {
    let mut conn = pool.acquire().await?;
    lookup(&mut conn, token)
        .await?
        .ok_or(Error(StatusCode::UNAUTHORIZED, "deviceUnauthorized"))
}

async fn watch(
    State(pool): State<SqlitePool>,
    Extension(changes): Extension<Changes>,
    headers: HeaderMap,
) -> Api<Response> {
    let token = bearer(&headers)?;
    let device = policy(&pool, &token).await?;
    if device.paused {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    let events = changes.subscribe(device.device_id, device.user_id)?;
    // Re-read after subscribing so a concurrent change cannot be missed.
    let device = policy(&pool, &token).await?;
    if device.paused {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    let initial = Event::default().data(device.version());
    let updates = stream::unfold(Some((events, device, pool, token)), |state| async move {
        let (mut events, previous, pool, token) = state?;
        events.next().await?;
        let current = match policy(&pool, &token).await {
            Ok(row) if !row.paused => row,
            Err(Error(StatusCode::UNAUTHORIZED, _)) => {
                return Some((Ok(Event::default().data("revoked")), None));
            }
            _ => return None,
        };
        let event = if current.revision == previous.revision
            && current.policy_revision == previous.policy_revision
        {
            Event::default().comment("keepalive")
        } else {
            Event::default().data(current.version())
        };
        Some((Ok(event), Some((events, current, pool, token))))
    });
    let events = stream::iter([Ok::<_, std::convert::Infallible>(initial)]).chain(updates);
    Ok(([("x-accel-buffering", "no")], Sse::new(events)).into_response())
}

async fn sync(State(pool): State<SqlitePool>, headers: HeaderMap) -> Api<Response> {
    let token = bearer(&headers)?;
    let mut tx = pool.begin().await?;
    let device = lookup(&mut tx, &token).await?;
    let Some(d) = device else {
        let pending: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM device_pairings WHERE token_digest=? AND expires_at>unixepoch())")
            .bind(token).fetch_one(&mut *tx).await?;
        return Ok(if pending {
            StatusCode::ACCEPTED
        } else {
            StatusCode::UNAUTHORIZED
        }
        .into_response());
    };
    let scopes = scopes(&mut tx, d.user_id, d.server_time).await?;
    tx.commit().await?;
    // Do not upgrade the WAL read transaction or overwrite a concurrent pause.
    let result = sqlx::query(
        "UPDATE devices SET last_sync_at=unixepoch(),paused=0
         WHERE id=? AND token_digest=? AND revoked_at IS NULL AND paused=?",
    )
    .bind(d.device_id)
    .bind(&token)
    .bind(d.paused)
    .execute(&pool)
    .await?;
    if result.rows_affected() == 0 {
        policy(&pool, &token).await?;
        return Err(Error(StatusCode::CONFLICT, "deviceStateChanged"));
    }
    Ok((
        [(POLICY_VERSION, d.version())],
        Json(DeviceConfig {
            gateway: (!d.gateway_endpoint.is_empty()).then_some(GatewayIdentity {
                endpoint: d.gateway_endpoint,
                public_key: d.gateway_public_key,
            }),
            device_id: d.device_id,
            tunnel_ip: outpost_protocol::device::tunnel_ipv4(d.device_id).map(|ip| ip.to_string()),
            subject: d.subject,
            username: d.username,
            revision: d.revision,
            server_time: d.server_time,
            scopes,
        }),
    )
        .into_response())
}

// Overlay the reports in submission order on a binary prefix tree. A later
// report replaces every address it covers, so setting a node drops the nodes
// below it. Ignore IPv6 targets saved before the IPv4-only policy.
async fn scopes(conn: &mut SqliteConnection, user: i64, now: i64) -> Api<Vec<Scope>> {
    let rows: Vec<(Vec<u8>, u8, Option<i64>)> = sqlx::query_as(
        "SELECT t.network,t.prefix,
        CASE WHEN a.invalidated_at IS NULL AND a.expires_at>?2 THEN a.expires_at END
        FROM applications a JOIN application_targets t ON a.id=t.application_id
        WHERE a.user_id=?1 AND a.submitted_at<=?2 AND a.submitted_at>?2-86400
        ORDER BY a.submitted_at,a.id",
    )
    .bind(user)
    .bind(now)
    .fetch_all(conn)
    .await?;
    let mut root = Node::default();
    for (network, prefix, until) in rows {
        if let Some(range) = Range::from_bytes(&network, prefix).filter(Range::is_v4) {
            root.set(&range, 0, until);
        }
    }
    Ok(walk(Some(&root), Range::ALL, None).into_scopes(Range::ALL))
}

#[derive(Default)]
struct Node {
    /// The expiry the latest report covering this whole block set: `Some(None)`
    /// when that report is no longer valid.
    until: Option<Option<i64>>,
    children: [Option<Box<Node>>; 2],
}

impl Node {
    fn set(&mut self, range: &Range, depth: u8, until: Option<i64>) {
        if depth == range.prefix() {
            self.until = Some(until);
            self.children = [None, None];
            return;
        }
        let bit = (range.first() >> (127 - u32::from(depth))) & 1;
        self.children[bit as usize]
            .get_or_insert_with(Default::default)
            .set(range, depth + 1, until);
    }
}

/// Either one expiry for the whole block, or the scopes it splits into.
enum Cover {
    Uniform(Option<i64>),
    Split(Vec<Scope>),
}

impl Cover {
    fn into_scopes(self, range: Range) -> Vec<Scope> {
        match self {
            Cover::Uniform(Some(expires_at)) => vec![Scope {
                cidr: range.to_string(),
                expires_at,
            }],
            Cover::Uniform(None) => vec![],
            Cover::Split(scopes) => scopes,
        }
    }
}

/// Collect the valid blocks below a node in address order, merging two halves
/// whose expiry is the same.
fn walk(node: Option<&Node>, range: Range, inherited: Option<i64>) -> Cover {
    let here = node.and_then(|n| n.until).unwrap_or(inherited);
    let Some(node) = node.filter(|n| n.children.iter().any(Option::is_some)) else {
        return Cover::Uniform(here);
    };
    let (lower, upper) = range
        .halves()
        .expect("a node with children is wider than one address");
    match (
        walk(node.children[0].as_deref(), lower, here),
        walk(node.children[1].as_deref(), upper, here),
    ) {
        (Cover::Uniform(a), Cover::Uniform(b)) if a == b => Cover::Uniform(a),
        (a, b) => {
            let mut scopes = a.into_scopes(lower);
            scopes.extend(b.into_scopes(upper));
            Cover::Split(scopes)
        }
    }
}

pub fn valid_gateway(endpoint: &str, key: &str) -> bool {
    if endpoint.is_empty() && key.is_empty() {
        return true;
    }
    let Ok(addr) = endpoint.parse::<axum::http::uri::Authority>() else {
        return false;
    };
    if endpoint.contains('@') || !addr.port_u16().is_some_and(|p| p > 0) {
        return false;
    }
    let host = addr.host();
    let valid_host = host.parse::<std::net::Ipv4Addr>().is_ok()
        || host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .is_some_and(|s| s.parse::<std::net::Ipv6Addr>().is_ok())
        || (host.len() <= 253
            && host.bytes().any(|c| c.is_ascii_alphabetic())
            && host.split('.').all(|part| {
                !part.is_empty()
                    && part.len() <= 63
                    && !part.starts_with('-')
                    && !part.ends_with('-')
                    && part.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
            }));
    valid_host
        && STANDARD
            .decode(key)
            .is_ok_and(|v| v.len() == 32 && v.iter().any(|b| *b != 0))
}

#[test]
fn gateway_settings_are_a_pair() {
    let key = STANDARD.encode([9; 32]);
    assert!(valid_gateway("", ""));
    assert!(valid_gateway("gateway.example:1234", &key));
    for bad in [
        "",
        "http://host:80",
        "host:0",
        "user@host:80",
        "-host:53",
        "host",
        "bad host:70000",
    ] {
        assert!(!valid_gateway(bad, &key));
    }
    assert!(!valid_gateway("gateway.example:1234", ""));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn exhausted_pool_preserves_pairing_and_rolls_back_device() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let db = crate::db::open(&tmp.path().join("test.db")).await?;
        sqlx::raw_sql(
            "INSERT INTO users(issuer,subject) VALUES ('test','owner');
             INSERT INTO devices(id,user_id,public_key,registered_at) VALUES(4093,1,randomblob(32),0);",
        )
        .execute(&db)
        .await?;
        let code = "123456789ABC";
        let key = [42u8; 32];
        sqlx::query(
            "INSERT INTO device_pairings(code_digest,token_digest,public_key,name,platform,expires_at)
             VALUES (?,randomblob(32),?,'test','linux',unixepoch()+300)",
        )
        .bind(digest(code))
        .bind(key.as_slice())
        .execute(&db)
        .await?;
        let result = approve(
            Extension(Changes::new(4)),
            State(db.clone()),
            Extension(Viewer {
                id: Some(1),
                subject: "owner".into(),
                username: None,
                admin: false,
                local: false,
            }),
            Json(Confirmation {
                code: code.into(),
                public_key: STANDARD.encode(key),
            }),
        )
        .await;
        assert!(matches!(
            result,
            Err(Error(
                StatusCode::INSUFFICIENT_STORAGE,
                "tunnelPoolExhausted"
            ))
        ));
        let counts: (i64, i64) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM devices), (SELECT count(*) FROM device_pairings)",
        )
        .fetch_one(&db)
        .await?;
        assert_eq!(counts, (1, 1));
        Ok(())
    }

    #[tokio::test]
    async fn watch_filters_unrelated_changes_and_catches_up_after_disconnect() -> anyhow::Result<()>
    {
        let tmp = tempfile::tempdir()?;
        let db = crate::db::open(&tmp.path().join("test.db")).await?;
        let token = "a".repeat(43);
        sqlx::raw_sql(
            "INSERT INTO auth_mode VALUES (1,'test','client');
             INSERT INTO users(issuer,subject) VALUES ('test','owner');",
        )
        .execute(&db)
        .await?;
        sqlx::query(
            "INSERT INTO devices(user_id,public_key,registered_at,token_digest)
                     VALUES(1,randomblob(32),0,?)",
        )
        .bind(digest(&token))
        .execute(&db)
        .await?;

        let changes = Changes::new(8);
        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, format!("Bearer {token}").parse()?);
        let synced = sync(State(db.clone()), headers.clone()).await.ok().unwrap();
        assert_eq!(synced.headers()[POLICY_VERSION], "1-0");
        let subscribe = || {
            watch(
                State(db.clone()),
                Extension(changes.clone()),
                headers.clone(),
            )
        };
        let response = subscribe().await.ok().unwrap();
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "text/event-stream"
        );
        assert_eq!(response.headers()["x-accel-buffering"], "no");
        let mut stream = response.into_body().into_data_stream();
        assert_eq!(stream.next().await.unwrap()?, "data: 1-0\n\n");
        assert_eq!(changes.send(Change::User(2)), 0);
        assert_eq!(changes.send(Change::Device(2)), 0);
        let mut second = subscribe()
            .await
            .ok()
            .unwrap()
            .into_body()
            .into_data_stream();
        assert_eq!(second.next().await.unwrap()?, "data: 1-0\n\n");
        // Both connections stay live during a network switch. Keepalives
        // neither take the SQLite writer lock nor require a client request.
        let writer = db.begin_with("BEGIN IMMEDIATE").await?;
        assert_eq!(changes.send(Change::User(1)), 2);
        for response in [&mut stream, &mut second] {
            let frame = tokio::time::timeout(std::time::Duration::from_secs(1), response.next())
                .await?
                .unwrap()?;
            assert_eq!(frame, ": keepalive\n\n");
        }
        writer.rollback().await?;
        assert!(matches!(
            pause(
                State(db.clone()),
                Extension(changes.clone()),
                headers.clone()
            )
            .await,
            Ok(StatusCode::NO_CONTENT)
        ));
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(1), stream.next())
                .await?
                .is_none()
        );
        assert!(second.next().await.is_none());
        assert_eq!(
            subscribe().await.ok().unwrap().status(),
            StatusCode::NO_CONTENT
        );
        drop(stream);

        // No in-memory notification survives a disconnect. Even a submit and
        // revoke in the same second must invalidate the old snapshot.
        sqlx::raw_sql(
            "INSERT INTO applications(user_id,reason,agreement_version,accepted_at,submitted_at,expires_at)
             VALUES(1,'test','v1',0,0,60);
             UPDATE applications SET invalidated_at=0 WHERE id=1;",
        ).execute(&db).await?;
        let current = sync(State(db.clone()), headers.clone()).await.ok().unwrap();
        assert_eq!(current.headers()[POLICY_VERSION], "1-2");
        let mut stream = subscribe()
            .await
            .ok()
            .unwrap()
            .into_body()
            .into_data_stream();
        assert_eq!(stream.next().await.unwrap()?, "data: 1-2\n\n");
        sqlx::query("UPDATE users SET disabled_at=unixepoch()")
            .execute(&db)
            .await?;
        changes.send(Change::User(1));
        assert_eq!(stream.next().await.unwrap()?, "data: revoked\n\n");
        assert!(stream.next().await.is_none());
        assert!(matches!(
            subscribe().await,
            Err(Error(StatusCode::UNAUTHORIZED, _))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn expired_pairing_and_replayed_approval_never_register_another_device()
    -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let db = crate::db::open(&tmp.path().join("test.db")).await?;
        sqlx::query("INSERT INTO users(issuer, subject) VALUES ('test','owner')")
            .execute(&db)
            .await?;
        let viewer = Viewer {
            id: Some(1),
            subject: "owner".into(),
            username: None,
            admin: false,
            local: false,
        };
        let changes = Changes::new(4);
        let mut events = changes.subscribe_gateway();
        for n in [1, 2] {
            let key = STANDARD.encode([n; 32]);
            let Json(pair) = register(
                Extension(changes.clone()),
                State(db.clone()),
                None,
                Json(Registration {
                    public_key: key.clone(),
                    name: "lab".into(),
                    platform: "linux".into(),
                    grant: None,
                    verifier: None,
                }),
                &Mutex::new(Admission::new(false)),
                &HeaderMap::new(),
            )
            .await
            .map_err(|_| anyhow::anyhow!("registration failed"))?;
            if n == 1 {
                sqlx::query("UPDATE device_pairings SET expires_at=unixepoch()")
                    .execute(&db)
                    .await?;
            }
            for attempt in 0..2 {
                let approved = approve(
                    Extension(changes.clone()),
                    State(db.clone()),
                    Extension(viewer.clone()),
                    Json(Confirmation {
                        code: pair.code.clone(),
                        public_key: key.clone(),
                    }),
                )
                .await;
                assert_eq!(approved.is_ok(), n == 2 && attempt == 0);
            }
        }
        assert!(matches!(events.try_recv(), Ok(Change::Device(1))));
        assert!(events.try_recv().is_err());
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM devices")
            .fetch_one(&db)
            .await?;
        assert_eq!(count, 1);
        Ok(())
    }

    #[tokio::test]
    async fn expired_overlap_does_not_recover_the_older_scope() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let db = crate::db::open(&tmp.path().join("test.db")).await?;
        let mut conn = db.acquire().await?;
        sqlx::raw_sql("INSERT INTO users(issuer,subject) VALUES ('test','owner');
            INSERT INTO applications(user_id,reason,agreement_version,accepted_at,submitted_at,expires_at)
            VALUES(1,'test','v1',0,0,80),(1,'test','v1',0,10,40),
                  (1,'test','v1',0,100,140),(1,'test','v1',0,110,120);")
            .execute(&mut *conn)
            .await?;
        // Seed existing records directly, including IPv6 from the older policy.
        for (id, cidr) in [
            (1, "192.0.2.0/24"),
            (2, "192.0.2.128/25"),
            (3, "198.51.100.0/24"),
            (3, "198.51.100.1/32"),
            (3, "2001:db8::/64"),
            (3, "2001:db8::1/128"),
            (4, "198.51.100.0/25"),
        ] {
            let range = Range::new(cidr.parse()?);
            sqlx::query("INSERT INTO application_targets VALUES (?,?,?,?)")
                .bind(id)
                .bind(range.first_bytes().as_slice())
                .bind(range.last_bytes().as_slice())
                .bind(range.prefix())
                .execute(&mut *conn)
                .await?;
        }
        let read = |v: Api<Vec<Scope>>| v.map_err(|_| anyhow::anyhow!("scope read failed"));
        assert_eq!(read(scopes(&mut conn, 1, 9).await)?[0].cidr, "192.0.2.0/24");
        assert_eq!(read(scopes(&mut conn, 1, 10).await)?.len(), 2);
        assert_eq!(
            read(scopes(&mut conn, 1, 40).await)?,
            vec![Scope {
                cidr: "192.0.2.0/25".into(),
                expires_at: 80
            }]
        );
        assert!(read(scopes(&mut conn, 1, 80).await)?.is_empty());
        let scope = |cidr: &str, expires_at| Scope {
            cidr: cidr.into(),
            expires_at,
        };
        // A single address inside the same report merges into its subnet.
        assert_eq!(
            read(scopes(&mut conn, 1, 100).await)?,
            vec![scope("198.51.100.0/24", 140)]
        );
        assert_eq!(
            read(scopes(&mut conn, 1, 110).await)?,
            vec![
                scope("198.51.100.0/25", 120),
                scope("198.51.100.128/25", 140)
            ]
        );
        assert_eq!(
            read(scopes(&mut conn, 1, 120).await)?,
            vec![scope("198.51.100.128/25", 140)]
        );
        Ok(())
    }

    #[tokio::test]
    async fn pairing_admission_preserves_live_codes_and_rejects_duplicates() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let db = crate::db::open(&tmp.path().join("test.db")).await?;
        let mut tx = db.begin().await?;
        for i in 0..4096u32 {
            let mut key = [0u8; 32];
            key[..4].copy_from_slice(&(i + 1).to_be_bytes());
            sqlx::query(
                "INSERT INTO device_pairings(code_digest,token_digest,public_key,name,platform,expires_at)
                 VALUES (?,?,?,?,?,unixepoch()+300)",
            )
            .bind(digest(&format!("code-{i}")))
            .bind(digest(&format!("tok-{i}")))
            .bind(key.as_slice())
            .bind("flood")
            .bind("linux")
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        let changes = Changes::new(4);
        let legit_key = STANDARD.encode([0xee; 32]);
        let Json(pair) = register(
            Extension(changes.clone()),
            State(db.clone()),
            None,
            Json(Registration {
                public_key: legit_key,
                name: "legit".into(),
                platform: "macos".into(),
                grant: None,
                verifier: None,
            }),
            &Mutex::new(Admission::new(false)),
            &HeaderMap::new(),
        )
        .await
        .map_err(|_| anyhow::anyhow!("legit registration should not be locked out"))?;
        assert!(!pair.approved);
        assert_eq!(pair.code.len(), 12);
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM device_pairings")
            .fetch_one(&db)
            .await?;
        assert_eq!(count, 4097);
        let duplicate = register(
            Extension(changes),
            State(db.clone()),
            None,
            Json(Registration {
                public_key: STANDARD.encode([0xee; 32]),
                name: "retry".into(),
                platform: "macos".into(),
                grant: None,
                verifier: None,
            }),
            &Mutex::new(Admission::new(false)),
            &HeaderMap::new(),
        )
        .await;
        assert!(matches!(duplicate, Err(Error(StatusCode::CONFLICT, _))));
        let stored: (Vec<u8>, String) = sqlx::query_as(
            "SELECT token_digest,name FROM device_pairings WHERE code_digest=? AND expires_at>unixepoch()"
        ).bind(digest(&pair.code)).fetch_one(&db).await?;
        assert_eq!(stored, (digest(&pair.token), "legit".into()));
        Ok(())
    }
}
