//! Tokens for agents. A signed-in user issues one from the browser and pastes it
//! into an agent's prompt. It acts as that user, but only on route rules: it can
//! read the snapshot, add rules and revoke them. An administrator's token may
//! also change the settings, so an agent can finish a deployment; it still
//! cannot manage users, devices or tokens.
use crate::{
    auth::{Viewer, digest},
    console::{Api, Error},
};
use axum::{
    Extension, Json, Router,
    extract::State,
    http::{Method, StatusCode},
    routing::post,
};
use openidconnect::CsrfToken;
use serde::Serialize;
use sqlx::SqlitePool;

/// As long as a browser session can last.
const LIFETIME: i64 = 8 * 3600;
/// Active tokens kept per user; issuing another drops the oldest.
const KEEP: i64 = 10;
pub const PREFIX: &str = "op_";

pub fn routes() -> Router<SqlitePool> {
    Router::new()
        .route("/api/v1/agent-tokens", post(issue))
        .route("/api/v1/agent-tokens/revoke", post(revoke))
}

/// The only requests an agent token may make. `admin` is the owner's current role.
pub fn allowed(method: &Method, path: &str, admin: bool) -> bool {
    let revoke = path
        .strip_prefix("/api/v1/applications/")
        .and_then(|rest| rest.strip_suffix("/revoke"))
        .is_some_and(|id| !id.is_empty() && id.bytes().all(|c| c.is_ascii_digit()));
    match *method {
        Method::GET => path == "/api/v1/console",
        Method::POST => path == "/api/v1/applications" || revoke,
        Method::PUT => admin && path == "/api/v1/settings",
        _ => false,
    }
}

#[derive(Serialize)]
struct Issued {
    token: String,
    expires_at: i64,
}

/// Browser sessions only: an agent token never reaches this handler.
fn owner(viewer: &Viewer) -> Api<i64> {
    match viewer.id {
        Some(id) if !viewer.local && !viewer.agent => Ok(id),
        _ => Err(Error(StatusCode::NOT_FOUND, "notFound")),
    }
}

async fn issue(
    Extension(viewer): Extension<Viewer>,
    State(pool): State<SqlitePool>,
) -> Api<Json<Issued>> {
    let user = owner(&viewer)?;
    let token = PREFIX.to_owned() + CsrfToken::new_random_len(32).secret();
    let mut tx = pool.begin().await?;
    sqlx::query(
        "DELETE FROM agent_tokens WHERE expires_at<=unixepoch() OR (user_id=?1 AND digest NOT IN
         (SELECT digest FROM agent_tokens WHERE user_id=?1 ORDER BY created_at DESC LIMIT ?2))",
    )
    .bind(user)
    .bind(KEEP - 1)
    .execute(&mut *tx)
    .await?;
    let expires_at: i64 = sqlx::query_scalar(
        "INSERT INTO agent_tokens(digest,user_id,expires_at) VALUES(?,?,unixepoch()+?)
         RETURNING expires_at",
    )
    .bind(digest(&token))
    .bind(user)
    .bind(LIFETIME)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(Issued { token, expires_at }))
}

async fn revoke(
    Extension(viewer): Extension<Viewer>,
    State(pool): State<SqlitePool>,
) -> Api<StatusCode> {
    let user = owner(&viewer)?;
    sqlx::query("DELETE FROM agent_tokens WHERE user_id=?")
        .bind(user)
        .execute(&pool)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_reach_route_rules_and_admins_also_settings() {
        for admin in [false, true] {
            for (method, path) in [
                (Method::GET, "/api/v1/console"),
                (Method::POST, "/api/v1/applications"),
                (Method::POST, "/api/v1/applications/12/revoke"),
            ] {
                assert!(allowed(&method, path, admin), "{method} {path}");
            }
            for (method, path) in [
                (Method::PUT, "/api/v1/users/2/status"),
                (Method::POST, "/api/v1/agent-tokens"),
                (Method::POST, "/api/v1/agent-tokens/revoke"),
                (Method::POST, "/api/v1/devices/approve"),
                (Method::POST, "/api/v1/applications//revoke"),
                (Method::POST, "/api/v1/applications/1x/revoke"),
                (Method::GET, "/api/v1/overview"),
                (Method::POST, "/api/v1/console"),
                (Method::POST, "/api/v1/settings"),
            ] {
                assert!(!allowed(&method, path, admin), "{method} {path}");
            }
            assert_eq!(allowed(&Method::PUT, "/api/v1/settings", admin), admin);
        }
    }
}
