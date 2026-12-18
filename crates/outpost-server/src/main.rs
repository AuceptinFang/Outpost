//! Loopback-only Outpost control plane.
mod agent;
mod audit;
mod auth;
mod console;
mod db;
mod devices;
#[cfg(feature = "embed-web")]
mod web;

use axum::{Json, extract::State, http::StatusCode, routing::get};
use outpost_protocol::Overview;
use sqlx::SqlitePool;
use std::{net::Ipv4Addr, path::PathBuf};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let dir = std::env::var_os("OUTPOST_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("data"));
    std::fs::create_dir_all(&dir)?;
    let pool = db::open(&dir.join("outpost.sqlite3")).await?;
    let port: u16 = std::env::var("OUTPOST_PORT")
        .unwrap_or_else(|_| "8700".into())
        .parse()?;
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
    let auth = auth::Auth::load(pool.clone(), listener.local_addr()?.port()).await?;
    let targets = audit::start(&pool, &dir.join("outpost.sqlite3"))?;
    let changes = devices::Changes::new(2048);
    changes.start(pool.clone());
    let shutdown = changes.clone();
    let api = console::router().route("/api/v1/overview", get(overview));
    let mut app = auth.protect(api);
    if auth.oidc_enabled() {
        app = app.merge(devices::client_routes(auth.clone()));
    }
    let app = app
        .layer(axum::Extension(changes.clone()))
        .layer(axum::Extension(targets))
        .route("/livez", get(|| async { StatusCode::OK }))
        .route("/readyz", get(health))
        .route("/healthz", get(health))
        .with_state(pool.clone())
        .merge(auth.routes());
    #[cfg(feature = "embed-web")]
    let app = app.fallback(web::asset);
    eprintln!("Outpost http://{}", listener.local_addr()?);
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = tokio::signal::ctrl_c().await;
            shutdown.send(devices::Change::Shutdown);
        })
        .await?;
    changes.flush(&pool, true).await?;
    pool.close().await;
    Ok(())
}

async fn health(State(pool): State<SqlitePool>) -> StatusCode {
    let ready = sqlx::query("SELECT revision FROM console_settings WHERE id=1").fetch_one(&pool);
    match tokio::time::timeout(std::time::Duration::from_secs(2), ready).await {
        Ok(Ok(_)) => StatusCode::OK,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    }
}

async fn overview(State(pool): State<SqlitePool>) -> Result<Json<Overview>, StatusCode> {
    db::overview(&pool).await.map(Json).map_err(|err| {
        eprintln!("overview: {err}");
        StatusCode::SERVICE_UNAVAILABLE
    })
}
