//! Loopback-only Outpost control plane.
mod console;
mod db;
#[cfg(feature = "embed-web")]
mod web;

use axum::{Json, Router, extract::State, http::StatusCode, routing::get};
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
    let app = Router::new()
        .merge(console::router())
        .route("/healthz", get(health))
        .route("/api/v1/overview", get(overview))
        .with_state(pool.clone());
    #[cfg(feature = "embed-web")]
    let app = app.fallback(web::asset);
    let port: u16 = std::env::var("OUTPOST_PORT")
        .unwrap_or_else(|_| "8700".into())
        .parse()?;
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
    eprintln!("Outpost http://{}", listener.local_addr()?);
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    pool.close().await;
    Ok(())
}

async fn health(State(pool): State<SqlitePool>) -> StatusCode {
    match sqlx::query("SELECT 1").execute(&pool).await {
        Ok(_) => StatusCode::OK,
        Err(_) => StatusCode::SERVICE_UNAVAILABLE,
    }
}

async fn overview(State(pool): State<SqlitePool>) -> Result<Json<Overview>, StatusCode> {
    db::overview(&pool).await.map(Json).map_err(|err| {
        eprintln!("overview: {err}");
        StatusCode::SERVICE_UNAVAILABLE
    })
}
