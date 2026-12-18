//! SQLite is the source of truth for control records, not raw traffic.
use outpost_protocol::Overview;
use sqlx::{
    SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions},
};
use std::{path::Path, time::Duration};

pub async fn open(path: &Path) -> anyhow::Result<SqlitePool> {
    let opts = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true)
        .foreign_keys(true)
        .journal_mode(SqliteJournalMode::Wal)
        .busy_timeout(Duration::from_secs(5));
    let pool = SqlitePoolOptions::new()
        .max_connections(4)
        .connect_with(opts)
        .await?;
    sqlx::migrate!().run(&pool).await?;
    Ok(pool)
}

pub async fn overview(pool: &SqlitePool) -> Result<Overview, sqlx::Error> {
    let (
        users,
        disabled_users,
        devices,
        applications,
        active_applications,
        invalidated_applications,
    ) = sqlx::query_as::<_, (i64, i64, i64, i64, i64, i64)>(
        "SELECT
                (SELECT count(*) FROM users),
                (SELECT count(*) FROM users WHERE disabled_at IS NOT NULL),
                (SELECT count(*) FROM devices WHERE revoked_at IS NULL),
                count(*),
                count(*) FILTER (WHERE invalidated_at IS NULL AND submitted_at <= unixepoch()
                                 AND expires_at > unixepoch()),
                count(*) FILTER (WHERE invalidated_at IS NOT NULL)
             FROM applications",
    )
    .fetch_one(pool)
    .await?;
    Ok(Overview {
        version: env!("CARGO_PKG_VERSION").into(),
        users,
        disabled_users,
        devices,
        applications,
        active_applications,
        invalidated_applications,
        audit_window_seconds: super::console::settings(pool).await?.audit_minutes * 60,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn retiring_tokens_keeps_browser_sessions_and_paired_devices() -> anyhow::Result<()> {
        let pool = SqlitePool::connect("sqlite::memory:").await?;
        let migrations = sqlx::migrate!();
        migrations.run_to(3, &pool).await?;
        sqlx::raw_sql(
            "INSERT INTO users(id,issuer,subject) VALUES (1,'test','alice');
             INSERT INTO console_sessions VALUES (randomblob(32),1,unixepoch()+600);
             INSERT INTO agent_tokens(digest,user_id,expires_at) VALUES (randomblob(32),1,unixepoch()+600);
             INSERT INTO devices(user_id,public_key,registered_at,token_digest)
             VALUES (1,randomblob(32),unixepoch(),randomblob(32));",
        )
        .execute(&pool)
        .await?;
        migrations.run(&pool).await?;
        let retired: bool = sqlx::query_scalar(
            "SELECT NOT EXISTS (SELECT 1 FROM sqlite_schema WHERE name='agent_tokens')",
        )
        .fetch_one(&pool)
        .await?;
        assert!(retired);
        let active = "SELECT (SELECT count(*) FROM console_sessions),
                           (SELECT count(*) FROM devices WHERE token_digest IS NOT NULL AND revoked_at IS NULL)";
        assert_eq!(
            sqlx::query_as::<_, (i64, i64)>(active)
                .fetch_one(&pool)
                .await?,
            (1, 1)
        );
        sqlx::query("UPDATE users SET disabled_at=unixepoch() WHERE id=1")
            .execute(&pool)
            .await?;
        assert_eq!(
            sqlx::query_as::<_, (i64, i64)>(active)
                .fetch_one(&pool)
                .await?,
            (0, 0)
        );
        Ok(())
    }

    #[tokio::test]
    async fn migrates_again_and_keeps_records() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("test.db");
        let pool = open(&path).await?;
        assert_eq!(overview(&pool).await?.users, 0);
        sqlx::query("INSERT INTO users(issuer,subject) VALUES ('test','alice')")
            .execute(&pool)
            .await?;
        sqlx::query("INSERT INTO applications(user_id, reason, agreement_version, accepted_at, submitted_at, expires_at)
            VALUES (1,'review','v1',unixepoch(),unixepoch(),unixepoch()+86400),
                   (1,'expired','v1',0,0,1)").execute(&pool).await?;
        pool.close().await;
        let pool = open(&path).await?;
        let stats = overview(&pool).await?;
        assert_eq!(
            (stats.users, stats.applications, stats.active_applications),
            (1, 2, 1)
        );
        sqlx::query("UPDATE applications SET invalidated_at = unixepoch() WHERE id=1")
            .execute(&pool)
            .await?;
        let stats = overview(&pool).await?;
        assert_eq!(
            (stats.active_applications, stats.invalidated_applications),
            (0, 1)
        );
        pool.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn database_rejects_invalid_submissions() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let pool = open(&dir.path().join("test.db")).await?;
        sqlx::query("INSERT INTO users(issuer,subject) VALUES ('test','alice')")
            .execute(&pool)
            .await?;
        for (user, reason, duration) in [
            (2, "ok", 60),
            (1, " \t", 60),
            (1, "ok", 0),
            (1, "ok", 86401),
        ] {
            let err = sqlx::query("INSERT INTO applications(user_id,reason,agreement_version,accepted_at,submitted_at,expires_at)
                VALUES (?,?,'v1',0,0,?)").bind(user).bind(reason).bind(duration).execute(&pool).await.unwrap_err();
            assert!(err.as_database_error().is_some());
        }
        pool.close().await;
        Ok(())
    }
}
