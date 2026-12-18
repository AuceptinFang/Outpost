use outpost_gateway::{Decision, Denial, check};
use outpost_protocol::Range;
use sqlx::{
    Connection, SqliteConnection,
    sqlite::{SqliteConnectOptions, SqliteJournalMode},
};
use std::{path::Path, process::Command};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

async fn seed(path: &Path) -> TestResult<SqliteConnection> {
    let mut db = SqliteConnection::connect_with(
        &SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal),
    )
    .await?;
    sqlx::migrate!("../outpost-server/migrations")
        .run(&mut db)
        .await?;
    // Both users have the same subject at different issuers. The first user has
    // submitted a /24 plus an unrelated /32, then a shorter upper /25 at the same second.
    // Include historical IPv6 rows to verify they grant no access.
    sqlx::raw_sql(
        "INSERT INTO users (id,issuer,subject) VALUES (1,'a','same'),(2,'b','same');
         INSERT INTO devices (id,user_id,public_key,registered_at)
         VALUES (10,1,zeroblob(32),0),(20,2,randomblob(32),0),(11,1,randomblob(32),0);
         INSERT INTO applications (id,user_id,reason,agreement_version,accepted_at,submitted_at,expires_at)
         VALUES (1,1,'test','v1',0,unixepoch()-60,unixepoch()+3600),
                (2,1,'test','v1',0,unixepoch()-60,unixepoch()+600),
                (3,1,'test','v1',0,unixepoch()+120,unixepoch()+300),
                (4,2,'test','v1',0,unixepoch()-30,unixepoch()+300);"
    ).execute(&mut db).await?;
    for (id, cidr) in [
        (1, "192.0.2.0/24"),
        (1, "203.0.113.1/32"),
        (2, "192.0.2.128/25"),
        (3, "192.0.2.1/32"),
        (4, "198.51.100.0/24"),
        (1, "2001:db8:1::/64"),
        (1, "2001:db8:2::5/128"),
    ] {
        let range = Range::new(cidr.parse()?);
        sqlx::query(
            "INSERT INTO application_targets (application_id,network,last,prefix) VALUES (?,?,?,?)",
        )
        .bind(id)
        .bind(range.first_bytes().as_slice())
        .bind(range.last_bytes().as_slice())
        .bind(range.prefix())
        .execute(&mut db)
        .await?;
    }
    Ok(db)
}

fn deny(reason: Denial) -> Decision {
    Decision::Deny { reason }
}

#[tokio::test]
async fn latest_per_address_wins_without_reactivating_previous_grants() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let path = tmp.path().join("control.db");
    let mut db = seed(&path).await?;
    let decision = |ip: &str| check(&path, 1, 10, ip.parse().unwrap());
    for (ip, id) in [
        ("192.0.2.0", 1),
        ("192.0.2.1", 1),
        ("192.0.2.127", 1),
        ("192.0.2.128", 2),
        ("192.0.2.255", 2),
        ("203.0.113.1", 1),
    ] {
        let expires_at = sqlx::query_scalar("SELECT expires_at FROM applications WHERE id=?")
            .bind(id)
            .fetch_one(&mut db)
            .await?;
        assert_eq!(
            decision(ip).await?,
            Decision::Allow {
                application_id: id,
                expires_at
            },
            "{ip}"
        );
    }
    for ip in ["192.0.3.0", "203.0.113.2", "198.51.100.1"] {
        assert_eq!(decision(ip).await?, deny(Denial::NoApplication));
    }
    for ip in [
        "::1",
        "127.0.0.1",
        "10.0.0.1",
        "224.0.0.1",
        "::ffff:10.0.0.1",
        "::ffff:192.0.2.1",
        "2001:db8:1::1",
        "2001:db8:2::5",
        "2001:db8:2::6",
        "fe80::1",
        "fd00::1",
        "ff02::1",
        "2002:a00:1::1",
        "100.64.0.1",
        "198.18.0.1",
        "2001:2::1",
    ] {
        assert_eq!(decision(ip).await?, deny(Denial::InvalidDestination));
    }
    sqlx::query("UPDATE applications SET expires_at=unixepoch() WHERE id=2")
        .execute(&mut db)
        .await?;
    assert_eq!(decision("192.0.2.128").await?, deny(Denial::Expired));
    assert!(matches!(
        decision("192.0.2.127").await?,
        Decision::Allow { .. }
    ));
    sqlx::query(
        "UPDATE applications SET expires_at=unixepoch()+60,invalidated_at=unixepoch() WHERE id=2",
    )
    .execute(&mut db)
    .await?;
    assert_eq!(decision("192.0.2.128").await?, deny(Denial::Invalidated));
    assert!(matches!(
        decision("192.0.2.127").await?,
        Decision::Allow { .. }
    ));
    Ok(())
}

#[tokio::test]
async fn identity_is_checked_again_on_each_read() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let path = tmp.path().join("control.db");
    let mut db = seed(&path).await?;
    let decision = |user, device| check(&path, user, device, "192.0.2.1".parse().unwrap());
    let inactive = deny(Denial::InactiveIdentity);
    assert_eq!(decision(1, 20).await?, inactive);
    assert_eq!(decision(2, 10).await?, inactive);
    assert_eq!(decision(1, 99).await?, inactive);
    assert_eq!(decision(2, 20).await?, deny(Denial::NoApplication));
    assert!(matches!(decision(1, 10).await?, Decision::Allow { .. }));
    sqlx::query("UPDATE devices SET revoked_at=unixepoch() WHERE id=10")
        .execute(&mut db)
        .await?;
    assert_eq!(decision(1, 10).await?, inactive);
    assert!(matches!(decision(1, 11).await?, Decision::Allow { .. }));
    sqlx::query("UPDATE users SET disabled_at=unixepoch() WHERE id=1")
        .execute(&mut db)
        .await?;
    assert_eq!(decision(1, 11).await?, inactive);
    Ok(())
}

#[tokio::test]
async fn sso_database_rejects_legacy_issuers() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let path = tmp.path().join("control.db");
    let mut db = seed(&path).await?;
    sqlx::query("INSERT INTO auth_mode (id,issuer,client_id) VALUES (1,'b','test')")
        .execute(&mut db)
        .await?;
    assert_eq!(
        check(&path, 1, 10, "192.0.2.1".parse()?).await?,
        deny(Denial::InactiveIdentity)
    );
    assert!(matches!(
        check(&path, 2, 20, "198.51.100.1".parse()?).await?,
        Decision::Allow {
            application_id: 4,
            ..
        }
    ));
    Ok(())
}

#[tokio::test]
async fn cli_denies_on_error_and_leaves_database_unchanged() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let path = tmp.path().join("control.db");
    let run = |ip| {
        Command::new(env!("CARGO_BIN_EXE_outpost-gateway"))
            .arg("check")
            .arg(&path)
            .args(["1", "10", ip])
            .output()
            .unwrap()
    };
    assert_eq!(run("192.0.2.1").status.code(), Some(2));
    assert!(!path.exists());
    let mut db = seed(&path).await?;
    let version = sqlx::query_scalar::<_, i64>("PRAGMA data_version")
        .fetch_one(&mut db)
        .await?;
    for (ip, exit, action) in [("192.0.2.1", 0, "allow"), ("192.0.3.1", 1, "deny")] {
        let output = run(ip);
        assert_eq!(output.status.code(), Some(exit));
        let json: serde_json::Value = serde_json::from_slice(&output.stdout)?;
        assert_eq!(json["action"], action);
    }
    assert_eq!(run("not-an-ip").status.code(), Some(2));
    assert_eq!(
        sqlx::query_scalar::<_, i64>("PRAGMA data_version")
            .fetch_one(&mut db)
            .await?,
        version
    );
    Ok(())
}

#[tokio::test]
async fn packet_index_matches_sql_across_overlaps_gaps_and_revocations() -> TestResult {
    use outpost_gateway::policy::PolicySnapshot;
    let tmp = tempfile::tempdir()?;
    let path = tmp.path().join("control.db");
    let mut db = seed(&path).await?;
    for update in [
        "UPDATE applications SET expires_at=unixepoch()-1 WHERE id=2",
        "UPDATE applications SET invalidated_at=unixepoch() WHERE id=2",
        // The newer /24 overwrites both older halves, including a revoked one.
        "UPDATE applications SET submitted_at=unixepoch(),expires_at=unixepoch()+30 WHERE id=3;
         INSERT INTO application_targets(application_id,network,last,prefix)
         SELECT 3, network,last,prefix FROM application_targets WHERE application_id=1 AND prefix=120",
    ] {
        sqlx::raw_sql(update).execute(&mut db).await?;
        let snapshot = PolicySnapshot::load(&mut db).await?;
        let now = sqlx::query_scalar("SELECT unixepoch()").fetch_one(&mut db).await?;
        for address in [
            "192.0.1.255", "192.0.2.0", "192.0.2.127", "192.0.2.128", "192.0.2.255",
            "192.0.3.0", "203.0.113.0", "203.0.113.1", "203.0.113.2", "::ffff:192.0.2.1",
        ] {
            let ip = address.parse()?;
            assert_eq!(snapshot.decide(1, 10, ip, now), check(&path, 1, 10, ip).await?, "{address}");
        }
    }
    Ok(())
}
