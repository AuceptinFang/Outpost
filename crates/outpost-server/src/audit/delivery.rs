//! No network I/O in control transactions. One worker per destination, with
//! stable IDs across retries (including "accepted remotely, ACK lost").
use super::Targets;
use aliyun_log_sdk_protobuf::{Log, LogGroup};
use aliyun_log_sdk_sign::{QueryParams, sign_v1};
use anyhow::{Context, Result, ensure};
use hmac::{Hmac, Mac};
use reqwest::{Client, Method, RequestBuilder, Url, header::HeaderMap};
use serde_json::Value;
use sha2::Sha256;
use sqlx::{FromRow, SqlitePool};
use std::{
    env, fs,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::sleep;

fn setting(name: &str) -> Result<Option<String>> {
    let read = |k: &str| match env::var(k) {
        Ok(s) => Ok(Some(s)),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(_) => anyhow::bail!("invalid {k}"),
    };
    let file = read(&format!("{name}_FILE"))?;
    let value = match (read(name)?, file) {
        (Some(_), Some(_)) => anyhow::bail!("choose {name} or {name}_FILE"),
        (v, None) => v,
        (None, Some(path)) => Some(
            fs::read_to_string(path)
                .with_context(|| format!("reading {name}_FILE"))?
                .trim_end()
                .to_string(),
        ),
    };
    ensure!(
        value.as_ref().is_none_or(|s| !s.trim().is_empty()),
        "empty {name}"
    );
    Ok(value)
}

fn endpoint(raw: &str) -> Result<Url> {
    let url = Url::parse(raw).context("invalid audit destination")?;
    ensure!(
        url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
            && (url.scheme() == "https"
                || (url.scheme() == "http"
                    && matches!(url.host_str(), Some("127.0.0.1" | "[::1]")))),
        "use HTTPS for external audit destinations"
    );
    Ok(url)
}

enum Sink {
    Webhook {
        url: Url,
        secret: Option<String>,
    },
    Sls {
        url: Url,
        id: String,
        key: String,
        token: Option<String>,
    },
}

pub fn start(pool: &SqlitePool) -> Result<Targets> {
    let webhook = setting("OUTPOST_WEBHOOK_URL")?;
    let secret = setting("OUTPOST_WEBHOOK_SECRET")?;
    ensure!(
        secret.is_none() || webhook.is_some(),
        "missing OUTPOST_WEBHOOK_URL"
    );
    let sls = setting("OUTPOST_SLS_ENDPOINT")?;
    let store = setting("OUTPOST_SLS_LOGSTORE")?;
    let id = setting("OUTPOST_SLS_ACCESS_KEY_ID")?;
    let key = setting("OUTPOST_SLS_ACCESS_KEY_SECRET")?;
    let token = setting("OUTPOST_SLS_SECURITY_TOKEN")?;
    let targets = Targets {
        webhook: webhook.is_some(),
        sls: sls.is_some(),
    };
    let mut sinks = Vec::new();
    if let Some(raw) = webhook {
        sinks.push(Sink::Webhook {
            url: endpoint(&raw)?,
            secret,
        });
    }
    match (sls, store, id, key, token) {
        (None, None, None, None, None) => (),
        (Some(raw), Some(store), Some(id), Some(key), token) => {
            let mut url = endpoint(&raw)?;
            ensure!(
                url.path() == "/" && url.query().is_none(),
                "OUTPOST_SLS_ENDPOINT must be a project origin"
            );
            ensure!(
                store
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')),
                "invalid SLS logstore"
            );
            url.set_path(&format!("/logstores/{store}/shards/lb"));
            sinks.push(Sink::Sls {
                url,
                id,
                key,
                token,
            });
        }
        _ => anyhow::bail!("incomplete OUTPOST_SLS configuration"),
    }
    let client = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(8))
        .build()?;
    for sink in sinks {
        tokio::spawn(worker(pool.clone(), client.clone(), sink));
    }
    Ok(targets)
}

#[derive(FromRow)]
struct Event {
    id: i64,
    event_id: String,
    payload: String,
    attempts: i64,
}

impl Sink {
    fn name(&self) -> &'static str {
        match self {
            Self::Webhook { .. } => "webhook",
            Self::Sls { .. } => "sls",
        }
    }
    fn request(&self, client: &Client, rows: &[Event]) -> Result<RequestBuilder> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        match self {
            Self::Webhook { url, secret } => {
                let row = &rows[0];
                let mut request = client
                    .post(url.clone())
                    .header("Content-Type", "application/json")
                    .header("Idempotency-Key", &row.event_id)
                    .header("X-Outpost-Timestamp", now);
                if let Some(secret) = secret {
                    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes())?;
                    mac.update(format!("{now}.").as_bytes());
                    mac.update(row.payload.as_bytes());
                    request = request.header(
                        "X-Outpost-Signature",
                        format!("sha256={}", hex::encode(mac.finalize().into_bytes())),
                    );
                }
                Ok(request.body(row.payload.clone()))
            }
            Self::Sls {
                url,
                id,
                key,
                token,
            } => {
                let mut group = LogGroup::new();
                group.set_source("outpost").set_topic("audit");
                for row in rows {
                    let mut log = Log::from_unixtime(now.try_into()?);
                    let fields: serde_json::Map<String, Value> =
                        serde_json::from_str(&row.payload)?;
                    for (key, value) in fields {
                        let text = if let Value::String(s) = value {
                            s
                        } else {
                            value.to_string()
                        };
                        log.add_content_kv(key, text);
                    }
                    group.add_log(log);
                }
                let raw = group.encode()?;
                let data = lz4_flex::block::compress(&raw);
                let mut headers = HeaderMap::new();
                headers.insert("content-type", "application/x-protobuf".parse()?);
                headers.insert("x-log-bodyrawsize", raw.len().into());
                headers.insert("x-log-compresstype", "lz4".parse()?);
                sign_v1(
                    id,
                    key,
                    token.as_deref(),
                    Method::POST,
                    url.path(),
                    &mut headers,
                    QueryParams::empty(),
                    Some(&data),
                )?;
                for name in ["authorization", "x-acs-security-token"] {
                    if let Some(h) = headers.get_mut(name) {
                        h.set_sensitive(true);
                    }
                }
                Ok(client.post(url.clone()).headers(headers).body(data))
            }
        }
    }
}

async fn worker(pool: SqlitePool, client: Client, sink: Sink) {
    loop {
        match drain(&pool, &client, &sink).await {
            Ok(true) => continue,
            Ok(false) => (),
            Err(_) => eprintln!("audit: {} queue unavailable", sink.name()),
        }
        sleep(Duration::from_secs(1)).await;
    }
}

const SLS_BATCH: i64 = 512;

/// Freeze a bounded set of closed windows before doing any network I/O.
/// A retry must keep the original payload even when more deltas arrive.
async fn queue_windows(pool: &SqlitePool) -> Result<()> {
    let Some(now) = sqlx::query_scalar::<_, i64>(
        "SELECT unixepoch() FROM audit_sls_pending WHERE due_at<=unixepoch() LIMIT 1",
    )
    .fetch_optional(pool)
    .await?
    else {
        return Ok(());
    };
    // Both statements use the same cutoff and total ordering under one write lock.
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    sqlx::query(
        "INSERT INTO audit_outbox(sink,event_id,payload)
         SELECT 'sls',p.event_id,json_object(
            'event_id',p.event_id,'event','traffic.delta',
            'window_start',f.window_start,'window_seconds',f.window_seconds,
            'user_id',f.user_id,'dest_ip',f.dest_ip,'action',f.action,
            'packets',p.packets,'bytes',p.bytes)
         FROM audit_sls_pending p JOIN audit_flows f ON f.id=p.flow_id
         WHERE p.due_at<=? ORDER BY p.due_at,p.flow_id LIMIT ?",
    )
    .bind(now)
    .bind(SLS_BATCH)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "DELETE FROM audit_sls_pending WHERE flow_id IN (
            SELECT flow_id FROM audit_sls_pending WHERE due_at<=? ORDER BY due_at,flow_id LIMIT ?)",
    )
    .bind(now)
    .bind(SLS_BATCH)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

async fn drain(pool: &SqlitePool, client: &Client, sink: &Sink) -> Result<bool> {
    let limit = match sink {
        Sink::Webhook { .. } => 1,
        Sink::Sls { .. } => {
            queue_windows(pool).await?;
            SLS_BATCH
        }
    };
    let mut rows = sqlx::query_as::<_, Event>(
        "SELECT id,event_id,payload,attempts FROM audit_outbox
        WHERE sink=? AND next_at<=unixepoch() ORDER BY next_at,id LIMIT ?",
    )
    .bind(sink.name())
    .bind(limit)
    .fetch_all(pool)
    .await?;
    if rows.is_empty() {
        return Ok(false);
    }
    let mut size = 0;
    let n = rows
        .iter()
        .take_while(|r| {
            size += r.payload.len();
            size <= 1_000_000
        })
        .count();
    rows.truncate(n.max(1));
    // Never persist or log response bodies, URLs, or transport errors bearing credentials.
    let error = match sink.request(client, &rows) {
        Err(_) => Some("encoding".to_string()),
        Ok(req) => match req.send().await {
            Ok(res) if res.status().is_success() => None,
            Ok(res) => Some(format!("HTTP {}", res.status().as_u16())),
            Err(_) => Some("transport".to_string()),
        },
    };
    let mut tx = pool.begin().await?;
    if let Some(ref msg) = error {
        eprintln!(
            "audit: {} delivery failed ({msg}), retry scheduled",
            sink.name()
        );
    }
    for row in rows {
        if let Some(ref msg) = error {
            let delay = (1i64 << row.attempts.min(9)).min(300);
            sqlx::query("UPDATE audit_outbox SET attempts=attempts+1,last_error=?,next_at=unixepoch()+? WHERE id=?")
                .bind(msg).bind(delay).bind(row.id).execute(&mut *tx).await?;
        } else {
            sqlx::query("DELETE FROM audit_outbox WHERE id=?")
                .bind(row.id)
                .execute(&mut *tx)
                .await?;
        }
    }
    tx.commit().await?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aliyun_log_sdk_protobuf::LogGroupList;

    #[tokio::test]
    async fn queues_only_due_deltas_across_batch_boundaries() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let pool = crate::db::open(&dir.path().join("test.db")).await?;
        sqlx::query("INSERT INTO users(issuer,subject) VALUES ('test','alice')")
            .execute(&pool)
            .await?;
        // Local totals include traffic from before SLS was enabled.
        sqlx::query(
            "WITH RECURSIVE seq(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM seq WHERE i<?)
             INSERT INTO audit_flows(id,window_start,window_seconds,user_id,dest_ip,action,packets,bytes)
             SELECT i,i*1200,1200,1,'192.0.2.1','allow',10,600 FROM seq",
        )
        .bind(SLS_BATCH + 2)
        .execute(&pool)
        .await?;
        sqlx::query(
            "INSERT INTO audit_sls_pending(flow_id,event_id,due_at,packets,bytes)
             SELECT id,'flow-'||id,CASE WHEN id=? THEN unixepoch()+3600 ELSE 0 END,2,120
             FROM audit_flows",
        )
        .bind(SLS_BATCH + 2)
        .execute(&pool)
        .await?;
        for expected in [SLS_BATCH, SLS_BATCH + 1, SLS_BATCH + 1] {
            queue_windows(&pool).await?;
            let (queued, packets, bytes, pending): (i64, i64, i64, i64) = sqlx::query_as(
                "SELECT COUNT(*), SUM(json_extract(payload,'$.packets')),
                        SUM(json_extract(payload,'$.bytes')), (SELECT COUNT(*) FROM audit_sls_pending)
                 FROM audit_outbox WHERE sink='sls'",
            )
            .fetch_one(&pool)
            .await?;
            assert_eq!(
                (queued, packets, bytes),
                (expected, 2 * expected, 120 * expected)
            );
            assert_eq!(queued + pending, SLS_BATCH + 2);
        }
        Ok(())
    }

    #[test]
    fn rejects_insecure_and_ambiguous_urls() {
        assert!(endpoint("http://remote.example").is_err());
        assert!(endpoint("https://user:pass@example.org").is_err());
        assert!(endpoint("https://example.org/path?key=test").is_ok());
        assert!(endpoint("http://127.0.0.1:5001").is_ok());
    }

    #[test]
    fn sls_payload_round_trip() -> Result<()> {
        let sink = Sink::Sls {
            url: endpoint("https://example.org/logstores/test/shards/lb")?,
            id: "local-id".into(),
            key: "test".into(),
            token: Some("session".into()),
        };
        let data = Event {
            id: 1,
            event_id: "f1".into(),
            payload: r#"{"event_id":"f1","action":"deny","packets":42}"#.into(),
            attempts: 0,
        };
        let req = sink.request(&Client::new(), &[data])?.build()?;
        assert_eq!(req.headers()["x-acs-security-token"], "session");
        let size = req.headers()["x-log-bodyrawsize"].to_str()?.parse()?;
        let raw = lz4_flex::block::decompress(req.body().unwrap().as_bytes().unwrap(), size)?;
        // The SDK decodes lists. Wrap this single short LogGroup as field 1.
        assert!(raw.len() < 128);
        let mut buf = vec![0x0a, raw.len() as u8];
        buf.extend(raw);
        let decoded = LogGroupList::decode(&buf)?;
        let group = &decoded.log_groups()[0];
        assert_eq!(group.topic().as_deref(), Some("audit"));
        let fields = group.logs()[0].contents();
        assert!(
            fields
                .iter()
                .any(|f| f.key() == "packets" && f.value() == "42")
        );
        assert!(
            fields
                .iter()
                .any(|f| f.key() == "action" && f.value() == "deny")
        );
        Ok(())
    }
}
