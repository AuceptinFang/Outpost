//! Authorization code + PKCE. Only opaque session handles go to the browser.
use anyhow::{Context, Result, ensure};
use axum::{
    Router,
    extract::{Query, Request, State},
    http::{HeaderMap, StatusCode, header, uri::Authority},
    middleware::{self, Next},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use openidconnect::{
    AuthorizationCode, ClientId, ClientSecret, CsrfToken, EndpointMaybeSet, EndpointNotSet,
    EndpointSet, IssuerUrl, Nonce, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, TokenResponse,
    core::{CoreAuthenticationFlow, CoreClient, CoreJwsSigningAlgorithm, CoreProviderMetadata},
    reqwest,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use std::{
    collections::{HashMap, HashSet},
    env,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

type Client = CoreClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;
const FLOW_TTL: u64 = 300;
const CLI_GRANT_TTL: u64 = 60;
const MAX_SESSION: i64 = 8 * 3600;
const SESSION: &str = "outpost_session";
const FLOW: &str = "outpost_login";

enum Landing {
    Home,
    Devices(Option<String>),
    Cli {
        port: u16,
        state: String,
        challenge: String,
    },
}

struct Pending {
    landing: Landing,
    start: Instant,
    state: String,
    nonce: Nonce,
    verifier: PkceCodeVerifier,
}

struct CliGrant {
    user_id: i64,
    challenge: String,
    start: Instant,
}

struct Provider {
    issuer: String,
    origin: String,
    admins: HashSet<String>,
    http: reqwest::Client,
    client: Client,
    pending: Mutex<HashMap<String, Pending>>,
    cli_grants: Mutex<HashMap<String, CliGrant>>,
}

#[derive(Clone)]
pub struct Auth {
    pool: SqlitePool,
    provider: Option<Arc<Provider>>,
}

#[derive(Clone, Serialize)]
pub struct Viewer {
    pub id: Option<i64>,
    pub subject: String,
    pub admin: bool,
    pub local: bool,
    /// Signed in with an agent token rather than a browser session.
    pub agent: bool,
}

fn env_value(key: &str) -> Result<Option<String>> {
    match env::var(key) {
        Ok(v) if !v.trim().is_empty() => Ok(Some(v)),
        Err(env::VarError::NotPresent) => Ok(None),
        _ => anyhow::bail!("invalid {key}"),
    }
}

fn trusted_url(url: &reqwest::Url) -> bool {
    url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
        && (url.scheme() == "https"
            || (url.scheme() == "http"
                && matches!(url.host_str(), Some("localhost" | "127.0.0.1"))))
}

impl Auth {
    pub async fn load(pool: SqlitePool, port: u16) -> Result<Self> {
        let binding: Option<(String, String)> =
            sqlx::query_as("SELECT issuer,client_id FROM auth_mode WHERE id=1")
                .fetch_optional(&pool)
                .await?;
        if !env::vars_os().any(|(k, _)| k.to_string_lossy().starts_with("OUTPOST_OIDC_")) {
            ensure!(
                binding.is_none(),
                "this database requires OIDC configuration"
            );
            return Ok(Self {
                pool,
                provider: None,
            });
        }
        let issuer = env_value("OUTPOST_OIDC_ISSUER")?
            .unwrap_or_else(|| "https://sso.buptmerak.cn/application/o/proxy-test/".into());
        let id = env_value("OUTPOST_OIDC_CLIENT_ID")?.unwrap_or_else(|| "proxy_test".into());
        if let Some((expected, client)) = &binding {
            ensure!(
                expected == &issuer && client == &id,
                "OIDC issuer or client changed for this database"
            );
        }
        let secret = match (
            env_value("OUTPOST_OIDC_CLIENT_SECRET")?,
            env_value("OUTPOST_OIDC_CLIENT_SECRET_FILE")?,
        ) {
            (Some(value), None) => value,
            (None, Some(path)) => std::fs::read_to_string(path)?.trim_end().to_string(),
            _ => anyhow::bail!("set exactly one OIDC client secret or secret file"),
        };
        ensure!(!secret.trim().is_empty(), "empty client secret");
        let admins = env_value("OUTPOST_OIDC_ADMIN_SUBJECTS")?
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        let origin =
            env_value("OUTPOST_OIDC_ORIGIN")?.unwrap_or_else(|| format!("http://127.0.0.1:{port}"));
        let url = reqwest::Url::parse(&origin)?;
        ensure!(
            trusted_url(&url) && url.origin().ascii_serialization() == origin,
            "invalid OIDC origin"
        );
        let issuer_url = IssuerUrl::new(issuer.clone())?;
        ensure!(
            trusted_url(issuer_url.url()) && issuer_url.url().query().is_none(),
            "invalid OIDC issuer"
        );
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let metadata = CoreProviderMetadata::discover_async(issuer_url, &http)
            .await
            .map_err(|_| anyhow::anyhow!("OIDC discovery or JWKS fetch failed"))?;
        ensure!(
            trusted_url(metadata.authorization_endpoint().url())
                && metadata
                    .token_endpoint()
                    .is_some_and(|u| trusted_url(u.url()))
                && trusted_url(metadata.jwks_uri().url()),
            "insecure provider endpoint"
        );
        ensure!(
            metadata
                .id_token_signing_alg_values_supported()
                .contains(&CoreJwsSigningAlgorithm::EcdsaP256Sha256),
            "issuer must support ES256"
        );
        let client = CoreClient::from_provider_metadata(
            metadata,
            ClientId::new(id.clone()),
            Some(ClientSecret::new(secret)),
        )
        .set_redirect_uri(RedirectUrl::new(format!("{origin}/auth/callback"))?);
        sqlx::query(
            "INSERT INTO auth_mode(id,issuer,client_id) VALUES(1,?,?) ON CONFLICT(id) DO NOTHING",
        )
        .bind(&issuer)
        .bind(&id)
        .execute(&pool)
        .await?;
        let bound: (String, String) =
            sqlx::query_as("SELECT issuer,client_id FROM auth_mode WHERE id=1")
                .fetch_one(&pool)
                .await?;
        ensure!(
            bound.0 == issuer && bound.1 == id,
            "OIDC database binding mismatch"
        );
        let provider = Provider {
            issuer,
            origin,
            admins,
            http,
            client,
            pending: Mutex::new(HashMap::new()),
            cli_grants: Mutex::new(HashMap::new()),
        };
        Ok(Self {
            pool,
            provider: Some(Arc::new(provider)),
        })
    }

    pub fn oidc_enabled(&self) -> bool {
        self.provider.is_some()
    }

    /// Consume a one-time PKCE CLI login grant issued by `/auth/cli`.
    pub fn consume_cli_grant(&self, grant: &str, verifier: &str) -> Option<i64> {
        let p = self.provider.as_deref()?;
        if !(32..=128).contains(&verifier.len())
            || !verifier
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
        {
            return None;
        }
        let mut grants = p.cli_grants.lock().ok()?;
        grants.retain(|_, v| v.start.elapsed().as_secs() < CLI_GRANT_TTL);
        let entry = grants.remove(grant)?;
        let expected = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        (entry.challenge == expected).then_some(entry.user_id)
    }

    pub fn routes(&self) -> Router {
        Router::new()
            .route("/auth/login", get(login))
            .route("/auth/cli", get(cli_login))
            .route("/auth/callback", get(callback))
            .route("/auth/logout", post(logout))
            .with_state(self.clone())
            .layer(middleware::from_fn_with_state(self.clone(), same_origin))
    }

    pub fn protect(&self, app: Router<SqlitePool>) -> Router<SqlitePool> {
        app.layer(middleware::from_fn_with_state(self.clone(), authenticate))
            .layer(middleware::from_fn_with_state(self.clone(), same_origin))
    }
}

fn valid_origin(headers: &HeaderMap, oidc: Option<&Provider>) -> bool {
    let Some(host) = headers.get(header::HOST).and_then(|h| h.to_str().ok()) else {
        return false;
    };
    let origin = match oidc {
        Some(p) if p.origin.split_once("://").is_some_and(|(_, h)| h == host) => p.origin.clone(),
        Some(_) => return false,
        None => {
            let Ok(authority) = host.parse::<Authority>() else {
                return false;
            };
            if !matches!(authority.host(), "localhost" | "127.0.0.1") {
                return false;
            }
            format!("http://{host}")
        }
    };
    headers
        .get(header::ORIGIN)
        .is_none_or(|v| v == origin.as_str())
}

async fn same_origin(State(auth): State<Auth>, req: Request, next: Next) -> Response {
    let path = req.uri().path();
    let needs_header =
        path == "/auth/logout" || (path.starts_with("/api/") && path != "/api/v1/overview");
    if !valid_origin(req.headers(), auth.provider.as_deref())
        || (needs_header
            && !req
                .headers()
                .get("x-outpost-console")
                .is_some_and(|h| h == "1"))
    {
        return (StatusCode::FORBIDDEN, "forbidden").into_response();
    }
    let mut response = next.run(req).await;
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        header::HeaderValue::from_static("no-referrer"),
    );
    response
}

pub(crate) fn digest(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

async fn authenticate(
    State(auth): State<Auth>,
    jar: CookieJar,
    mut req: Request,
    next: Next,
) -> Response {
    let bearer = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::to_owned);
    let viewer = if let (Some(p), Some(token)) = (&auth.provider, bearer) {
        // An agent token acts as its owner, on route rules and, for an
        // administrator, the settings. The role is checked on every request.
        let row: Result<Option<(i64, String, Option<i64>)>, _> = sqlx::query_as(
            "SELECT u.id,u.subject,u.disabled_at FROM agent_tokens t JOIN users u ON u.id=t.user_id
             WHERE t.digest=? AND t.expires_at>unixepoch() AND u.issuer=?",
        )
        .bind(digest(&token))
        .bind(&p.issuer)
        .fetch_optional(&auth.pool)
        .await;
        match row {
            Ok(Some((id, subject, None))) => {
                let admin = p.admins.contains(&subject);
                if !crate::agent::allowed(req.method(), req.uri().path(), admin) {
                    return (StatusCode::FORBIDDEN, "forbidden").into_response();
                }
                Viewer {
                    id: Some(id),
                    admin,
                    subject,
                    local: false,
                    agent: true,
                }
            }
            Ok(Some(_)) => return (StatusCode::FORBIDDEN, "forbidden").into_response(),
            Ok(None) => return (StatusCode::UNAUTHORIZED, "tokenInvalid").into_response(),
            Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
        }
    } else if let Some(p) = auth.provider {
        let unauthorized = || (StatusCode::UNAUTHORIZED, "loginRequired").into_response();
        let Some(cookie) = jar.get(SESSION) else {
            return unauthorized();
        };
        let row:Result<Option<(i64,String,Option<i64>)>,_>=sqlx::query_as(
            "SELECT u.id,u.subject,u.disabled_at FROM console_sessions s JOIN users u ON u.id=s.user_id
             WHERE s.digest=? AND s.expires_at>unixepoch() AND u.issuer=?")
            .bind(digest(cookie.value())).bind(&p.issuer).fetch_optional(&auth.pool).await;
        match row {
            Ok(Some((id, subject, None))) => Viewer {
                id: Some(id),
                admin: p.admins.contains(&subject),
                subject,
                local: false,
                agent: false,
            },
            Ok(Some(_)) => return (StatusCode::FORBIDDEN, "forbidden").into_response(),
            Ok(None) => return unauthorized(),
            Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
        }
    } else {
        Viewer {
            id: None,
            admin: true,
            local: true,
            subject: "local".to_owned(),
            agent: false,
        }
    };
    if !viewer.admin && req.uri().path() == "/api/v1/overview" {
        return (StatusCode::FORBIDDEN, "forbidden").into_response();
    }
    req.extensions_mut().insert(viewer);
    next.run(req).await
}

impl Provider {
    fn cookie(&self, name: &'static str, value: String, ttl: i64) -> Cookie<'static> {
        Cookie::build((name, value))
            .path("/")
            .http_only(true)
            .same_site(SameSite::Lax)
            .secure(self.origin.starts_with("https://"))
            .max_age(time::Duration::seconds(ttl))
            .build()
    }
}

#[derive(Deserialize)]
struct Login {
    devices: Option<bool>,
    pair: Option<String>,
}

fn normalize_pair_code(raw: &str) -> Option<String> {
    let text = raw.replace([' ', '-'], "").to_ascii_uppercase();
    (text.len() == 12 && text.bytes().all(|c| c.is_ascii_hexdigit())).then_some(text)
}

fn valid_cli_token(raw: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&raw.len())
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn start_oidc(p: &Provider, jar: CookieJar, landing: Landing) -> Response {
    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    let (url, state, nonce) = p
        .client
        .authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            CsrfToken::new_random,
            Nonce::new_random,
        )
        .set_pkce_challenge(challenge)
        .url();
    let mut pending = p.pending.lock().expect("login cache");
    pending.retain(|_, v| v.start.elapsed().as_secs() < FLOW_TTL);
    if pending.len() >= 512 {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let key = CsrfToken::new_random_len(32).secret().clone();
    pending.insert(
        key.clone(),
        Pending {
            landing,
            start: Instant::now(),
            state: state.secret().clone(),
            nonce,
            verifier,
        },
    );
    (
        jar.add(p.cookie(FLOW, key, FLOW_TTL as i64)),
        Redirect::to(url.as_str()),
    )
        .into_response()
}

fn issue_cli_redirect(
    p: &Provider,
    user_id: i64,
    port: u16,
    state: &str,
    challenge: String,
) -> Result<String, StatusCode> {
    let mut grants = p
        .cli_grants
        .lock()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    grants.retain(|_, v| v.start.elapsed().as_secs() < CLI_GRANT_TTL);
    if grants.len() >= 512 {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    let grant = CsrfToken::new_random_len(32).secret().clone();
    grants.insert(
        grant.clone(),
        CliGrant {
            user_id,
            challenge,
            start: Instant::now(),
        },
    );
    Ok(format!(
        "http://127.0.0.1:{port}/callback?grant={grant}&state={state}"
    ))
}

async fn login(State(auth): State<Auth>, jar: CookieJar, Query(login): Query<Login>) -> Response {
    let Some(p) = auth.provider else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let landing = if let Some(code) = login.pair.as_deref().and_then(normalize_pair_code) {
        Landing::Devices(Some(code))
    } else if login.devices.unwrap_or(false) {
        Landing::Devices(None)
    } else {
        Landing::Home
    };
    start_oidc(&p, jar, landing)
}

#[derive(Deserialize)]
struct CliLogin {
    port: u16,
    state: String,
    challenge: String,
}

async fn cli_login(
    State(auth): State<Auth>,
    jar: CookieJar,
    Query(query): Query<CliLogin>,
) -> Response {
    let Some(p) = auth.provider else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if query.port < 1024
        || !valid_cli_token(&query.state, 16, 64)
        || !valid_cli_token(&query.challenge, 43, 43)
    {
        return (StatusCode::BAD_REQUEST, "invalidCliLogin").into_response();
    }
    if let Some(cookie) = jar.get(SESSION) {
        let row: Result<Option<(i64, Option<i64>)>, _> = sqlx::query_as(
            "SELECT u.id,u.disabled_at FROM console_sessions s JOIN users u ON u.id=s.user_id
             WHERE s.digest=? AND s.expires_at>unixepoch() AND u.issuer=?",
        )
        .bind(digest(cookie.value()))
        .bind(&p.issuer)
        .fetch_optional(&auth.pool)
        .await;
        match row {
            Ok(Some((user_id, None))) => {
                return match issue_cli_redirect(
                    &p,
                    user_id,
                    query.port,
                    &query.state,
                    query.challenge,
                ) {
                    Ok(location) => Redirect::to(&location).into_response(),
                    Err(status) => status.into_response(),
                };
            }
            Ok(Some((_, Some(_)))) => return Redirect::to("/?auth=disabled").into_response(),
            Ok(None) => (),
            Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
        }
    }
    start_oidc(
        &p,
        jar,
        Landing::Cli {
            port: query.port,
            state: query.state,
            challenge: query.challenge,
        },
    )
}

#[derive(Deserialize)]
struct Callback {
    state: Option<String>,
    code: Option<String>,
    error: Option<String>,
}
async fn callback(
    State(auth): State<Auth>,
    jar: CookieJar,
    Query(query): Query<Callback>,
) -> Response {
    let Some(p) = auth.provider else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let pending = jar
        .get(FLOW)
        .and_then(|cookie| p.pending.lock().ok()?.remove(cookie.value()));
    let jar = jar.add(p.cookie(FLOW, String::new(), 0));
    let Some(flow) = pending.filter(|f| {
        f.start.elapsed().as_secs() < FLOW_TTL && Some(&f.state) == query.state.as_ref()
    }) else {
        return (jar, Redirect::to("/?auth=expired")).into_response();
    };
    let Some(code) = query
        .code
        .filter(|s| !s.is_empty() && query.error.is_none())
    else {
        return (jar, Redirect::to("/?auth=failed")).into_response();
    };
    let old = jar.get(SESSION).map(|c| digest(c.value()));
    let (landing, verifier, nonce) = (flow.landing, flow.verifier, flow.nonce);
    let (cookie, location) = match establish(&auth.pool, &p, verifier, nonce, code, old).await {
        Ok(Some((cookie, user_id))) => {
            let location = match landing {
                Landing::Home => "/".to_owned(),
                Landing::Devices(None) => "/#/devices".to_owned(),
                Landing::Devices(Some(pair)) => format!("/#/devices?code={pair}"),
                Landing::Cli {
                    port,
                    state,
                    challenge,
                } => match issue_cli_redirect(&p, user_id, port, &state, challenge) {
                    Ok(url) => url,
                    Err(status) => return (jar.add(cookie), status).into_response(),
                },
            };
            (cookie, location)
        }
        Ok(None) => (
            p.cookie(SESSION, String::new(), 0),
            "/?auth=disabled".to_owned(),
        ),
        Err(_) => return (jar, Redirect::to("/?auth=failed")).into_response(),
    };
    (jar.add(cookie), Redirect::to(&location)).into_response()
}

async fn establish(
    pool: &SqlitePool,
    p: &Provider,
    pkce_verifier: PkceCodeVerifier,
    nonce: Nonce,
    code: String,
    old: Option<Vec<u8>>,
) -> Result<Option<(Cookie<'static>, i64)>> {
    let tokens = p
        .client
        .exchange_code(AuthorizationCode::new(code))?
        .set_pkce_verifier(pkce_verifier)
        .request_async(&p.http)
        .await?;
    let verifier = p
        .client
        .id_token_verifier()
        .set_allowed_algs([CoreJwsSigningAlgorithm::EcdsaP256Sha256]);
    let claims = tokens
        .id_token()
        .context("missing id token")?
        .claims(&verifier, &nonce)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
    let ttl = (claims.expiration().timestamp() - now).min(MAX_SESSION);
    ensure!(
        ttl > 0 && claims.issue_time().timestamp() <= now + 60,
        "invalid token time"
    );
    let subject = claims.subject().as_str();
    ensure!(!subject.trim().is_empty(), "missing sub");
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM console_sessions WHERE expires_at<=unixepoch() OR digest=?")
        .bind(old)
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO users(issuer,subject) VALUES(?,?) ON CONFLICT DO NOTHING")
        .bind(&p.issuer)
        .bind(subject)
        .execute(&mut *tx)
        .await?;
    let id: Option<i64> = sqlx::query_scalar(
        "SELECT id FROM users WHERE issuer=? AND subject=? AND disabled_at IS NULL",
    )
    .bind(&p.issuer)
    .bind(subject)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(id) = id else {
        tx.commit().await?;
        return Ok(None);
    };
    let handle = CsrfToken::new_random_len(32).secret().clone();
    sqlx::query("INSERT INTO console_sessions(digest,user_id,expires_at) VALUES(?,?,?)")
        .bind(digest(&handle))
        .bind(id)
        .bind(now + ttl)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Some((p.cookie(SESSION, handle, ttl), id)))
}

async fn logout(State(auth): State<Auth>, jar: CookieJar) -> Response {
    let Some(p) = auth.provider else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if let Some(session) = jar.get(SESSION)
        && sqlx::query("DELETE FROM console_sessions WHERE digest=?")
            .bind(digest(session.value()))
            .execute(&auth.pool)
            .await
            .is_err()
    {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    (
        jar.add(p.cookie(SESSION, String::new(), 0)),
        StatusCode::NO_CONTENT,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_pair_code_and_cli_tokens() {
        assert_eq!(
            normalize_pair_code("abcd-1234-ef56").as_deref(),
            Some("ABCD1234EF56")
        );
        assert_eq!(normalize_pair_code("https://evil.example"), None);
        assert_eq!(normalize_pair_code("ABCD1234EF5"), None);
        assert!(valid_cli_token("0123456789abcdef_-", 16, 64));
        assert!(!valid_cli_token("short", 16, 64));
        assert!(!valid_cli_token("bad/char?injected=1", 16, 64));
    }
}
