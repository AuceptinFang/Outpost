//! Authorization code + PKCE. One-time browser login and opaque session handles.
use anyhow::{Context, Result, ensure};
use axum::{
    Router,
    extract::{Query, Request, State},
    http::{HeaderMap, StatusCode, header, uri::Authority},
    middleware::{self, Next},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use axum_extra::extract::cookie::{Cookie, CookieJar, Key, PrivateCookieJar, SameSite};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use openidconnect::{
    AuthorizationCode, ClientId, ClientSecret, CsrfToken, EndpointMaybeSet, EndpointNotSet,
    EndpointSet, IssuerUrl, Nonce, OAuth2TokenResponse, PkceCodeChallenge, PkceCodeVerifier,
    RedirectUrl, Scope, TokenResponse,
    core::{
        CoreAuthenticationFlow, CoreClient, CoreJwsSigningAlgorithm, CoreProviderMetadata,
        CoreUserInfoClaims,
    },
    reqwest,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use std::{
    collections::{BTreeSet, HashMap, HashSet},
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
const FLOW_TTL: Duration = Duration::from_secs(300);
const MAX_REPLAYS: usize = 8192;
const CLI_GRANT_TTL: u64 = 60;
const MAX_CLI_GRANTS: usize = 4096;
const MAX_CLI_GRANTS_PER_USER: usize = 8;
const MAX_SESSION: i64 = 8 * 3600;
const SESSION: &str = "outpost_session";
const FLOW: &str = "outpost_login";

#[derive(Serialize, Deserialize)]
enum Landing {
    Home,
    Devices(Option<String>),
    Cli {
        port: u16,
        state: String,
        challenge: String,
    },
}

// The clock and encryption key have the same lifetime. Restarting invalidates
// outstanding cookies, and a wall-clock adjustment cannot extend a login.
#[derive(Serialize, Deserialize)]
struct Flow {
    expires: Duration,
    state: CsrfToken,
    nonce: Nonce,
    verifier: PkceCodeVerifier,
    landing: Landing,
}

impl Flow {
    fn open(key: &Key, cookie: &Cookie<'static>, state: &str, now: Duration) -> Option<Self> {
        if cookie.value().len() > 2048 {
            return None;
        }
        let cookie = PrivateCookieJar::new(key.clone()).decrypt(cookie.clone())?;
        let flow: Self = serde_json::from_str(cookie.value()).ok()?;
        (flow.expires > now && flow.state.secret() == state).then_some(flow)
    }
}

// Both parts of the key are authenticated. Sort by expiry, not callback
// arrival order, so a late callback cannot displace a newer entry.
#[derive(Default)]
struct Replays(BTreeSet<(Duration, [u8; 32])>);

impl Replays {
    fn consume(&mut self, flow: &Flow, now: Duration) -> bool {
        while self.0.first().is_some_and(|(expiry, _)| *expiry <= now) {
            self.0.pop_first();
        }
        let id = Sha256::digest(flow.state.secret().as_bytes()).into();
        if flow.expires <= now || !self.0.insert((flow.expires, id)) {
            return false;
        }
        if self.0.len() > MAX_REPLAYS {
            self.0.pop_first();
        }
        true
    }
}

struct CliGrant {
    reserved: bool,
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
    flow_key: Key,
    started: Instant,
    replays: Mutex<Replays>,
    exchanges: tokio::sync::Semaphore,
    cli_grants: Grants,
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
    pub username: Option<String>,
    pub admin: bool,
    pub local: bool,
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
                && trusted_url(metadata.jwks_uri().url())
                && metadata
                    .userinfo_endpoint()
                    .is_none_or(|u| trusted_url(u.url())),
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
            flow_key: Key::generate(),
            started: Instant::now(),
            replays: Mutex::default(),
            exchanges: tokio::sync::Semaphore::new(16),
            cli_grants: Grants::default(),
        };
        Ok(Self {
            pool,
            provider: Some(Arc::new(provider)),
        })
    }

    pub fn oidc_enabled(&self) -> bool {
        self.provider.is_some()
    }

    pub fn reserve_cli_grant(&self, grant: String, verifier: &str) -> Option<GrantReservation> {
        GrantReservation::reserve(&self.provider.as_ref()?.cli_grants, grant, verifier)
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

fn digest(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

async fn authenticate(
    State(auth): State<Auth>,
    jar: CookieJar,
    mut req: Request,
    next: Next,
) -> Response {
    // Console requests use the browser session. Never fall back to a cookie
    // or local privileges when a deprecated bearer credential is presented.
    if req
        .headers()
        .get_all(header::AUTHORIZATION)
        .iter()
        .any(|value| {
            value
                .as_bytes()
                .get(..7)
                .is_some_and(|v| v.eq_ignore_ascii_case(b"Bearer "))
        })
    {
        return (StatusCode::UNAUTHORIZED, "loginRequired").into_response();
    }
    let viewer = if let Some(p) = auth.provider {
        let unauthorized = || (StatusCode::UNAUTHORIZED, "loginRequired").into_response();
        let Some(cookie) = jar.get(SESSION) else {
            return unauthorized();
        };
        let row: Result<Option<(i64, String, Option<String>, Option<i64>)>, _> = sqlx::query_as(
            "SELECT u.id,u.subject,u.username,u.disabled_at FROM console_sessions s JOIN users u ON u.id=s.user_id
             WHERE s.digest=? AND s.expires_at>unixepoch() AND u.issuer=?",
        )
        .bind(digest(cookie.value()))
        .bind(&p.issuer)
        .fetch_optional(&auth.pool)
        .await;
        match row {
            Ok(Some((id, subject, username, None))) => Viewer {
                id: Some(id),
                admin: p.admins.contains(&subject),
                subject,
                username,
                local: false,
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
            username: None,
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

fn start_oidc(p: &Provider, landing: Landing) -> Response {
    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    let (url, state, nonce) = p
        .client
        .authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            CsrfToken::new_random,
            Nonce::new_random,
        )
        .add_scope(Scope::new("profile".into()))
        .set_pkce_challenge(challenge)
        .url();
    let flow = Flow {
        expires: p.started.elapsed() + FLOW_TTL,
        state,
        nonce,
        verifier,
        landing,
    };
    let Ok(value) = serde_json::to_string(&flow) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let mut cookie = p.cookie(FLOW, value, FLOW_TTL.as_secs() as i64);
    cookie.set_path("/auth/callback");
    (
        PrivateCookieJar::new(p.flow_key.clone()).add(cookie),
        Redirect::to(url.as_str()),
    )
        .into_response()
}

type Grants = Arc<Mutex<HashMap<String, CliGrant>>>;

// Keep the slot occupied until registration commits. A cancelled or failed
// registration releases the reservation without competing for a free slot.
pub struct GrantReservation {
    grants: Grants,
    grant: String,
    committed: bool,
}

impl GrantReservation {
    fn reserve(grants: &Grants, grant: String, verifier: &str) -> Option<Self> {
        if !(32..=128).contains(&verifier.len())
            || !verifier
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
        {
            return None;
        }
        let mut entries = grants.lock().ok()?;
        let entry = entries.get_mut(&grant)?;
        if entry.reserved
            || entry.start.elapsed().as_secs() >= CLI_GRANT_TTL
            || entry.challenge != URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
        {
            return None;
        }
        entry.reserved = true;
        Some(Self {
            grants: grants.clone(),
            grant,
            committed: false,
        })
    }

    pub fn user_id(&self) -> Option<i64> {
        let entries = self.grants.lock().ok()?;
        let entry = entries.get(&self.grant)?;
        (entry.start.elapsed().as_secs() < CLI_GRANT_TTL).then_some(entry.user_id)
    }

    pub fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for GrantReservation {
    fn drop(&mut self) {
        if let Ok(mut grants) = self.grants.lock() {
            if self.committed {
                grants.remove(&self.grant);
            } else if let Some(entry) = grants.get_mut(&self.grant) {
                entry.reserved = false;
            }
        }
    }
}

fn insert_cli_grant(
    grants: &mut HashMap<String, CliGrant>,
    grant: String,
    entry: CliGrant,
) -> Result<(), StatusCode> {
    grants.retain(|_, v| v.reserved || v.start.elapsed().as_secs() < CLI_GRANT_TTL);
    let full_user = grants
        .values()
        .filter(|g| g.user_id == entry.user_id)
        .count()
        >= MAX_CLI_GRANTS_PER_USER;
    if full_user || grants.len() >= MAX_CLI_GRANTS {
        let oldest = grants
            .iter()
            .filter(|(_, g)| !g.reserved && (!full_user || g.user_id == entry.user_id))
            .min_by_key(|(_, g)| g.start)
            .map(|(k, _)| k.clone())
            .ok_or(StatusCode::TOO_MANY_REQUESTS)?;
        grants.remove(&oldest);
    }
    grants.insert(grant, entry);
    Ok(())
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
    let grant = CsrfToken::new_random_len(32).secret().clone();
    insert_cli_grant(
        &mut grants,
        grant.clone(),
        CliGrant {
            reserved: false,
            user_id,
            challenge,
            start: Instant::now(),
        },
    )?;
    Ok(format!(
        "http://127.0.0.1:{port}/callback?grant={grant}&state={state}"
    ))
}

async fn login(State(auth): State<Auth>, Query(login): Query<Login>) -> Response {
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
    start_oidc(&p, landing)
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
    let (Some(cookie), Some(state)) = (jar.get(FLOW), query.state) else {
        return Redirect::to("/?auth=expired").into_response();
    };
    let Some(flow) = Flow::open(&p.flow_key, cookie, &state, p.started.elapsed()) else {
        // A late callback from an older tab must not clear the current login.
        return Redirect::to("/?auth=expired").into_response();
    };
    let code = query
        .code
        .filter(|s| !s.is_empty() && query.error.is_none());
    // No unbounded queue of futures waiting for the IdP. Busy callbacks can
    // retry with the same cookie because they have not yet been consumed.
    let permit = if code.is_some() {
        match p.exchanges.try_acquire() {
            Ok(permit) => Some(permit),
            Err(_) => {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    [(header::RETRY_AFTER, "1")],
                    "登录服务繁忙，请稍后刷新此页面。",
                )
                    .into_response();
            }
        }
    } else {
        None
    };
    {
        let Ok(mut replays) = p.replays.lock() else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        if !replays.consume(&flow, p.started.elapsed()) {
            return Redirect::to("/?auth=expired").into_response();
        }
    }
    let mut clear = p.cookie(FLOW, String::new(), 0);
    clear.set_path("/auth/callback");
    let jar = jar.add(clear);
    let (Some(code), Some(permit)) = (code, permit) else {
        return (jar, Redirect::to("/?auth=failed")).into_response();
    };
    let old = jar.get(SESSION).map(|c| digest(c.value()));
    let landing = flow.landing;
    let (cookie, location) =
        match establish(&auth.pool, &p, flow.verifier, flow.nonce, code, old, permit).await {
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

fn normalize_username(raw: &str) -> Option<String> {
    let clean = raw.trim();
    (!clean.is_empty() && clean.chars().count() <= 256 && !clean.chars().any(char::is_control))
        .then(|| clean.to_owned())
}

fn extract_username(
    preferred_username: Option<&str>,
    nickname: Option<&str>,
    name: Option<&str>,
) -> Option<String> {
    [preferred_username, nickname, name]
        .into_iter()
        .flatten()
        .find_map(normalize_username)
}

async fn establish(
    pool: &SqlitePool,
    p: &Provider,
    pkce_verifier: PkceCodeVerifier,
    nonce: Nonce,
    code: String,
    old: Option<Vec<u8>>,
    permit: tokio::sync::SemaphorePermit<'_>,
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
    let mut username = extract_username(
        claims.preferred_username().map(|u| u.as_str()),
        claims
            .nickname()
            .and_then(|n| n.get(None))
            .map(|n| n.as_str()),
        claims.name().and_then(|n| n.get(None)).map(|n| n.as_str()),
    );
    if username.is_none()
        && let Ok(request) = p.client.user_info(
            tokens.access_token().clone(),
            Some(claims.subject().clone()),
        )
    {
        let info: Result<CoreUserInfoClaims, _> = request.request_async(&p.http).await;
        if let Ok(info) = info {
            username = extract_username(
                info.preferred_username().map(|u| u.as_str()),
                info.nickname()
                    .and_then(|n| n.get(None))
                    .map(|n| n.as_str()),
                info.name().and_then(|n| n.get(None)).map(|n| n.as_str()),
            );
        }
    }
    drop(permit);
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM console_sessions WHERE expires_at<=unixepoch() OR digest=?")
        .bind(old)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO users(issuer,subject,username) VALUES(?,?,?)
         ON CONFLICT(issuer,subject) DO UPDATE SET username=COALESCE(excluded.username,users.username)
         WHERE users.disabled_at IS NULL",
    )
    .bind(&p.issuer)
    .bind(subject)
    .bind(&username)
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

    fn flow(expires: Duration) -> Flow {
        Flow {
            expires,
            state: CsrfToken::new("expected".into()),
            nonce: Nonce::new("nonce".into()),
            verifier: PkceCodeVerifier::new("v".repeat(43)),
            landing: Landing::Home,
        }
    }

    #[test]
    fn encrypted_flow_expires_and_is_bound_to_the_process_and_state() {
        let key = Key::generate();
        let mut f = flow(FLOW_TTL);
        f.landing = Landing::Cli {
            port: 52800,
            state: "s".repeat(64),
            challenge: "p".repeat(43),
        };
        let response = PrivateCookieJar::new(key.clone())
            .add(Cookie::new(FLOW, serde_json::to_string(&f).unwrap()))
            .into_response();
        let value = response.headers()[header::SET_COOKIE].to_str().unwrap();
        assert!(!value.contains(f.verifier.secret()));
        let cookie = Cookie::parse_encoded(value.to_owned()).unwrap();
        let open = |key, state, now| Flow::open(key, &cookie, state, now);
        let restored = open(&key, "expected", Duration::ZERO).unwrap();
        assert!(matches!(restored.landing, Landing::Cli { port: 52800, .. }));
        assert_eq!(restored.verifier.secret(), f.verifier.secret());
        assert!(open(&key, "expected", FLOW_TTL).is_none());
        assert!(open(&key, "stale", Duration::ZERO).is_none());
        assert!(open(&Key::generate(), "expected", Duration::ZERO).is_none());
    }

    #[test]
    fn replay_cache_is_bounded_expiry_ordered_and_single_use() {
        let mut seen = Replays::default();
        for i in (1..=MAX_REPLAYS + 1).rev() {
            let f = flow(Duration::from_millis(i as u64));
            assert!(seen.consume(&f, Duration::ZERO));
        }
        assert_eq!(seen.0.len(), MAX_REPLAYS);
        assert_eq!(seen.0.first().unwrap().0, Duration::from_millis(2));
        let fresh = flow(FLOW_TTL);
        let now = Duration::from_secs(10);
        assert!(seen.consume(&fresh, now));
        assert!(!seen.consume(&fresh, now));
        assert_eq!(seen.0.len(), 1);
        assert!(!seen.consume(&fresh, FLOW_TTL));
        assert!(seen.0.is_empty());
    }

    fn grant(user_id: i64) -> CliGrant {
        CliGrant {
            reserved: false,
            start: Instant::now(),
            user_id,
            challenge: URL_SAFE_NO_PAD.encode(Sha256::digest("v".repeat(43))),
        }
    }

    #[test]
    fn a_failed_registration_remains_retryable_when_the_user_quota_is_full() {
        let grants = Grants::default();
        let issue = |id: usize, user| {
            insert_cli_grant(&mut grants.lock().unwrap(), id.to_string(), grant(user))
        };
        let reserve =
            |id: usize| GrantReservation::reserve(&grants, id.to_string(), &"v".repeat(43));
        issue(0, 7).unwrap();
        assert!(GrantReservation::reserve(&grants, "0".into(), &"a".repeat(43)).is_none());
        let in_flight = reserve(0).unwrap();
        assert!(reserve(0).is_none());
        for i in 1..MAX_CLI_GRANTS_PER_USER + 20 {
            issue(i, 7).unwrap();
        }
        assert_eq!(grants.lock().unwrap().len(), MAX_CLI_GRANTS_PER_USER);
        drop(in_flight);
        let retry = reserve(0).unwrap();
        assert_eq!(retry.user_id(), Some(7));
        retry.commit();
        assert!(reserve(0).is_none());
    }

    #[test]
    fn full_set_of_in_flight_grants_is_isolated_to_the_account() {
        let grants = Grants::default();
        let mut held = Vec::new();
        for i in 0..MAX_CLI_GRANTS_PER_USER {
            insert_cli_grant(&mut grants.lock().unwrap(), i.to_string(), grant(1)).unwrap();
            held.push(GrantReservation::reserve(&grants, i.to_string(), &"v".repeat(43)).unwrap());
        }
        let mut entries = grants.lock().unwrap();
        assert_eq!(
            insert_cli_grant(&mut entries, "more".into(), grant(1)),
            Err(StatusCode::TOO_MANY_REQUESTS)
        );
        assert!(insert_cli_grant(&mut entries, "other".into(), grant(2)).is_ok());
    }

    #[test]
    fn extracts_display_username_by_priority_and_filters_invalid_values() {
        assert_eq!(
            extract_username(Some(" alice "), Some("nick"), Some("Alice Wang")).as_deref(),
            Some("alice")
        );
        assert_eq!(
            extract_username(Some("  "), Some("nick"), Some("Alice Wang")).as_deref(),
            Some("nick")
        );
        assert_eq!(
            extract_username(None, Some("bad\nname"), Some("张三")).as_deref(),
            Some("张三")
        );
        let too_long = "a".repeat(257);
        assert_eq!(extract_username(Some(&too_long), None, None), None);
    }
}
