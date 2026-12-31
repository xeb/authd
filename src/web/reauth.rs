use crate::adapters::gmail::{http_post_form, write_stored_token, Credentials, TOKEN_URL};
use crate::config::ClientKind;
use crate::scheduler;
use crate::web::AppState;
use anyhow::Context;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Json, Redirect, Response};
use base64::Engine;
use serde_json::json;
use sha2::Digest;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;

pub struct PendingAuth {
    pub verifier: String,
    /// Target key for a bound re-auth, or the client name for an unbound add.
    pub client_name: String,
    /// Which Google multi-account CLI (`Gmail`, `Gdoc`, `Gworkspace`) owns this flow,
    /// controlling required scopes and destination tokens directory.
    pub kind: ClientKind,
    /// `Some(email)` binds the flow to one account; `None` is the add flow,
    /// which accepts whatever account Google returns.
    pub account: Option<String>,
    pub tokens_dir: PathBuf,
    pub credentials_path: PathBuf,
    pub created: Instant,
}

pub struct PendingEnvAuth {
    pub client_key: String,
    pub env_path: PathBuf,
    pub created: Instant,
}

pub struct PendingGoogleAds {
    pub verifier: String,
    pub client_key: String,
    pub creds_dir: PathBuf,
    pub created: Instant,
}

/// The scope that makes a Gmail token useful; requested in the auth URL and
/// re-checked on the callback to catch Google's partial granular consent.
const GMAIL_SCOPE: &str = "https://www.googleapis.com/auth/gmail.modify";

/// Scopes required for `gdoc` (Google Docs, Google Sheets, and Google Drive).
pub const GDOC_REQUIRED_SCOPES: [&str; 3] = [
    "https://www.googleapis.com/auth/documents",
    "https://www.googleapis.com/auth/spreadsheets",
    "https://www.googleapis.com/auth/drive",
];

/// Scopes requested for `gworkspace` (Google Workspace Admin SDK Directory + Reports + Cloud Identity Policy).
pub const GWORKSPACE_SCOPES: [&str; 10] = [
    "https://www.googleapis.com/auth/admin.directory.user",
    "https://www.googleapis.com/auth/admin.directory.user.security",
    "https://www.googleapis.com/auth/admin.directory.group",
    "https://www.googleapis.com/auth/admin.directory.orgunit",
    "https://www.googleapis.com/auth/admin.directory.domain",
    "https://www.googleapis.com/auth/admin.directory.rolemanagement",
    "https://www.googleapis.com/auth/admin.directory.customer.readonly",
    "https://www.googleapis.com/auth/admin.reports.audit.readonly",
    "https://www.googleapis.com/auth/admin.reports.usage.readonly",
    "https://www.googleapis.com/auth/cloud-identity.policies",
];

pub const GWORKSPACE_REQUIRED_SCOPES: [&str; 4] = [
    "https://www.googleapis.com/auth/admin.directory.user",
    "https://www.googleapis.com/auth/admin.directory.group",
    "https://www.googleapis.com/auth/admin.directory.customer.readonly",
    "https://www.googleapis.com/auth/admin.directory.domain",
];

fn google_scopes_param(kind: ClientKind) -> String {
    match kind {
        ClientKind::Gdoc => format!("{} email", GDOC_REQUIRED_SCOPES.join(" ")),
        ClientKind::Gworkspace => format!("{} email", GWORKSPACE_SCOPES.join(" ")),
        _ => format!("{GMAIL_SCOPE} email"),
    }
}

fn required_google_scopes(kind: ClientKind) -> &'static [&'static str] {
    match kind {
        ClientKind::Gdoc => &GDOC_REQUIRED_SCOPES,
        ClientKind::Gworkspace => &GWORKSPACE_REQUIRED_SCOPES,
        _ => &[GMAIL_SCOPE],
    }
}

fn missing_scope_error(kind: ClientKind) -> &'static str {
    match kind {
        ClientKind::Gdoc => {
            "Docs/Sheets/Drive permissions not granted — retry and tick all Google Docs, Sheets, and Drive checkboxes on Google's consent screen"
        }
        ClientKind::Gworkspace => {
            "Workspace Admin permissions not granted — retry and tick all Google Workspace Admin SDK checkboxes on Google's consent screen"
        }
        _ => "Gmail permission not granted — retry and tick the Gmail checkbox on Google's consent screen",
    }
}

const GOOGLE_ADS_SCOPE: &str = "https://www.googleapis.com/auth/adwords";

const PENDING_TTL: Duration = Duration::from_secs(10 * 60);
const NEST_PENDING_TTL: Duration = Duration::from_secs(10 * 60);
const SPOTIFY_PENDING_TTL: Duration = Duration::from_secs(10 * 60);
const GOOGLE_ADS_PENDING_TTL: Duration = Duration::from_secs(10 * 60);

pub fn pkce_pair() -> (String, String) {
    use rand::RngCore;
    let mut raw = [0u8; 64];
    rand::thread_rng().fill_bytes(&mut raw);
    let verifier = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(sha2::Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

pub fn build_google_auth_url_for_kind(
    kind: ClientKind,
    client_id: &str,
    redirect_uri: &str,
    challenge: &str,
    state: &str,
    login_hint: Option<&str>,
) -> String {
    let mut u = url::Url::parse("https://accounts.google.com/o/oauth2/v2/auth").unwrap();
    {
        let mut q = u.query_pairs_mut();
        q.append_pair("client_id", client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("response_type", "code")
            .append_pair("scope", &google_scopes_param(kind))
            .append_pair("access_type", "offline")
            .append_pair(
                "prompt",
                if login_hint.is_some() {
                    "consent"
                } else {
                    "select_account consent"
                },
            )
            .append_pair("code_challenge", challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("state", state);
        if let Some(h) = login_hint {
            q.append_pair("login_hint", h);
        }
    }
    u.into()
}

#[cfg(test)]
pub fn build_google_auth_url(
    client_id: &str,
    redirect_uri: &str,
    challenge: &str,
    state: &str,
    login_hint: Option<&str>,
) -> String {
    build_google_auth_url_for_kind(
        ClientKind::Gmail,
        client_id,
        redirect_uri,
        challenge,
        state,
        login_hint,
    )
}

/// SDM project IDs are UUIDs; anything else is not safe to splice into the
/// partnerconnections URL path.
fn valid_sdm_project_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

pub fn build_nest_auth_url(
    project_id: &str,
    client_id: &str,
    redirect_uri: &str,
    state: &str,
) -> String {
    let mut u = url::Url::parse(&format!(
        "https://nestservices.google.com/partnerconnections/{project_id}/auth"
    ))
    .expect("project_id passed valid_sdm_project_id");
    {
        let mut q = u.query_pairs_mut();
        q.append_pair("redirect_uri", redirect_uri)
            .append_pair("client_id", client_id)
            .append_pair("response_type", "code")
            .append_pair("scope", "https://www.googleapis.com/auth/sdm.service")
            // Both are required or Google returns no refresh_token on re-auth.
            .append_pair("access_type", "offline")
            .append_pair("prompt", "consent")
            .append_pair("state", state);
    }
    u.into()
}

pub const SPOTIFY_SCOPES: &str = "playlist-read-private playlist-read-collaborative \
playlist-modify-public playlist-modify-private user-library-read user-library-modify \
user-top-read user-read-recently-played";

pub fn build_spotify_auth_url(client_id: &str, redirect_uri: &str, state: &str) -> String {
    let mut u = url::Url::parse("https://accounts.spotify.com/authorize").unwrap();
    {
        let mut q = u.query_pairs_mut();
        q.append_pair("client_id", client_id)
            .append_pair("response_type", "code")
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("scope", SPOTIFY_SCOPES)
            .append_pair("state", state);
    }
    u.into()
}

pub fn build_google_ads_auth_url(
    client_id: &str,
    redirect_uri: &str,
    challenge: &str,
    state: &str,
    login_hint: Option<&str>,
) -> String {
    let mut u = url::Url::parse("https://accounts.google.com/o/oauth2/v2/auth").unwrap();
    {
        let mut q = u.query_pairs_mut();
        q.append_pair("client_id", client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("response_type", "code")
            .append_pair("scope", GOOGLE_ADS_SCOPE)
            .append_pair("access_type", "offline")
            .append_pair("prompt", "consent")
            .append_pair("code_challenge", challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("state", state);
        if let Some(h) = login_hint {
            q.append_pair("login_hint", h);
        }
    }
    u.into()
}

async fn google_ads_start(
    state: &Arc<AppState>,
    key: String,
    creds_dir: PathBuf,
    login_hint: Option<String>,
) -> Response {
    let creds_dir_io = creds_dir.clone();
    let client_id = match tokio::task::spawn_blocking(move || {
        crate::adapters::google_ads::load_client_creds(&creds_dir_io).map(|c| c.client_id)
    })
    .await
    {
        Ok(Ok(cid)) => cid,
        _ => return err_redirect("google ads credentials unavailable"),
    };
    let (verifier, challenge) = pkce_pair();
    let state_val = {
        let raw: [u8; 32] = rand::random();
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
    };
    {
        let mut pending = state
            .pending_google_ads
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        pending.retain(|_, p| now.duration_since(p.created) < GOOGLE_ADS_PENDING_TTL);
        pending.insert(
            state_val.clone(),
            PendingGoogleAds {
                verifier,
                client_key: key.clone(),
                creds_dir,
                created: now,
            },
        );
    }
    let redirect_uri = format!("{}/callback/google-ads", state.shared.cfg.server.public_url);
    println!("authd: reauth[{key}]: Google Ads PKCE consent flow started");
    Redirect::to(&build_google_ads_auth_url(
        &client_id,
        &redirect_uri,
        &challenge,
        &state_val,
        login_hint.as_deref(),
    ))
    .into_response()
}

fn spotify_start(state: &Arc<AppState>, key: String, env_path: PathBuf) -> Response {
    let env = crate::adapters::nest::parse_env(&env_path);
    let client_id = match env.get("SPOTIFY_CLIENT_ID") {
        Some(c) => c.clone(),
        None => return err_redirect("spotify credentials unavailable"),
    };
    let state_val = {
        let raw: [u8; 32] = rand::random();
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
    };
    {
        let mut pending = state
            .pending_spotify
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        pending.retain(|_, p| now.duration_since(p.created) < SPOTIFY_PENDING_TTL);
        pending.insert(
            state_val.clone(),
            PendingEnvAuth {
                client_key: key.clone(),
                env_path,
                created: now,
            },
        );
    }
    let redirect_uri = format!("{}/callback/spotify", state.shared.cfg.server.public_url);
    println!("authd: reauth[{key}]: Spotify consent flow started");
    Redirect::to(&build_spotify_auth_url(&client_id, &redirect_uri, &state_val)).into_response()
}

fn nest_start(state: &Arc<AppState>, key: String, env_path: PathBuf) -> Response {
    let env = crate::adapters::nest::parse_env(&env_path);
    let (client_id, project_id) = match (env.get("SDM_CLIENT_ID"), env.get("SDM_PROJECT_ID")) {
        (Some(c), Some(p)) => (c.clone(), p.clone()),
        _ => return err_redirect("nest credentials unavailable"),
    };
    if !valid_sdm_project_id(&project_id) {
        return err_redirect("invalid SDM_PROJECT_ID");
    }
    let state_val = {
        let raw: [u8; 32] = rand::random();
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
    };
    {
        let mut pending = state
            .pending_nest
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        pending.retain(|_, p| now.duration_since(p.created) < NEST_PENDING_TTL);
        pending.insert(
            state_val.clone(),
            PendingEnvAuth {
                client_key: key.clone(),
                env_path,
                created: now,
            },
        );
    }
    let redirect_uri = format!("{}/callback/nest", state.shared.cfg.server.public_url);
    println!("authd: reauth[{key}]: Nest SDM consent flow started");
    Redirect::to(&build_nest_auth_url(
        &project_id,
        &client_id,
        &redirect_uri,
        &state_val,
    ))
    .into_response()
}

/// Which account name to derive the token path from: the bound account's
/// casing when this is a bound re-auth, or Google's returned email on the
/// unbound add flow.
fn token_target_account<'a>(bound_account: Option<&'a str>, email: &'a str) -> &'a str {
    bound_account.unwrap_or(email)
}

fn urlencode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>()
}

/// Redirects to the dashboard with an error flash. Redacts before truncating
/// so token fragments can never survive truncation into a flash message.
fn err_redirect(detail: &str) -> Response {
    let detail = crate::store::redact(detail);
    let detail: String = detail.chars().take(80).collect();
    eprintln!("authd: reauth: error — {detail}");
    Redirect::to(&format!("/?flash=err&detail={}", urlencode(&detail))).into_response()
}

fn start_flow(
    state: &Arc<AppState>,
    pending_name: String,
    kind: ClientKind,
    account: Option<String>,
    tokens_dir: PathBuf,
    credentials_path: PathBuf,
) -> Response {
    let (verifier, challenge) = pkce_pair();
    let state_val = {
        let raw: [u8; 32] = rand::random();
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
    };

    let client_id = {
        let raw = match std::fs::read_to_string(&credentials_path) {
            Ok(r) => r,
            Err(_) => return err_redirect("credentials unavailable"),
        };
        match serde_json::from_str::<Credentials>(&raw) {
            Ok(c) => c.installed.client_id,
            Err(_) => return err_redirect("credentials unavailable"),
        }
    };

    {
        let mut pending = state
            .pending_oauth
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        pending.retain(|_, p: &mut PendingAuth| now.duration_since(p.created) < PENDING_TTL);
        pending.insert(
            state_val.clone(),
            PendingAuth {
                verifier,
                client_name: pending_name,
                kind,
                account: account.clone(),
                tokens_dir,
                credentials_path,
                created: now,
            },
        );
    }

    let redirect_uri = format!("{}/callback/google", state.shared.cfg.server.public_url);
    let url = build_google_auth_url_for_kind(
        kind,
        &client_id,
        &redirect_uri,
        &challenge,
        &state_val,
        account.as_deref(),
    );
    Redirect::to(&url).into_response()
}

pub async fn reauth_start(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    let targets = crate::registry::expand(&state.shared.cfg);
    let target = match targets.iter().find(|t| t.key == key) {
        Some(t) => t.clone(),
        None => return StatusCode::NOT_FOUND.into_response(),
    };
    match (target.kind, target.account) {
        (ClientKind::Gmail | ClientKind::Gdoc | ClientKind::Gworkspace, Some(account)) => {
            let tokens_dir = match target
                .tokens_dir
                .or_else(|| crate::registry::tokens_dir_for(target.kind))
            {
                Some(d) => d,
                None => return err_redirect("unsupported Google OAuth client"),
            };
            let credentials_path = target
                .credentials_path
                .unwrap_or_else(|| crate::registry::credentials_path_for(target.kind));
            println!("authd: reauth[{key}]: Google PKCE flow started (bound)");
            start_flow(&state, key, target.kind, Some(account), tokens_dir, credentials_path)
        }
        (ClientKind::Nest, _) => {
            let env_path = target
                .env_path
                .unwrap_or_else(crate::adapters::nest::default_env_path);
            nest_start(&state, key, env_path)
        }
        (ClientKind::Spotify, _) => {
            let env_path = target
                .env_path
                .unwrap_or_else(crate::adapters::spotify::default_env_path);
            spotify_start(&state, key, env_path)
        }
        (ClientKind::GoogleAds, _) => {
            let creds_dir = target
                .creds_dir
                .unwrap_or_else(crate::adapters::google_ads::default_creds_dir);
            google_ads_start(&state, key, creds_dir, target.login_hint).await
        }
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

pub async fn reauth_add(State(state): State<Arc<AppState>>, Path(client): Path<String>) -> Response {
    let client_cfg = match state.shared.cfg.client.iter().find(|c| c.name == client) {
        Some(c)
            if matches!(
                c.kind,
                ClientKind::Gmail | ClientKind::Gdoc | ClientKind::Gworkspace
            ) =>
        {
            c.clone()
        }
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    let tokens_dir = match crate::registry::tokens_dir_for_client(&client_cfg) {
        Some(d) => d,
        None => return err_redirect("unsupported Google OAuth client"),
    };
    let credentials_path = crate::registry::credentials_path_for_client(&client_cfg);
    println!("authd: reauth[{client}]: Google PKCE flow started (add account)");
    start_flow(
        &state,
        client,
        client_cfg.kind,
        None,
        tokens_dir,
        credentials_path,
    )
}

#[derive(serde::Deserialize)]
pub struct CallbackParams {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug)]
struct CallbackWrite {
    email: String,
    path: PathBuf,
    existed: bool,
}

fn complete_callback_for(
    kind: ClientKind,
    bound_account: Option<&str>,
    code: &str,
    verifier: &str,
    redirect_uri: &str,
    creds: &Credentials,
    tokens_dir: &std::path::Path,
    post: &dyn Fn(&str, &[(&str, &str)]) -> anyhow::Result<String>,
    userinfo: &dyn Fn(&str) -> anyhow::Result<String>,
) -> anyhow::Result<CallbackWrite> {
    let body = post(
        TOKEN_URL,
        &[
            ("code", code),
            ("client_id", creds.installed.client_id.as_str()),
            ("client_secret", creds.installed.client_secret.as_str()),
            ("redirect_uri", redirect_uri),
            ("grant_type", "authorization_code"),
            ("code_verifier", verifier),
        ],
    )
    .map_err(|_| anyhow::anyhow!("token exchange failed"))?;

    let resp: serde_json::Value =
        serde_json::from_str(&body).map_err(|_| anyhow::anyhow!("token exchange failed"))?;

    let granted = resp["scope"].as_str().unwrap_or_default();
    let granted_scopes: Vec<&str> = granted.split_whitespace().collect();
    if !required_google_scopes(kind)
        .iter()
        .all(|req| granted_scopes.contains(req))
    {
        anyhow::bail!("{}", missing_scope_error(kind));
    }

    let access = resp["access_token"]
        .as_str()
        .context("token exchange failed")?
        .to_string();
    let expires_in = resp["expires_in"].as_i64().unwrap_or(3600);
    let refresh = resp["refresh_token"]
        .as_str()
        .map(String::from)
        .context("no refresh token returned")?;

    let userinfo_body = userinfo(&access)?;
    let email = serde_json::from_str::<serde_json::Value>(&userinfo_body)?["email"]
        .as_str()
        .context("no email in userinfo")?
        .to_string();

    if let Some(want) = bound_account {
        if !email.eq_ignore_ascii_case(want) {
            anyhow::bail!("wrong Google account");
        }
    }
    let target_account = token_target_account(bound_account, &email);
    let path = crate::registry::token_path_in(tokens_dir, target_account)
        .context("invalid account email")?;
    let existed = path.exists();
    write_stored_token(&path, &access, Some(refresh), expires_in, &email)?;
    Ok(CallbackWrite {
        email,
        path,
        existed,
    })
}

#[allow(dead_code)]
fn complete_callback(
    bound_account: Option<&str>,
    code: &str,
    verifier: &str,
    redirect_uri: &str,
    creds: &Credentials,
    tokens_dir: &std::path::Path,
    post: &dyn Fn(&str, &[(&str, &str)]) -> anyhow::Result<String>,
    userinfo: &dyn Fn(&str) -> anyhow::Result<String>,
) -> anyhow::Result<CallbackWrite> {
    complete_callback_for(
        ClientKind::Gmail,
        bound_account,
        code,
        verifier,
        redirect_uri,
        creds,
        tokens_dir,
        post,
        userinfo,
    )
}

fn complete_nest_callback(
    code: &str,
    redirect_uri: &str,
    env_path: &std::path::Path,
    post: &dyn Fn(&str, &[(&str, &str)]) -> anyhow::Result<String>,
) -> anyhow::Result<()> {
    let env = crate::adapters::nest::parse_env(env_path);
    let client_id = env
        .get("SDM_CLIENT_ID")
        .context("nest credentials unavailable")?;
    let client_secret = env
        .get("SDM_CLIENT_SECRET")
        .context("nest credentials unavailable")?;
    let body = post(
        TOKEN_URL,
        &[
            ("code", code),
            ("client_id", client_id.as_str()),
            ("client_secret", client_secret.as_str()),
            ("redirect_uri", redirect_uri),
            ("grant_type", "authorization_code"),
        ],
    )
    .map_err(|_| anyhow::anyhow!("token exchange failed"))?;
    let resp: serde_json::Value =
        serde_json::from_str(&body).map_err(|_| anyhow::anyhow!("token exchange failed"))?;
    let refresh = resp["refresh_token"]
        .as_str()
        .context("no refresh token returned")?;
    crate::adapters::nest::write_env_var(env_path, "SDM_REFRESH_TOKEN", refresh)
}

pub async fn nest_callback(
    State(state): State<Arc<AppState>>,
    Query(params): Query<CallbackParams>,
) -> Response {
    if let Some(error) = params.error {
        return err_redirect(&error);
    }
    let code = match params.code {
        Some(c) => c,
        None => return err_redirect("missing code"),
    };
    let state_key = match params.state {
        Some(s) => s,
        None => return err_redirect("state expired"),
    };
    let pending = {
        let mut pending = state
            .pending_nest
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        pending.retain(|_, p| now.duration_since(p.created) < NEST_PENDING_TTL);
        pending.remove(&state_key)
    };
    let pending = match pending {
        Some(p) => p,
        None => return err_redirect("state expired"),
    };

    let redirect_uri = format!("{}/callback/nest", state.shared.cfg.server.public_url);
    let env_path = pending.env_path;
    let client_key = pending.client_key;
    let result = tokio::task::spawn_blocking(move || {
        complete_nest_callback(&code, &redirect_uri, &env_path, &http_post_form)
    })
    .await;

    match result {
        Ok(Ok(())) => {
            println!("authd: reauth[{client_key}]: Nest refresh token written, triggering re-check");
            let sh = state.shared.clone();
            let _ = tokio::task::spawn_blocking(move || {
                scheduler::check_target_blocking(&sh, &client_key)
            })
            .await;
            Redirect::to(&format!("/?flash=ok&detail={}", urlencode("Nest re-authorized")))
                .into_response()
        }
        Ok(Err(e)) => err_redirect(&e.to_string()),
        Err(_) => err_redirect("internal error"),
    }
}

fn complete_spotify_callback(
    code: &str,
    redirect_uri: &str,
    env_path: &std::path::Path,
    post: &dyn Fn(&str, &[(&str, &str)]) -> anyhow::Result<String>,
) -> anyhow::Result<()> {
    let env = crate::adapters::nest::parse_env(env_path);
    let client_id = env
        .get("SPOTIFY_CLIENT_ID")
        .context("spotify credentials unavailable")?;
    let client_secret = env
        .get("SPOTIFY_CLIENT_SECRET")
        .context("spotify credentials unavailable")?;
    let body = post(
        crate::adapters::spotify::TOKEN_URL,
        &[
            ("code", code),
            ("client_id", client_id.as_str()),
            ("client_secret", client_secret.as_str()),
            ("redirect_uri", redirect_uri),
            ("grant_type", "authorization_code"),
        ],
    )
    .map_err(|_| anyhow::anyhow!("token exchange failed"))?;
    let resp: serde_json::Value =
        serde_json::from_str(&body).map_err(|_| anyhow::anyhow!("token exchange failed"))?;
    let refresh = resp["refresh_token"]
        .as_str()
        .context("no refresh token returned")?;
    crate::adapters::nest::write_env_var(env_path, "SPOTIFY_REFRESH_TOKEN", refresh)
}

pub async fn spotify_callback(
    State(state): State<Arc<AppState>>,
    Query(params): Query<CallbackParams>,
) -> Response {
    if let Some(error) = params.error {
        return err_redirect(&error);
    }
    let code = match params.code {
        Some(c) => c,
        None => return err_redirect("missing code"),
    };
    let state_key = match params.state {
        Some(s) => s,
        None => return err_redirect("state expired"),
    };
    let pending = {
        let mut pending = state
            .pending_spotify
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        pending.retain(|_, p| now.duration_since(p.created) < SPOTIFY_PENDING_TTL);
        pending.remove(&state_key)
    };
    let pending = match pending {
        Some(p) => p,
        None => return err_redirect("state expired"),
    };

    let redirect_uri = format!("{}/callback/spotify", state.shared.cfg.server.public_url);
    let env_path = pending.env_path;
    let client_key = pending.client_key;
    let result = tokio::task::spawn_blocking(move || {
        complete_spotify_callback(&code, &redirect_uri, &env_path, &http_post_form)
    })
    .await;

    match result {
        Ok(Ok(())) => {
            println!(
                "authd: reauth[{client_key}]: Spotify refresh token written, triggering re-check"
            );
            let sh = state.shared.clone();
            let _ = tokio::task::spawn_blocking(move || {
                scheduler::check_target_blocking(&sh, &client_key)
            })
            .await;
            Redirect::to(&format!(
                "/?flash=ok&detail={}",
                urlencode("Spotify re-authorized")
            ))
            .into_response()
        }
        Ok(Err(e)) => err_redirect(&e.to_string()),
        Err(_) => err_redirect("internal error"),
    }
}

fn complete_google_ads_callback(
    code: &str,
    verifier: &str,
    redirect_uri: &str,
    creds: &crate::adapters::gmail::InstalledCredentials,
    post: &dyn Fn(&str, &[(&str, &str)]) -> anyhow::Result<String>,
    seal: &dyn Fn(&str) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let body = post(
        TOKEN_URL,
        &[
            ("code", code),
            ("client_id", creds.client_id.as_str()),
            ("client_secret", creds.client_secret.as_str()),
            ("redirect_uri", redirect_uri),
            ("grant_type", "authorization_code"),
            ("code_verifier", verifier),
        ],
    )
    .map_err(|_| anyhow::anyhow!("token exchange failed"))?;
    let resp: serde_json::Value =
        serde_json::from_str(&body).map_err(|_| anyhow::anyhow!("token exchange failed"))?;

    let granted = resp["scope"].as_str().unwrap_or_default();
    let granted_scopes: Vec<&str> = granted.split_whitespace().collect();
    if !granted_scopes.contains(&GOOGLE_ADS_SCOPE) {
        anyhow::bail!("Google Ads permission not granted — retry and approve Google Ads access");
    }
    let refresh = resp["refresh_token"]
        .as_str()
        .context("no refresh token returned")?;
    seal(refresh)
}

pub async fn google_ads_callback(
    State(state): State<Arc<AppState>>,
    Query(params): Query<CallbackParams>,
) -> Response {
    if let Some(error) = params.error {
        return err_redirect(&error);
    }
    let code = match params.code {
        Some(c) => c,
        None => return err_redirect("missing code"),
    };
    let state_key = match params.state {
        Some(s) => s,
        None => return err_redirect("state expired"),
    };
    let pending = {
        let mut pending = state
            .pending_google_ads
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        pending.retain(|_, p| now.duration_since(p.created) < GOOGLE_ADS_PENDING_TTL);
        pending.remove(&state_key)
    };
    let pending = match pending {
        Some(p) => p,
        None => return err_redirect("state expired"),
    };

    let redirect_uri = format!("{}/callback/google-ads", state.shared.cfg.server.public_url);
    let verifier = pending.verifier;
    let creds_dir = pending.creds_dir;
    let client_key = pending.client_key;
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
        let creds = crate::adapters::google_ads::load_client_creds(&creds_dir)
            .map_err(|_| anyhow::anyhow!("google ads credentials unavailable"))?;
        complete_google_ads_callback(
            &code,
            &verifier,
            &redirect_uri,
            &creds,
            &http_post_form,
            &|refresh| crate::adapters::google_ads::seal_refresh_token(&creds_dir, refresh),
        )
    })
    .await;

    match result {
        Ok(Ok(())) => {
            println!(
                "authd: reauth[{client_key}]: Google Ads refresh token sealed in TPM2, triggering re-check"
            );
            let sh = state.shared.clone();
            let _ = tokio::task::spawn_blocking(move || {
                scheduler::check_target_blocking(&sh, &client_key)
            })
            .await;
            Redirect::to(&format!(
                "/?flash=ok&detail={}",
                urlencode("Google Ads re-authorized")
            ))
            .into_response()
        }
        Ok(Err(e)) => err_redirect(&e.to_string()),
        Err(_) => err_redirect("internal error"),
    }
}

fn google_userinfo(access_token: &str) -> anyhow::Result<String> {
    ureq::get("https://www.googleapis.com/oauth2/v2/userinfo")
        .set("Authorization", &format!("Bearer {access_token}"))
        .call()
        .map_err(|_| anyhow::anyhow!("userinfo request failed"))?
        .into_string()
        .map_err(anyhow::Error::from)
}

pub async fn google_callback(
    State(state): State<Arc<AppState>>,
    Query(params): Query<CallbackParams>,
) -> Response {
    if let Some(error) = params.error {
        return err_redirect(&error);
    }

    let code = match params.code {
        Some(c) => c,
        None => return err_redirect("missing code"),
    };
    let state_key = match params.state {
        Some(s) => s,
        None => return err_redirect("state expired"),
    };

    let pending = {
        let mut pending = state
            .pending_oauth
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        pending.retain(|_, p: &mut PendingAuth| now.duration_since(p.created) < PENDING_TTL);
        pending.remove(&state_key)
    };
    let pending = match pending {
        Some(p) => p,
        None => return err_redirect("state expired"),
    };

    let name = pending.client_name.clone();
    let kind = pending.kind;
    let bound_account = pending.account.clone();
    let bound_for_exchange = bound_account.clone();
    let redirect_uri = format!("{}/callback/google", state.shared.cfg.server.public_url);
    let creds_path = pending.credentials_path;
    let tokens_dir = pending.tokens_dir;
    let verifier = pending.verifier;

    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<CallbackWrite> {
        let raw = std::fs::read_to_string(&creds_path)
            .with_context(|| "reading credentials".to_string())?;
        let creds: Credentials = serde_json::from_str(&raw).context("parsing credentials")?;
        complete_callback_for(
            kind,
            bound_for_exchange.as_deref(),
            &code,
            &verifier,
            &redirect_uri,
            &creds,
            &tokens_dir,
            &http_post_form,
            &google_userinfo,
        )
    })
    .await;

    match result {
        Ok(Ok(cw)) => {
            println!(
                "authd: reauth: token written for {} (existing={}) at {}, triggering re-check",
                cw.email,
                cw.existed,
                cw.path.display()
            );
            let target_account = token_target_account(bound_account.as_deref(), &cw.email);
            let key = crate::registry::target_key(
                &crate::registry::expand(&state.shared.cfg)
                    .iter()
                    .find(|t| t.key == name)
                    .map(|t| t.client.clone())
                    .unwrap_or(name.clone()),
                Some(target_account),
            );
            let sh = state.shared.clone();
            let k = key.clone();
            let _ = tokio::task::spawn_blocking(move || scheduler::check_target_blocking(&sh, &k))
                .await;
            let verb = if cw.existed {
                "re-authorized"
            } else {
                "added"
            };
            Redirect::to(&format!(
                "/?flash=ok&detail={}",
                urlencode(&format!("{verb} {}", cw.email))
            ))
            .into_response()
        }
        Ok(Err(e)) => err_redirect(&e.to_string()),
        Err(_) => err_redirect("internal error"),
    }
}

const ALEXA_LOGIN_TTL: Duration = Duration::from_secs(10 * 60);
const ALEXA_STDOUT_DEADLINE: Duration = Duration::from_secs(20);
const ALEXA_COMPLETE_TIMEOUT: Duration = Duration::from_secs(60);
const STDERR_TAIL_CHARS: usize = 300;

pub struct AlexaLogin {
    pub child: tokio::process::Child,
    pub started: Instant,
    pub stdout: Option<tokio::process::ChildStdout>,
}

/// First newline-terminated line in `accumulated_stdout` that starts with `https://`.
pub fn extract_login_url(accumulated_stdout: &str) -> Option<String> {
    accumulated_stdout
        .split_inclusive('\n')
        .filter(|l| l.ends_with('\n'))
        .map(|l| l.trim())
        .find(|l| l.starts_with("https://"))
        .map(|l| l.to_string())
}

#[derive(serde::Deserialize)]
pub struct CompleteBody {
    pub pasted_url: String,
}

fn tail_chars(s: &str, n: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= n {
        s.to_string()
    } else {
        chars[chars.len() - n..].iter().collect()
    }
}

pub async fn alexa_start(State(state): State<Arc<AppState>>, Path(name): Path<String>) -> Response {
    let targets = crate::registry::expand(&state.shared.cfg);
    // Two Alexa tokens re-auth via two different CLI subcommands, both of which
    // print a URL then read a pasted redirect from stdin. The command (AVS)
    // token — identified by its `alexa token-check` probe — uses `login-relay`;
    // the announce (remote-API) token uses `announce-login`.
    let is_command = match targets.iter().find(|t| t.key == name) {
        Some(t) if t.kind == ClientKind::Alexa => t.check_cmd.contains("token-check"),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    let login_arg = if is_command {
        "login-relay"
    } else {
        "announce-login"
    };

    let mut slot = state.alexa_login.lock().await;

    if let Some(mut existing) = slot.take() {
        let _ = existing.child.kill().await;
    }

    let bin = std::env::var("AUTHD_ALEXA_BIN").unwrap_or_else(|_| "alexa".into());
    let mut child = match tokio::process::Command::new(&bin)
        .arg(login_arg)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
    {
        Ok(c) => c,
        Err(_) => {
            return Json(json!({"error": format!("failed to spawn alexa {login_arg}")}))
                .into_response();
        }
    };

    let mut stdout = match child.stdout.take() {
        Some(s) => s,
        None => {
            let _ = child.kill().await;
            return Json(json!({"error": "failed to capture alexa stdout"})).into_response();
        }
    };

    let deadline = Instant::now() + ALEXA_STDOUT_DEADLINE;
    let mut accumulated = String::new();
    let mut buf = [0u8; 1024];
    let url = loop {
        if Instant::now() >= deadline {
            break None;
        }
        match tokio::time::timeout(Duration::from_millis(200), stdout.read(&mut buf)).await {
            Ok(Ok(0)) => break None,
            Ok(Ok(n)) => {
                accumulated.push_str(&String::from_utf8_lossy(&buf[..n]));
                if let Some(u) = extract_login_url(&accumulated) {
                    break Some(u);
                }
            }
            Ok(Err(_)) => break None,
            Err(_) => {
                if let Some(u) = extract_login_url(&accumulated) {
                    break Some(u);
                }
            }
        }
    };

    match url {
        Some(login_url) => {
            println!(
                "authd: reauth[{name}]: login child running, captured login URL ({} chars)",
                login_url.len()
            );
            *slot = Some(AlexaLogin {
                child,
                started: Instant::now(),
                stdout: Some(stdout),
            });
            Json(json!({"login_url": login_url})).into_response()
        }
        None => {
            eprintln!(
                "authd: reauth[{name}]: no login URL from {login_arg} within 20s (killed child)"
            );
            let _ = child.kill().await;
            Json(json!({"error": format!("alexa {login_arg} produced no URL in 20s")}))
                .into_response()
        }
    }
}

pub async fn alexa_complete(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    Json(body): Json<CompleteBody>,
) -> Response {
    let targets = crate::registry::expand(&state.shared.cfg);
    let is_command = match targets.iter().find(|t| t.key == name) {
        Some(t) if t.kind == ClientKind::Alexa => t.check_cmd.contains("token-check"),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };

    let mut slot = state.alexa_login.lock().await;

    let session = match slot.take() {
        Some(s) if s.started.elapsed() < ALEXA_LOGIN_TTL => s,
        _ => {
            return Json(json!({"error": "no login in progress — press Re-authorize again"}))
                .into_response();
        }
    };

    let has_code = if is_command {
        body.pasted_url.contains("code=")
    } else {
        body.pasted_url.contains("openid.oa2.authorization_code=")
    };
    if !has_code {
        *slot = Some(session);
        return Json(json!({"error": "pasted URL missing authorization code"})).into_response();
    }

    println!("authd: reauth[{name}]: pasted URL received (auth code present), relaying to CLI");
    let AlexaLogin {
        mut child,
        mut stdout,
        ..
    } = session;

    if let Some(mut stdin) = child.stdin.take() {
        use tokio::io::AsyncWriteExt;
        let line = format!("{}\n", body.pasted_url);
        if stdin.write_all(line.as_bytes()).await.is_err() {
            let _ = child.kill().await;
            return Json(json!({"error": "failed to send pasted URL to alexa CLI"}))
                .into_response();
        }
        drop(stdin);
    } else {
        let _ = child.kill().await;
        return Json(json!({"error": "alexa CLI stdin unavailable"})).into_response();
    }

    // Keep the child's stdout pipe drained so post-paste log lines don't raise
    // SIGPIPE before the CLI finishes writing its token file.
    if let Some(mut out) = stdout.take() {
        tokio::spawn(async move {
            let mut sink = Vec::new();
            let _ = out.read_to_end(&mut sink).await;
        });
    }

    let wait_result = tokio::time::timeout(ALEXA_COMPLETE_TIMEOUT, child.wait()).await;

    match wait_result {
        Ok(Ok(status)) if status.success() => {
            println!("authd: reauth[{name}]: alexa login succeeded (exit 0), re-checking client");
            let sh = state.shared.clone();
            let n = name.clone();
            let _ = tokio::task::spawn_blocking(move || scheduler::check_target_blocking(&sh, &n))
                .await;
            Json(json!({"ok": true})).into_response()
        }
        Ok(Ok(status)) => {
            let mut stderr_buf = Vec::new();
            if let Some(mut stderr) = child.stderr.take() {
                let _ = stderr.read_to_end(&mut stderr_buf).await;
            }
            let tail = crate::store::redact(&tail_chars(
                &String::from_utf8_lossy(&stderr_buf),
                STDERR_TAIL_CHARS,
            ));
            eprintln!(
                "authd: reauth[{name}]: alexa login FAILED (exit {:?}): {tail}",
                status.code()
            );
            Json(json!({"error": tail})).into_response()
        }
        Ok(Err(_)) => {
            eprintln!("authd: reauth[{name}]: failed waiting for alexa login child");
            Json(json!({"error": "failed waiting for alexa CLI"})).into_response()
        }
        Err(_) => {
            eprintln!("authd: reauth[{name}]: alexa login timed out after 60s (killed child)");
            let _ = child.kill().await;
            Json(json!({"error": "timed out waiting for alexa CLI"})).into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_first_https_line() {
        let out = "Opening your browser to sign in to Amazon. After you log in you will land on a\nBLANK page...\nIf the browser doesn't open, visit this URL manually:\nhttps://www.amazon.com/ap/register?foo=bar\n\nPaste the full URL here: ";
        assert_eq!(
            extract_login_url(out).unwrap(),
            "https://www.amazon.com/ap/register?foo=bar"
        );
        assert!(extract_login_url("no url yet").is_none());
    }

    #[test]
    fn ignores_partial_unterminated_url_line() {
        let partial = "visit this URL manually:\nhttps://www.amazon.com/ap/signin?openid.return_to=https%3A%2F%2Fwww.amazon.com%2Fap%2Fmaplan";
        assert!(extract_login_url(partial).is_none());
        let complete = format!("{partial}ding&openid.oa2.response_type=code\n");
        assert!(extract_login_url(&complete)
            .unwrap()
            .ends_with("openid.oa2.response_type=code"));
    }

    #[test]
    fn pkce_pair_shape() {
        let (v, c) = pkce_pair();
        assert!(v.len() >= 43 && v.len() <= 128);
        assert!(!v.contains('=') && !v.contains('+') && !v.contains('/'));
        use base64::Engine;
        use sha2::Digest;
        let expect = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(sha2::Sha256::digest(v.as_bytes()));
        assert_eq!(c, expect);
    }

    #[test]
    fn bound_auth_url_carries_login_hint_and_plain_consent() {
        let u = build_google_auth_url(
            "CID",
            "https://auth.example.com/callback/google",
            "CHAL",
            "STATE1",
            Some("a@example.com"),
        );
        let parsed = url::Url::parse(&u).unwrap();
        assert_eq!(parsed.host_str(), Some("accounts.google.com"));
        let q: std::collections::HashMap<_, _> = parsed.query_pairs().into_owned().collect();
        assert_eq!(q["client_id"], "CID");
        assert_eq!(q["redirect_uri"], "https://auth.example.com/callback/google");
        assert_eq!(q["response_type"], "code");
        assert_eq!(q["scope"], "https://www.googleapis.com/auth/gmail.modify email");
        assert_eq!(q["access_type"], "offline");
        assert_eq!(q["prompt"], "consent");
        assert_eq!(q["code_challenge"], "CHAL");
        assert_eq!(q["code_challenge_method"], "S256");
        assert_eq!(q["state"], "STATE1");
        assert_eq!(q["login_hint"], "a@example.com");
    }

    #[test]
    fn unbound_auth_url_asks_for_account_chooser_and_omits_hint() {
        let u = build_google_auth_url(
            "CID",
            "https://auth.example.com/callback/google",
            "CHAL",
            "STATE2",
            None,
        );
        let parsed = url::Url::parse(&u).unwrap();
        let q: std::collections::HashMap<_, _> = parsed.query_pairs().into_owned().collect();
        assert_eq!(q["prompt"], "select_account consent");
        assert!(!q.contains_key("login_hint"));
        assert_eq!(q["state"], "STATE2");
    }

    #[test]
    fn token_path_for_rejects_unusable_account_names() {
        assert!(crate::registry::token_path_for("alice@example.com").is_some());
        assert!(crate::registry::token_path_for("../../etc/passwd").is_none());
        assert!(crate::registry::token_path_for("a/b@example.com").is_none());
        assert!(crate::registry::token_path_for("").is_none());
    }

    #[test]
    fn token_path_for_lands_in_the_gmail_cli_tokens_dir() {
        let p = crate::registry::token_path_for("work@example.com").unwrap();
        assert!(
            p.ends_with(".gmail-cli/tokens/work@example.com.json"),
            "got {}",
            p.display()
        );
    }

    #[test]
    fn bound_reauth_targets_bound_account_casing_not_googles() {
        assert_eq!(
            token_target_account(Some("Work@Example.com"), "work@example.com"),
            "Work@Example.com"
        );
        assert_eq!(
            token_target_account(None, "new@example.com"),
            "new@example.com"
        );
    }

    #[test]
    fn post_callback_key_uses_bound_casing_not_googles() {
        let bound = Some("Work@Example.com");
        let google_email = "work@example.com";
        let target_account = token_target_account(bound, google_email);
        let key = crate::registry::target_key("gmail-cli", Some(target_account));
        assert_eq!(key, "gmail-cli:Work@Example.com");
        assert_ne!(key, "gmail-cli:work@example.com");
    }

    fn fake_creds() -> Credentials {
        Credentials {
            installed: crate::adapters::gmail::InstalledCredentials {
                client_id: "cid".into(),
                client_secret: "fake-secret".into(),
            },
        }
    }

    fn callback_tempdir() -> PathBuf {
        let d = std::env::temp_dir().join(format!("authd-callback-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn exchange_ok(_url: &str, _form: &[(&str, &str)]) -> anyhow::Result<String> {
        Ok(r#"{"access_token":"ya29.FAKE","refresh_token":"1//FAKE-REFRESH","expires_in":3600,
               "scope":"openid email https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/gmail.modify"}"#
            .into())
    }

    fn exchange_partial_grant(_url: &str, _form: &[(&str, &str)]) -> anyhow::Result<String> {
        Ok(r#"{"access_token":"ya29.FAKE","refresh_token":"1//FAKE-REFRESH","expires_in":3600,
               "scope":"openid email https://www.googleapis.com/auth/userinfo.email"}"#
            .into())
    }

    fn userinfo_for(email: &str) -> impl Fn(&str) -> anyhow::Result<String> + '_ {
        move |_access: &str| Ok(format!(r#"{{"email":"{email}"}}"#))
    }

    #[test]
    fn complete_callback_bound_rejects_mismatched_email() {
        let dir = callback_tempdir();
        let userinfo = userinfo_for("someone-else@example.com");
        let err = complete_callback(
            Some("work@example.com"),
            "code",
            "verifier",
            "https://auth.example.com/callback/google",
            &fake_creds(),
            &dir,
            &exchange_ok,
            &userinfo,
        )
        .unwrap_err();
        assert!(err.to_string().contains("wrong Google account"));
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn complete_callback_bound_accepts_case_differing_email_targets_bound_casing() {
        let dir = callback_tempdir();
        let userinfo = userinfo_for("work@example.com");
        let cw = complete_callback(
            Some("Work@Example.com"),
            "code",
            "verifier",
            "https://auth.example.com/callback/google",
            &fake_creds(),
            &dir,
            &exchange_ok,
            &userinfo,
        )
        .unwrap();
        assert_eq!(cw.path, dir.join("Work@Example.com.json"));
        assert!(cw.path.exists());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn complete_callback_unbound_writes_arbitrary_mailbox_in_tokens_dir() {
        let dir = callback_tempdir();
        let userinfo = userinfo_for("new@example.com");
        let cw = complete_callback(
            None,
            "code",
            "verifier",
            "https://auth.example.com/callback/google",
            &fake_creds(),
            &dir,
            &exchange_ok,
            &userinfo,
        )
        .unwrap();
        assert_eq!(cw.path, dir.join("new@example.com.json"));
        assert!(!cw.existed);
        let saved = crate::adapters::gmail::read_token(&cw.path).unwrap();
        assert_eq!(saved.email, "new@example.com");
        assert_eq!(saved.access_token, "ya29.FAKE");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn complete_callback_rejects_partial_grant_and_writes_nothing() {
        let dir = callback_tempdir();
        let userinfo = userinfo_for("bob@example.com");
        let err = complete_callback(
            None,
            "code",
            "verifier",
            "https://auth.example.com/callback/google",
            &fake_creds(),
            &dir,
            &exchange_partial_grant,
            &userinfo,
        )
        .unwrap_err();
        assert!(err.to_string().contains("Gmail permission"), "got: {err}");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn complete_callback_rejects_grant_with_no_scope_field() {
        let dir = callback_tempdir();
        let no_scope = |_u: &str, _f: &[(&str, &str)]| -> anyhow::Result<String> {
            Ok(r#"{"access_token":"ya29.FAKE","refresh_token":"1//FAKE","expires_in":3600}"#.into())
        };
        let userinfo = userinfo_for("bob@example.com");
        let err = complete_callback(
            None,
            "code",
            "verifier",
            "https://auth.example.com/callback/google",
            &fake_creds(),
            &dir,
            &no_scope,
            &userinfo,
        )
        .unwrap_err();
        assert!(err.to_string().contains("Gmail permission"), "got: {err}");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn complete_callback_rejects_unusable_email_and_writes_nothing() {
        let dir = callback_tempdir();
        let userinfo = userinfo_for("a/b@example.com");
        let err = complete_callback(
            None,
            "code",
            "verifier",
            "https://auth.example.com/callback/google",
            &fake_creds(),
            &dir,
            &exchange_ok,
            &userinfo,
        )
        .unwrap_err();
        assert!(err.to_string().contains("invalid account email"));
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn spotify_auth_url_targets_accounts_spotify_with_exact_params() {
        let u = build_spotify_auth_url(
            "cid123",
            "https://auth.example.com/callback/spotify",
            "STATEVAL",
        );
        let parsed = url::Url::parse(&u).unwrap();
        assert_eq!(parsed.host_str(), Some("accounts.spotify.com"));
        assert_eq!(parsed.path(), "/authorize");
        let q: std::collections::HashMap<_, _> = parsed.query_pairs().into_owned().collect();
        assert_eq!(q["client_id"], "cid123");
        assert_eq!(q["response_type"], "code");
        assert_eq!(q["redirect_uri"], "https://auth.example.com/callback/spotify");
        assert_eq!(q["state"], "STATEVAL");
        assert!(q["scope"].contains("playlist-modify-private"));
        assert!(q["scope"].contains("user-read-recently-played"));
        assert!(!q.contains_key("code_challenge"));
    }

    #[test]
    fn nest_auth_url_targets_partner_connections_with_exact_params() {
        let u = build_nest_auth_url(
            "00000000-0000-0000-0000-000000000000",
            "CID.apps.googleusercontent.com",
            "https://auth.example.com/callback/nest",
            "STATE9",
        );
        let parsed = url::Url::parse(&u).unwrap();
        assert_eq!(parsed.host_str(), Some("nestservices.google.com"));
        assert_eq!(
            parsed.path(),
            "/partnerconnections/00000000-0000-0000-0000-000000000000/auth"
        );
        let q: std::collections::HashMap<_, _> = parsed.query_pairs().into_owned().collect();
        assert_eq!(q["redirect_uri"], "https://auth.example.com/callback/nest");
        assert_eq!(q["client_id"], "CID.apps.googleusercontent.com");
        assert_eq!(q["response_type"], "code");
        assert_eq!(q["scope"], "https://www.googleapis.com/auth/sdm.service");
        assert_eq!(q["access_type"], "offline");
        assert_eq!(q["prompt"], "consent");
        assert_eq!(q["state"], "STATE9");
    }

    #[test]
    fn sdm_project_id_guard() {
        assert!(valid_sdm_project_id("12345678-1234-4abc-8def-1234567890ab"));
        assert!(!valid_sdm_project_id(""));
        assert!(!valid_sdm_project_id("x/../y"));
        assert!(!valid_sdm_project_id("a b"));
        assert!(!valid_sdm_project_id("x?y=z"));
        assert!(!valid_sdm_project_id(&"a".repeat(65)));
    }

    #[test]
    fn complete_callback_existed_flag_reflects_prior_file_bound_vs_unbound() {
        let dir = callback_tempdir();
        std::fs::write(
            dir.join("work@example.com.json"),
            r#"{"access_token":"old","refresh_token":"old","expires_at":null,"email":"work@example.com"}"#,
        )
        .unwrap();
        let userinfo = userinfo_for("work@example.com");
        let cw = complete_callback(
            Some("work@example.com"),
            "code",
            "verifier",
            "https://auth.example.com/callback/google",
            &fake_creds(),
            &dir,
            &exchange_ok,
            &userinfo,
        )
        .unwrap();
        assert!(cw.existed);
        std::fs::remove_dir_all(&dir).ok();

        let dir2 = callback_tempdir();
        let userinfo2 = userinfo_for("brand-new@example.com");
        let cw2 = complete_callback(
            None,
            "code",
            "verifier",
            "https://auth.example.com/callback/google",
            &fake_creds(),
            &dir2,
            &exchange_ok,
            &userinfo2,
        )
        .unwrap();
        assert!(!cw2.existed);
        std::fs::remove_dir_all(&dir2).ok();
    }

    const NEST_ENV: &str = "\
# creds live here only
SDM_CLIENT_ID=cid.apps.googleusercontent.com
SDM_CLIENT_SECRET=GOCSPX-FAKE
SDM_PROJECT_ID=00000000-0000-0000-0000-000000000000
SDM_REFRESH_TOKEN=1//OLD
";

    fn nest_env_file() -> PathBuf {
        let d = std::env::temp_dir().join(format!("authd-nestcb-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join(".env");
        std::fs::write(&p, NEST_ENV).unwrap();
        p
    }

    #[test]
    fn nest_callback_exchanges_code_and_rewrites_only_the_token_line() {
        let p = nest_env_file();
        let post = |url: &str, form: &[(&str, &str)]| -> anyhow::Result<String> {
            assert_eq!(url, TOKEN_URL);
            assert!(form.contains(&("grant_type", "authorization_code")));
            assert!(form.contains(&("code", "CODE7")));
            assert!(form.contains(&("redirect_uri", "https://auth.example.com/callback/nest")));
            assert!(form.contains(&("client_id", "cid.apps.googleusercontent.com")));
            Ok(
                r#"{"access_token":"ya29.X","refresh_token":"1//BRAND-NEW","expires_in":3599}"#
                    .into(),
            )
        };
        complete_nest_callback("CODE7", "https://auth.example.com/callback/nest", &p, &post)
            .unwrap();
        let after = std::fs::read_to_string(&p).unwrap();
        assert!(after.contains("SDM_REFRESH_TOKEN=1//BRAND-NEW"));
        assert!(!after.contains("1//OLD"));
        assert!(after.contains("# creds live here only"));
        assert!(after.contains("SDM_CLIENT_SECRET=GOCSPX-FAKE"));
        std::fs::remove_dir_all(p.parent().unwrap()).ok();
    }

    #[test]
    fn nest_callback_missing_refresh_token_errors_env_untouched() {
        let p = nest_env_file();
        let post = |_: &str, _: &[(&str, &str)]| -> anyhow::Result<String> {
            Ok(r#"{"access_token":"ya29.X","expires_in":3599}"#.into())
        };
        let err = complete_nest_callback("C", "https://auth.example.com/callback/nest", &p, &post)
            .unwrap_err();
        assert!(err.to_string().contains("no refresh token returned"));
        assert_eq!(std::fs::read_to_string(&p).unwrap(), NEST_ENV);
        std::fs::remove_dir_all(p.parent().unwrap()).ok();
    }

    #[test]
    fn nest_callback_exchange_failure_is_generic_error_env_untouched() {
        let p = nest_env_file();
        let post = |_: &str, _: &[(&str, &str)]| -> anyhow::Result<String> {
            Err(anyhow::anyhow!("400 invalid_grant: code was 4/SECRET-CODE"))
        };
        let err = complete_nest_callback("C", "https://auth.example.com/callback/nest", &p, &post)
            .unwrap_err();
        assert_eq!(err.to_string(), "token exchange failed");
        assert_eq!(std::fs::read_to_string(&p).unwrap(), NEST_ENV);
        std::fs::remove_dir_all(p.parent().unwrap()).ok();
    }

    #[test]
    fn nest_callback_missing_creds_errors_before_posting() {
        let d = std::env::temp_dir().join(format!("authd-nestcb-nocreds-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join(".env");
        std::fs::write(&p, "SDM_PROJECT_ID=x\n").unwrap();
        let post = |_: &str, _: &[(&str, &str)]| -> anyhow::Result<String> {
            panic!("must not exchange without client creds");
        };
        let err = complete_nest_callback("C", "https://auth.example.com/callback/nest", &p, &post)
            .unwrap_err();
        assert!(err.to_string().contains("nest credentials unavailable"));
        std::fs::remove_dir_all(&d).ok();
    }

    fn spotify_env_file() -> PathBuf {
        let d = std::env::temp_dir().join(format!("authd-spotcb-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join(".env");
        std::fs::write(
            &p,
            "SPOTIFY_CLIENT_ID=cid\nSPOTIFY_CLIENT_SECRET=sec\nSPOTIFY_REFRESH_TOKEN=old\n",
        )
        .unwrap();
        p
    }

    #[test]
    fn spotify_callback_exchanges_code_and_rewrites_only_the_token_line() {
        let p = spotify_env_file();
        let post = |url: &str, form: &[(&str, &str)]| -> anyhow::Result<String> {
            assert_eq!(url, crate::adapters::spotify::TOKEN_URL);
            assert!(form.contains(&("code", "CODE7")));
            assert!(form.contains(&("grant_type", "authorization_code")));
            assert!(form.contains(&("redirect_uri", "https://auth.example.com/callback/spotify")));
            assert!(form.contains(&("client_id", "cid")));
            assert!(form.contains(&("client_secret", "sec")));
            Ok(r#"{"access_token":"BQx","refresh_token":"AQD-NEW"}"#.into())
        };
        complete_spotify_callback("CODE7", "https://auth.example.com/callback/spotify", &p, &post)
            .unwrap();
        let after = std::fs::read_to_string(&p).unwrap();
        assert!(after.contains("SPOTIFY_REFRESH_TOKEN=AQD-NEW"));
        assert!(after.contains("SPOTIFY_CLIENT_ID=cid"));
        assert!(!after.contains("=old"));
        std::fs::remove_dir_all(p.parent().unwrap()).ok();
    }

    #[test]
    fn spotify_callback_missing_refresh_token_errors_env_untouched() {
        let p = spotify_env_file();
        let post = |_: &str, _: &[(&str, &str)]| -> anyhow::Result<String> {
            Ok(r#"{"access_token":"BQx"}"#.into())
        };
        let err =
            complete_spotify_callback("C", "https://auth.example.com/callback/spotify", &p, &post)
                .unwrap_err();
        assert!(err.to_string().contains("no refresh token"));
        assert!(std::fs::read_to_string(&p)
            .unwrap()
            .contains("SPOTIFY_REFRESH_TOKEN=old"));
        std::fs::remove_dir_all(p.parent().unwrap()).ok();
    }

    #[test]
    fn spotify_callback_exchange_failure_is_generic_error_env_untouched() {
        let p = spotify_env_file();
        let post = |_: &str, _: &[(&str, &str)]| -> anyhow::Result<String> {
            Err(anyhow::anyhow!("secret-bearing upstream detail"))
        };
        let err =
            complete_spotify_callback("C", "https://auth.example.com/callback/spotify", &p, &post)
                .unwrap_err();
        assert!(!err.to_string().contains("secret-bearing"));
        assert!(std::fs::read_to_string(&p)
            .unwrap()
            .contains("SPOTIFY_REFRESH_TOKEN=old"));
        std::fs::remove_dir_all(p.parent().unwrap()).ok();
    }

    #[test]
    fn gdoc_auth_url_requests_docs_sheets_drive_and_email_scopes() {
        let u = build_google_auth_url_for_kind(
            ClientKind::Gdoc,
            "CID",
            "https://auth.example.com/callback/google",
            "CHAL",
            "STATE_GDOC",
            None,
        );
        let parsed = url::Url::parse(&u).unwrap();
        let q: std::collections::HashMap<_, _> = parsed.query_pairs().into_owned().collect();
        assert_eq!(q["prompt"], "select_account consent");
        assert!(!q.contains_key("login_hint"));
        for req in GDOC_REQUIRED_SCOPES {
            assert!(q["scope"].contains(req), "missing scope {req}");
        }
        assert!(q["scope"].contains("email"));

        let bound = build_google_auth_url_for_kind(
            ClientKind::Gdoc,
            "CID",
            "https://auth.example.com/callback/google",
            "CHAL",
            "STATE_GDOC_2",
            Some("user@example.com"),
        );
        let q2: std::collections::HashMap<_, _> = url::Url::parse(&bound)
            .unwrap()
            .query_pairs()
            .into_owned()
            .collect();
        assert_eq!(q2["prompt"], "consent");
        assert_eq!(q2["login_hint"], "user@example.com");
    }

    #[test]
    fn gdoc_callback_accepts_full_grant_and_rejects_partial_grant() {
        let dir = callback_tempdir();
        let userinfo = userinfo_for("docsuser@example.com");

        let partial = |_u: &str, _f: &[(&str, &str)]| -> anyhow::Result<String> {
            Ok(r#"{"access_token":"ya29.P","refresh_token":"1//P","expires_in":3600,
                   "scope":"openid email https://www.googleapis.com/auth/documents https://www.googleapis.com/auth/drive"}"#
                .into())
        };
        let err = complete_callback_for(
            ClientKind::Gdoc,
            None,
            "code",
            "verifier",
            "https://auth.example.com/callback/google",
            &fake_creds(),
            &dir,
            &partial,
            &userinfo,
        )
        .unwrap_err();
        assert!(err.to_string().contains("Docs/Sheets/Drive"), "got: {err}");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);

        let full = |_u: &str, _f: &[(&str, &str)]| -> anyhow::Result<String> {
            Ok(r#"{"access_token":"ya29.GDOC","refresh_token":"1//GDOC-REF","expires_in":3600,
                   "scope":"openid email https://www.googleapis.com/auth/documents https://www.googleapis.com/auth/spreadsheets https://www.googleapis.com/auth/drive"}"#
                .into())
        };
        let cw = complete_callback_for(
            ClientKind::Gdoc,
            None,
            "code",
            "verifier",
            "https://auth.example.com/callback/google",
            &fake_creds(),
            &dir,
            &full,
            &userinfo,
        )
        .unwrap();
        assert_eq!(cw.path, dir.join("docsuser@example.com.json"));
        let saved = crate::adapters::gmail::read_token(&cw.path).unwrap();
        assert_eq!(saved.access_token, "ya29.GDOC");
        assert_eq!(saved.refresh_token.as_deref(), Some("1//GDOC-REF"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn gworkspace_auth_url_requests_admin_sdk_scopes() {
        let u = build_google_auth_url_for_kind(
            ClientKind::Gworkspace,
            "CID",
            "https://auth.example.com/callback/google",
            "CHAL",
            "STATE_GWS",
            Some("admin@example.com"),
        );
        let parsed = url::Url::parse(&u).unwrap();
        let q: std::collections::HashMap<_, _> = parsed.query_pairs().into_owned().collect();
        assert_eq!(q["prompt"], "consent");
        assert_eq!(q["login_hint"], "admin@example.com");
        for scope in GWORKSPACE_SCOPES {
            assert!(q["scope"].contains(scope), "missing scope {scope}");
        }
    }

    #[test]
    fn gworkspace_callback_accepts_full_grant_and_rejects_partial() {
        let dir = callback_tempdir();
        let userinfo = userinfo_for("admin@example.com");

        let partial = |_u: &str, _f: &[(&str, &str)]| -> anyhow::Result<String> {
            Ok(r#"{"access_token":"ya29.P","refresh_token":"1//P","expires_in":3600,
                   "scope":"openid email https://www.googleapis.com/auth/admin.directory.user"}"#
                .into())
        };
        let err = complete_callback_for(
            ClientKind::Gworkspace,
            None,
            "code",
            "verifier",
            "https://auth.example.com/callback/google",
            &fake_creds(),
            &dir,
            &partial,
            &userinfo,
        )
        .unwrap_err();
        assert!(err.to_string().contains("Workspace Admin"), "got: {err}");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);

        let full_scope = format!("openid email {}", GWORKSPACE_SCOPES.join(" "));
        let full = move |_u: &str, _f: &[(&str, &str)]| -> anyhow::Result<String> {
            Ok(format!(
                r#"{{"access_token":"ya29.GWS","refresh_token":"1//GWS-REF","expires_in":3600,"scope":"{full_scope}"}}"#
            ))
        };
        let cw = complete_callback_for(
            ClientKind::Gworkspace,
            None,
            "code",
            "verifier",
            "https://auth.example.com/callback/google",
            &fake_creds(),
            &dir,
            &full,
            &userinfo,
        )
        .unwrap();
        assert_eq!(cw.path, dir.join("admin@example.com.json"));
        let saved = crate::adapters::gmail::read_token(&cw.path).unwrap();
        assert_eq!(saved.access_token, "ya29.GWS");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn google_ads_auth_url_carries_adwords_scope_pkce_and_optional_hint() {
        let u = build_google_ads_auth_url(
            "CID.apps.googleusercontent.com",
            "https://auth.example.com/callback/google-ads",
            "CHAL",
            "STATE_GA",
            Some("ads@example.com"),
        );
        let parsed = url::Url::parse(&u).unwrap();
        assert_eq!(parsed.host_str(), Some("accounts.google.com"));
        let q: std::collections::HashMap<_, _> = parsed.query_pairs().into_owned().collect();
        assert_eq!(q["client_id"], "CID.apps.googleusercontent.com");
        assert_eq!(q["redirect_uri"], "https://auth.example.com/callback/google-ads");
        assert_eq!(q["response_type"], "code");
        assert_eq!(q["scope"], GOOGLE_ADS_SCOPE);
        assert_eq!(q["access_type"], "offline");
        assert_eq!(q["prompt"], "consent");
        assert_eq!(q["code_challenge"], "CHAL");
        assert_eq!(q["code_challenge_method"], "S256");
        assert_eq!(q["state"], "STATE_GA");
        assert_eq!(q["login_hint"], "ads@example.com");

        let no_hint = build_google_ads_auth_url(
            "CID.apps.googleusercontent.com",
            "https://auth.example.com/callback/google-ads",
            "CHAL",
            "STATE_GA2",
            None,
        );
        let q2: std::collections::HashMap<_, _> = url::Url::parse(&no_hint)
            .unwrap()
            .query_pairs()
            .into_owned()
            .collect();
        assert!(!q2.contains_key("login_hint"));
    }

    #[test]
    fn google_ads_callback_exchanges_code_and_seals_refresh_token() {
        let creds = crate::adapters::gmail::InstalledCredentials {
            client_id: "cid".into(),
            client_secret: "sec".into(),
        };
        let sealed = std::cell::RefCell::new(None::<String>);
        let post = |url: &str, form: &[(&str, &str)]| -> anyhow::Result<String> {
            assert_eq!(url, TOKEN_URL);
            assert!(form.contains(&("code", "CODE9")));
            assert!(form.contains(&("code_verifier", "VER9")));
            assert!(form.contains(&("redirect_uri", "https://auth.example.com/callback/google-ads")));
            assert!(form.contains(&("grant_type", "authorization_code")));
            Ok(
                r#"{"access_token":"ya29.X","refresh_token":"1//GA-NEW","scope":"https://www.googleapis.com/auth/adwords"}"#
                    .into(),
            )
        };
        complete_google_ads_callback(
            "CODE9",
            "VER9",
            "https://auth.example.com/callback/google-ads",
            &creds,
            &post,
            &|tok| {
                *sealed.borrow_mut() = Some(tok.to_string());
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(sealed.borrow().as_deref(), Some("1//GA-NEW"));
    }

    #[test]
    fn google_ads_callback_rejects_missing_scope_or_refresh_token_without_sealing() {
        let creds = crate::adapters::gmail::InstalledCredentials {
            client_id: "cid".into(),
            client_secret: "sec".into(),
        };
        let never_seal = |_: &str| -> anyhow::Result<()> { panic!("must not seal on error") };

        let no_scope = |_: &str, _: &[(&str, &str)]| -> anyhow::Result<String> {
            Ok(r#"{"access_token":"ya29.X","refresh_token":"1//GA","scope":"openid email"}"#
                .into())
        };
        let err = complete_google_ads_callback(
            "C",
            "V",
            "https://auth.example.com/callback/google-ads",
            &creds,
            &no_scope,
            &never_seal,
        )
        .unwrap_err();
        assert!(err.to_string().contains("Google Ads permission"), "got: {err}");

        let no_refresh = |_: &str, _: &[(&str, &str)]| -> anyhow::Result<String> {
            Ok(r#"{"access_token":"ya29.X","scope":"https://www.googleapis.com/auth/adwords"}"#
                .into())
        };
        let err2 = complete_google_ads_callback(
            "C",
            "V",
            "https://auth.example.com/callback/google-ads",
            &creds,
            &no_refresh,
            &never_seal,
        )
        .unwrap_err();
        assert!(err2.to_string().contains("no refresh token"), "got: {err2}");
    }
}
