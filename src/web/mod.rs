pub mod access;
pub mod reauth;

use crate::config::ClientKind;
use crate::registry::{self, ClientGroup, Target};
use crate::scheduler::{self, Shared};
use crate::store::{ClientState, StatusStore};
use axum::{
    extract::{Path, Request, State},
    http::StatusCode,
    middleware::{self, Next},
    response::{IntoResponse, Json, Response},
    routing::{get, post},
    Router,
};
use chrono::Utc;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::net::TcpListener;

pub struct AppState {
    pub shared: Arc<Shared>,
    pub no_auth: bool,
    pub access: access::AccessValidator,
    pub pending_oauth: std::sync::Mutex<HashMap<String, reauth::PendingAuth>>,
    pub pending_nest: std::sync::Mutex<HashMap<String, reauth::PendingEnvAuth>>,
    pub pending_spotify: std::sync::Mutex<HashMap<String, reauth::PendingEnvAuth>>,
    pub pending_google_ads: std::sync::Mutex<HashMap<String, reauth::PendingGoogleAds>>,
    pub alexa_login: tokio::sync::Mutex<Option<reauth::AlexaLogin>>,
}

pub fn target_view(t: &Target, st: Option<&ClientState>) -> Value {
    let reauth_kind = match t.kind {
        ClientKind::Gmail => "oauth",
        ClientKind::Gdoc => "oauth",
        ClientKind::Gworkspace => "oauth",
        ClientKind::Nest => "oauth",
        ClientKind::Spotify => "oauth",
        ClientKind::GoogleAds => "oauth",
        ClientKind::Alexa => "relay",
        ClientKind::Generic => "none",
    };
    let mut v = json!({
        "key": t.key,
        "account": t.account,
        "is_default": t.is_default,
        "check_interval_mins": t.check_interval_mins,
        "reauth_hint": t.reauth_hint,
        "reauth_kind": reauth_kind,
    });
    let o = v.as_object_mut().unwrap();
    match st {
        Some(st) => {
            o.insert("status".into(), json!(st.status));
            o.insert("message".into(), json!(st.message));
            o.insert("last_check".into(), json!(st.last_check));
            o.insert("last_ok".into(), json!(st.last_ok));
            o.insert("last_refresh".into(), json!(st.last_refresh));
            o.insert("token_expires_at".into(), json!(st.token_expires_at));
            o.insert("token_configured".into(), json!(st.token_configured));
            o.insert("token_detail".into(), json!(st.token_detail));
            o.insert("history".into(), json!(st.history));
        }
        None => {
            o.insert("status".into(), json!("unknown"));
            o.insert("message".into(), Value::Null);
            o.insert("last_check".into(), Value::Null);
            o.insert("last_ok".into(), Value::Null);
            o.insert("last_refresh".into(), Value::Null);
            o.insert("token_expires_at".into(), Value::Null);
            o.insert("token_configured".into(), json!(false));
            o.insert("token_detail".into(), Value::Null);
            o.insert("history".into(), json!([]));
        }
    }
    v
}

pub fn group_view(g: &ClientGroup, store: &StatusStore) -> Value {
    json!({
        "name": g.name,
        "kind": match g.kind {
            ClientKind::Gmail => "gmail",
            ClientKind::Gdoc => "gdoc",
            ClientKind::Gworkspace => "gworkspace",
            ClientKind::Alexa => "alexa",
            ClientKind::Nest => "nest",
            ClientKind::Spotify => "spotify",
            ClientKind::GoogleAds => "google-ads",
            ClientKind::Generic => "generic",
        },
        "supports_add": g.supports_add,
        "supports_default": g.supports_default,
        "default_account": g.default_account,
        "warning": g.warning,
        "targets": g.targets.iter().map(|t| target_view(t, store.get(&t.key))).collect::<Vec<_>>(),
    })
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

async fn index(State(state): State<Arc<AppState>>) -> impl axum::response::IntoResponse {
    let title = escape_html(&state.shared.cfg.server.dashboard_title());
    let auth_mode = if state.no_auth {
        "local / no-auth"
    } else {
        "cloudflare access"
    };
    let footer = escape_html(&format!(
        "authd · 127.0.0.1:{} · {auth_mode}",
        state.shared.cfg.server.port
    ));
    let html = include_str!("index.html")
        .replace("{{TITLE}}", &title)
        .replace("{{FOOTER}}", &footer);
    ([(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")], html)
}

async fn font() -> impl axum::response::IntoResponse {
    (
        [
            (axum::http::header::CONTENT_TYPE, "font/woff2"),
            (axum::http::header::CACHE_CONTROL, "public, max-age=604800"),
        ],
        include_bytes!("assets/chakra-petch-600.woff2").as_slice(),
    )
}

async fn status_handler(State(state): State<Arc<AppState>>) -> Json<Value> {
    let groups = registry::groups(&state.shared.cfg);
    let store = state.shared.store.lock().unwrap_or_else(|p| p.into_inner());
    Json(json!({
        "generated_at": Utc::now(),
        "clients": groups.iter().map(|g| group_view(g, &store)).collect::<Vec<_>>(),
    }))
}

async fn check_handler(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    let targets = registry::expand(&state.shared.cfg);
    let target = match targets.iter().find(|t| t.key == key) {
        Some(t) => t.clone(),
        None => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({"error": "unknown target"})),
            )
                .into_response()
        }
    };
    let sh = state.shared.clone();
    let k = key.clone();
    match tokio::task::spawn_blocking(move || scheduler::check_target_blocking(&sh, &k)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => eprintln!("authd: check '{key}' error: {e:#}"),
        Err(e) => eprintln!("authd: check '{key}' join error: {e}"),
    }
    let store = state.shared.store.lock().unwrap_or_else(|p| p.into_inner());
    Json(target_view(&target, store.get(&key))).into_response()
}

async fn set_default_handler(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
) -> Response {
    let targets = registry::expand(&state.shared.cfg);
    let target = match targets.into_iter().find(|t| t.key == key) {
        Some(t) => t,
        None => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({"error": "unknown target"})),
            )
                .into_response()
        }
    };
    let (account, cli_cfg_path) = match (target.account, target.cli_config_path) {
        (Some(a), Some(p)) => (a, p),
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "client does not support default accounts"})),
            )
                .into_response()
        }
    };
    let client = target.client;
    let acct_for_io = account.clone();
    match tokio::task::spawn_blocking(move || {
        registry::set_default_account_in(&cli_cfg_path, &acct_for_io)
    })
    .await
    {
        Ok(Ok(())) => {
            println!("authd: default[{client}]: set to {account}");
            Json(json!({
                "ok": true,
                "client": client,
                "account": account,
            }))
            .into_response()
        }
        Ok(Err(e)) => {
            let msg = crate::store::redact(&format!("{e:#}"));
            eprintln!("authd: default[{client}]: failed to set to {account}: {msg}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": msg})),
            )
                .into_response()
        }
        Err(e) => {
            eprintln!("authd: default[{client}]: join error: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "internal error"})),
            )
                .into_response()
        }
    }
}

async fn access_middleware(State(state): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    if state.no_auth {
        return next.run(req).await;
    }
    if state.shared.cfg.server.access_aud.is_empty()
        || state.shared.cfg.server.access_team_domain.is_empty()
    {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "access_aud / access_team_domain not configured",
        )
            .into_response();
    }
    let token = match req
        .headers()
        .get("Cf-Access-Jwt-Assertion")
        .and_then(|v| v.to_str().ok())
    {
        Some(t) => t.to_string(),
        None => return (StatusCode::FORBIDDEN, "access denied").into_response(),
    };
    let state2 = state.clone();
    let result = tokio::task::spawn_blocking(move || state2.access.validate(&token)).await;
    match result {
        Ok(Ok(email)) if state.shared.cfg.server.email_allowed(&email) => next.run(req).await,
        _ => (StatusCode::FORBIDDEN, "access denied").into_response(),
    }
}

pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/assets/font.woff2", get(font))
        .route("/api/status", get(status_handler))
        .route("/api/check/{key}", post(check_handler))
        .route("/api/default/{key}", post(set_default_handler))
        .route("/reauth/{key}", get(reauth::reauth_start))
        .route("/reauth/{client}/add", get(reauth::reauth_add))
        .route("/callback/google", get(reauth::google_callback))
        .route("/callback/nest", get(reauth::nest_callback))
        .route("/callback/spotify", get(reauth::spotify_callback))
        .route("/callback/google-ads", get(reauth::google_ads_callback))
        .route("/api/reauth/{name}/start", post(reauth::alexa_start))
        .route("/api/reauth/{name}/complete", post(reauth::alexa_complete))
        .layer(middleware::from_fn_with_state(state.clone(), access_middleware))
        .with_state(state)
}

pub async fn serve(state: Arc<AppState>, port: u16) -> anyhow::Result<()> {
    let app = build_router(state);
    let listener = TcpListener::bind(("127.0.0.1", port)).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ClientConfig, ClientKind, Config, NotifyConfig, ServerConfig};
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    fn test_config(access_aud: &str) -> Config {
        Config {
            server: ServerConfig {
                port: 7431,
                public_url: "https://auth.example.com".into(),
                title: None,
                state_path: None,
                access_team_domain: "example-team.cloudflareaccess.com".into(),
                access_aud: access_aud.into(),
                allowed_emails: vec!["alice@example.com".into()],
            },
            notify: NotifyConfig { cmd: "true".into() },
            client: vec![],
        }
    }

    fn test_state_for(no_auth: bool, cfg: Config) -> Arc<AppState> {
        let shared = Arc::new(Shared {
            cfg: cfg.clone(),
            store: std::sync::Mutex::new(crate::store::StatusStore::load(
                std::env::temp_dir().join(format!("authd-webtest-{}.json", rand::random::<u32>())),
            )),
            in_flight: std::sync::Mutex::new(std::collections::HashSet::new()),
        });
        Arc::new(AppState {
            shared,
            no_auth,
            access: access::AccessValidator::new(
                cfg.server.access_team_domain.clone(),
                cfg.server.access_aud.clone(),
            ),
            pending_oauth: std::sync::Mutex::new(HashMap::new()),
            pending_nest: std::sync::Mutex::new(HashMap::new()),
            pending_spotify: std::sync::Mutex::new(HashMap::new()),
            pending_google_ads: std::sync::Mutex::new(HashMap::new()),
            alexa_login: tokio::sync::Mutex::new(None),
        })
    }

    fn test_state(no_auth: bool, access_aud: &str) -> Arc<AppState> {
        test_state_for(no_auth, test_config(access_aud))
    }

    async fn status_for(
        no_auth: bool,
        access_aud: &str,
        method: &str,
        uri: &str,
        header: Option<(&str, &str)>,
    ) -> StatusCode {
        let state = test_state(no_auth, access_aud);
        let app = build_router(state);
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some((k, v)) = header {
            builder = builder.header(k, v);
        }
        let req = builder.body(Body::empty()).unwrap();
        app.oneshot(req).await.unwrap().status()
    }

    async fn response_for(
        state: Arc<AppState>,
        method: &str,
        uri: &str,
        header: Option<(&str, &str)>,
    ) -> (StatusCode, String) {
        let app = build_router(state);
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some((k, v)) = header {
            builder = builder.header(k, v);
        }
        let req = builder.body(Body::empty()).unwrap();
        let resp = app.oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    #[tokio::test]
    async fn index_renders_configured_title_and_footer() {
        let state = test_state(true, "");
        let (status, body) = response_for(state, "GET", "/", None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("<title>AUTH//EXAMPLE.COM</title>"));
        assert!(body.contains("<h1>AUTH//EXAMPLE.COM</h1>"));
        assert!(body.contains("127.0.0.1:7431 · local / no-auth"));
        assert!(!body.contains("{{TITLE}}"));
        assert!(!body.contains("{{FOOTER}}"));
    }

    #[tokio::test]
    async fn empty_access_aud_returns_503_for_all_routes() {
        assert_eq!(
            status_for(false, "", "GET", "/api/status", None).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            status_for(false, "", "GET", "/", None).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            status_for(false, "", "POST", "/api/check/x", None).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            status_for(false, "", "POST", "/api/default/x", None).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[tokio::test]
    async fn missing_access_header_returns_403_when_aud_configured() {
        assert_eq!(
            status_for(false, "AUD1", "GET", "/api/status", None).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status_for(false, "AUD1", "POST", "/api/default/x", None).await,
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn no_auth_true_bypasses_access_check() {
        assert_eq!(
            status_for(true, "", "GET", "/api/status", None).await,
            StatusCode::OK
        );
    }

    fn cfg_with(kinds: &[(&str, ClientKind)]) -> Config {
        let mut c = test_config("AUD");
        c.client = kinds
            .iter()
            .map(|(n, k)| ClientConfig {
                name: (*n).into(),
                kind: *k,
                check_cmd: "true".into(),
                check_interval_mins: 5,
                reauth_hint: "hint".into(),
                env_path: None,
                tokens_dir: None,
                credentials_path: None,
                cli_config_path: None,
                state_dir: None,
                creds_dir: None,
                login_hint: None,
            })
            .collect();
        c
    }

    fn tgt(client: &str, account: Option<&str>, kind: ClientKind) -> crate::registry::Target {
        crate::registry::Target {
            key: crate::registry::target_key(client, account),
            client: client.into(),
            account: account.map(str::to_string),
            kind,
            check_cmd: "true".into(),
            check_interval_mins: 5,
            reauth_hint: "hint".into(),
            is_default: account == Some("a@example.com"),
            tokens_dir: None,
            credentials_path: None,
            cli_config_path: None,
            env_path: None,
            state_dir: None,
            creds_dir: None,
            login_hint: None,
        }
    }

    #[test]
    fn reauth_kind_mapping() {
        assert_eq!(
            target_view(&tgt("g", Some("a@example.com"), ClientKind::Gmail), None)["reauth_kind"],
            "oauth"
        );
        assert_eq!(
            target_view(&tgt("d", Some("a@example.com"), ClientKind::Gdoc), None)["reauth_kind"],
            "oauth"
        );
        assert_eq!(
            target_view(&tgt("w", Some("a@example.com"), ClientKind::Gworkspace), None)
                ["reauth_kind"],
            "oauth"
        );
        assert_eq!(
            target_view(&tgt("a", None, ClientKind::Alexa), None)["reauth_kind"],
            "relay"
        );
        assert_eq!(
            target_view(&tgt("x", None, ClientKind::Generic), None)["reauth_kind"],
            "none"
        );
        assert_eq!(
            target_view(&tgt("n", None, ClientKind::Nest), None)["reauth_kind"],
            "oauth"
        );
        assert_eq!(
            target_view(&tgt("s", None, ClientKind::Spotify), None)["reauth_kind"],
            "oauth"
        );
        assert_eq!(
            target_view(&tgt("ga", None, ClientKind::GoogleAds), None)["reauth_kind"],
            "oauth"
        );
    }

    #[test]
    fn target_view_carries_account_key_and_default_flag() {
        let v = target_view(&tgt("g", Some("a@example.com"), ClientKind::Gmail), None);
        assert_eq!(v["key"], "g:a@example.com");
        assert_eq!(v["account"], "a@example.com");
        assert_eq!(v["is_default"], true);
        assert_eq!(v["status"], "unknown");
        assert_eq!(v["history"], serde_json::json!([]));
        assert_eq!(v["check_interval_mins"], 5);

        let a = target_view(&tgt("a", None, ClientKind::Alexa), None);
        assert_eq!(a["key"], "a");
        assert_eq!(a["account"], serde_json::Value::Null);
        assert_eq!(a["is_default"], false);
    }

    #[test]
    fn status_payload_nests_targets_under_clients() {
        let cfg = cfg_with(&[
            ("gmail-cli", ClientKind::Gmail),
            ("alexa-announce", ClientKind::Alexa),
        ]);
        let groups = crate::registry::groups_from(
            &cfg,
            &["a@example.com".to_string(), "b@example.com".to_string()],
            Some("a@example.com"),
        );
        let store = crate::store::StatusStore::load(
            std::env::temp_dir().join(format!("authd-payload-{}.json", rand::random::<u32>())),
        );
        let v = serde_json::json!({
            "clients": groups.iter().map(|g| group_view(g, &store)).collect::<Vec<_>>()
        });

        let g = &v["clients"][0];
        assert_eq!(g["name"], "gmail-cli");
        assert_eq!(g["supports_add"], true);
        assert_eq!(g["supports_default"], true);
        assert_eq!(g["default_account"], "a@example.com");
        assert_eq!(g["warning"], serde_json::Value::Null);
        assert_eq!(g["targets"].as_array().unwrap().len(), 2);
        assert_eq!(g["targets"][0]["key"], "gmail-cli:a@example.com");

        let a = &v["clients"][1];
        assert_eq!(a["supports_add"], false);
        assert_eq!(a["supports_default"], false);
        assert_eq!(a["targets"].as_array().unwrap().len(), 1);
        assert_eq!(a["targets"][0]["account"], serde_json::Value::Null);
    }

    #[test]
    fn warning_surfaces_when_no_default_with_two_accounts() {
        let cfg = cfg_with(&[("gmail-cli", ClientKind::Gmail)]);
        let groups = crate::registry::groups_from(
            &cfg,
            &["a@example.com".into(), "b@example.com".into()],
            None,
        );
        let store = crate::store::StatusStore::load(
            std::env::temp_dir().join(format!("authd-warn-{}.json", rand::random::<u32>())),
        );
        let v = group_view(&groups[0], &store);
        assert!(v["warning"].as_str().unwrap().contains("no default account"));
    }

    #[tokio::test]
    async fn check_unknown_target_404s() {
        let state = test_state(true, "");
        let (status, body) =
            response_for(state, "POST", "/api/check/gmail-cli:ghost@nowhere.example", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(body.contains("unknown target"));
    }

    #[tokio::test]
    async fn set_default_unknown_target_404s() {
        let state = test_state(true, "");
        let (status, body) =
            response_for(state, "POST", "/api/default/gdoc:ghost@nowhere.example", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(body.contains("unknown target"));
    }

    #[tokio::test]
    async fn set_default_accountless_target_400s() {
        let cfg = cfg_with(&[("probe", ClientKind::Generic)]);
        let state = test_state_for(true, cfg);
        let (status, body) = response_for(state, "POST", "/api/default/probe", None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("does not support default"));
    }

    #[tokio::test]
    async fn reauth_nest_key_dispatches_not_404() {
        let cfg = cfg_with(&[("nest-sdm", ClientKind::Nest)]);
        let state = test_state_for(true, cfg);
        let (status, _) = response_for(state, "GET", "/reauth/nest-sdm", None).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
    }

    #[tokio::test]
    async fn reauth_spotify_key_dispatches_not_404() {
        let cfg = cfg_with(&[("spotify", ClientKind::Spotify)]);
        let state = test_state_for(true, cfg);
        let (status, _) = response_for(state, "GET", "/reauth/spotify", None).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
    }

    #[tokio::test]
    async fn reauth_google_ads_key_dispatches_not_404() {
        let cfg = cfg_with(&[("google-ads", ClientKind::GoogleAds)]);
        let state = test_state_for(true, cfg);
        let (status, _) = response_for(state, "GET", "/reauth/google-ads", None).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
    }

    #[tokio::test]
    async fn reauth_gdoc_add_dispatches_not_404() {
        let cfg = cfg_with(&[("gdoc", ClientKind::Gdoc)]);
        let state = test_state_for(true, cfg);
        let (status, _) = response_for(state, "GET", "/reauth/gdoc/add", None).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
    }

    #[tokio::test]
    async fn reauth_gworkspace_add_dispatches_not_404() {
        let cfg = cfg_with(&[("gworkspace", ClientKind::Gworkspace)]);
        let state = test_state_for(true, cfg);
        let (status, _) = response_for(state, "GET", "/reauth/gworkspace/add", None).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
    }

    #[tokio::test]
    async fn reauth_generic_key_still_404s() {
        let cfg = cfg_with(&[("probe", ClientKind::Generic)]);
        let state = test_state_for(true, cfg);
        let (status, _) = response_for(state, "GET", "/reauth/probe", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn check_known_target_routes_to_handler_and_echoes_key() {
        let cfg = cfg_with(&[("probe", ClientKind::Generic)]);
        let state = test_state_for(true, cfg);
        let (status, body) = response_for(state, "POST", "/api/check/probe", None).await;
        assert_eq!(status, StatusCode::OK, "body: {body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["key"], "probe");
    }

    #[tokio::test]
    async fn nest_callback_route_exists_and_flashes_on_bad_params() {
        let state = test_state(true, "");
        let (status, _) = response_for(state, "GET", "/callback/nest?error=access_denied", None).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        let state2 = test_state(true, "");
        let (status2, _) = response_for(state2, "GET", "/callback/nest?code=X&state=UNKNOWN", None).await;
        assert_eq!(status2, StatusCode::SEE_OTHER);
    }

    #[tokio::test]
    async fn spotify_callback_route_exists_and_flashes_on_bad_params() {
        let state = test_state(true, "");
        let (status, _) = response_for(state, "GET", "/callback/spotify?error=access_denied", None).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        let state2 = test_state(true, "");
        let (status2, _) = response_for(state2, "GET", "/callback/spotify?code=X&state=UNKNOWN", None).await;
        assert_eq!(status2, StatusCode::SEE_OTHER);
    }

    #[tokio::test]
    async fn google_ads_callback_route_exists_and_flashes_on_bad_params() {
        let state = test_state(true, "");
        let (status, _) = response_for(state, "GET", "/callback/google-ads?error=access_denied", None).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        let state2 = test_state(true, "");
        let (status2, _) = response_for(state2, "GET", "/callback/google-ads?code=X&state=UNKNOWN", None).await;
        assert_eq!(status2, StatusCode::SEE_OTHER);
    }
}
