# authd — CLI Token Guardian

A single-binary Rust daemon that proactively checks, refreshes, and monitors authentication tokens for local CLI tools and personal OAuth integrations — paired with a self-contained web dashboard and one-hop browser re-authorization.

Instead of discovering that an OAuth refresh token died or cookies expired *when an automation fails at 7am*, `authd` keeps tokens warm on a schedule, alerts you once on failure via a shell hook, and lets you re-authorize from any browser in one click without modifying the underlying CLIs.

## Key principles

- **Never owns or duplicates secrets.** Each CLI or `.env` file stays the source of truth on disk. `authd` inspects metadata, drives refresh paths, and writes refreshed tokens back in each tool's native format (`0600` atomic writes).
- **Zero token material in state, logs, API, or UI.** Only metadata (status, expiry timestamps, ages, recent check history) ever enters `state/status.json` or the dashboard. Stderr and OAuth error bodies are scrubbed through a prefix redactor before persistence.
- **One-hop browser re-authorization.** `authd` doubles as your OAuth redirect endpoint (`/callback/*`), completing PKCE/code exchanges and updating your local token files directly.
- **Self-contained "ICE monitor" dashboard.** Single embedded HTML page + subsetted Chakra Petch WOFF2 font (zero CDN requests, zero frontend build step) with live segmented token-integrity countdown bars.
- **Defense-in-depth access control.** Binds `127.0.0.1` only. Validates `Cf-Access-Jwt-Assertion` JWTs against your Cloudflare Access JWKS plus an origin email allow-list (or use `--no-auth` for localhost / Tailscale / trusted reverse proxies).

## Architecture

```
┌──────────────────────── authd (single binary) ────────────────────────┐
│                                                                       │
│  Scheduler (tokio intervals, per-client cadence, coalesced checks)    │
│     └─> Adapters (Gmail/Gdoc/Gworkspace, Alexa, Nest, Spotify,        │
│                   Google Ads TPM2, Generic shell command)             │
│              │                                                        │
│              v                                                        │
│  StatusStore (in-memory + state/status.json, metadata only)           │
│              │                                                        │
│              v                                                        │
│  Web Server (axum, 127.0.0.1:port)                                    │
│     ├─> GET /                  ICE-monitor dashboard                  │
│     ├─> GET /api/status        JSON snapshot                          │
│     ├─> POST /api/check/{key}  On-demand check                        │
│     └─> /reauth/* + /callback/* One-hop OAuth & paste-relay flows     │
│                                                                       │
│  Notifier (shell hook on OK→BROKEN, BROKEN→RECOVERED, 3× ERROR)       │
└───────────────────────────────────────────────────────────────────────┘
```

## Quickstart

### 1. Build and install

Requires Rust (2021 edition) and `openssl` (used by unit tests for JWT key generation).

```bash
cargo build --release
cargo install --path . --force
```

### 2. Configure

```bash
cp config.example.toml config.toml
cp scripts/notify.example.sh scripts/notify.sh
chmod +x scripts/notify.sh
```

Edit `config.toml` to keep only the clients you use (or start with a `generic` client like `gh auth status`).

### 3. Run locally

```bash
# Local / dev mode (skips Cloudflare Access JWT verification):
authd serve --no-auth --config config.toml
```

Open `http://127.0.0.1:7431` in your browser, or run a one-off check from the CLI:

```bash
authd check github-cli
authd check gmail-cli:you@example.com
```

## Status model & notifications

| Status | Meaning | Notification |
|---|---|---|
| `OK` | Last check passed and token expiry is beyond the warning horizon | Fires `RECOVERED` once when transitioning out of `BROKEN` |
| `EXPIRING` | Check passed, but token expiry is within 10 minutes (scheduler polls every 60s until refreshed) | Dashboard warning only |
| `BROKEN` | Auth failure (e.g. `401`, `invalid_grant`, missing credentials) and automatic repair failed | Fires `BROKEN` once with `reauth_hint` |
| `ERROR` | Transient/non-auth failure (timeout, 5xx, rate limit, network) | Fires `ERROR` once after 3 consecutive failures |

When `[notify] cmd` is configured, `authd` runs it via `sh -c` (30s timeout) with:

- `CLIENT` — client name from `config.toml`
- `ACCOUNT` — account email for multi-account clients, or empty string
- `STATUS` — `BROKEN`, `RECOVERED`, or `ERROR`
- `HINT` — `reauth_hint` (or `"back to normal"` on recovery)

## Supported adapters

All file paths below support `~/` expansion and can be overridden per `[[client]]` in `config.toml`.

### `gmail`, `gdoc`, `gworkspace` (Multi-account Google OAuth2)

Auto-discovers every `<email>.json` token file in `tokens_dir` and monitors each account as its own target (`<client>:<email>`). Reads `[defaults] account` from `cli_config_path` and provides a **Set default** button plus an **+ Add account** flow in the dashboard.

- **Defaults:**
  - `gmail`: `~/.gmail-cli/tokens`, `~/.gmail-cli/credentials.json`, `~/.gmail-cli/config.toml`
  - `gdoc`: `~/.gdoc/tokens`, `~/.gdoc/credentials.json` (falls back to `~/.gmail-cli/credentials.json`), `~/.gdoc/config.toml`
  - `gworkspace`: `~/.gworkspace/tokens`, `~/.gworkspace/credentials.json` (falls back to `~/.gmail-cli/credentials.json`), `~/.gworkspace/config.toml`
- **Check & refresh:** Proactively exchanges `refresh_token` via Google's token endpoint whenever `expires_at` is under 55 minutes away, then runs `<check_cmd> --account '<email>'`. Rejects partial granular consent on callback if required scopes were left unchecked.
- **One-hop re-auth:** Add `<public_url>/callback/google` to your Google OAuth client's *Authorized redirect URIs*.
- **Token JSON schema (`<email>.json`):**
  ```json
  {
    "access_token": "...",
    "refresh_token": "...",
    "expires_at": "2026-01-01T00:00:00Z",
    "email": "you@example.com"
  }
  ```

### `alexa` (Dual-token Alexa CLI)

Built for [`alexa-cli`](https://github.com/xeb/alexa-cli), which maintains two independent Amazon tokens under `state_dir` (default `~/.alexa`):

- **Remote-API token** (`alexa_remote.json`, e.g. `check_cmd = "alexa devices"`): on cookie expiration, `authd` automatically clears stale `cookies`/`csrf` fields so `alexa` re-exchanges its stored refresh token and retries. Dashboard re-auth spawns `alexa announce-login` via paste-relay.
- **AVS command token** (`tokens.json`, `check_cmd = "alexa token-check"`): dashboard re-auth spawns `alexa login-relay` via paste-relay.

Set `AUTHD_ALEXA_BIN` in the environment if the `alexa` binary is not on `PATH`.

### `nest` (Google Nest Smart Device Management)

Native OAuth refresh-grant liveness probe — no CLI subprocess needed. Reads and updates `env_path` (default `~/.config/nest-sdm/.env`):

```dotenv
SDM_CLIENT_ID=...
SDM_CLIENT_SECRET=...
SDM_PROJECT_ID=...
SDM_REFRESH_TOKEN=...
```

- **One-hop re-auth:** Add `<public_url>/callback/nest` to your GCP Web OAuth client's *Authorized redirect URIs*. Clicking **Re-authorize** routes through Google's Partner Connections consent screen and atomically rewrites `SDM_REFRESH_TOKEN` in place (`0600`), preserving all other lines.
- **Note:** If your GCP OAuth consent screen is in *Testing* mode, Google revokes refresh tokens every 7 days (`invalid_grant`). Publish the app to Production to stop weekly expirations.

### `spotify` (Spotify OAuth2)

Native refresh-grant probe against `https://accounts.spotify.com/api/token`. Reads and updates `env_path` (default `~/.config/spotify/.env`):

```dotenv
SPOTIFY_CLIENT_ID=...
SPOTIFY_CLIENT_SECRET=...
SPOTIFY_REFRESH_TOKEN=...
```

- **One-hop re-auth:** Add `<public_url>/callback/spotify` to your Spotify app's Redirect URIs. Automatically persists rotated refresh tokens if Spotify issues one during a probe.

### `google-ads` (Google Ads OAuth2 with TPM2 `systemd-creds`)

Native refresh-grant probe that never stores plaintext OAuth secrets on disk. Expects two TPM2-sealed `systemd-creds` files inside `creds_dir` (default `~/.config/authd/credentials`):

- `google-ads-oauth-client.cred` — sealed Google OAuth Web/Installed client JSON
- `google-ads-oauth-refresh-token.cred` — sealed refresh token

`authd` decrypts them in-memory via `sudo systemd-creds decrypt` and re-seals new refresh tokens via `sudo systemd-creds encrypt --with-key=tpm2` (stdin only, never CLI args or plaintext temp files). Optional `login_hint` in `config.toml` pre-fills the Google account chooser.

- **One-hop re-auth:** Add `<public_url>/callback/google-ads` to your Google OAuth client's *Authorized redirect URIs*.
- **Sudoers note:** Configure passwordless `sudo` scoped specifically to `systemd-creds decrypt` / `systemd-creds encrypt` for the service user if running non-interactively under systemd.

### `generic` (Any CLI)

Runs `check_cmd` on schedule (60s timeout, process-group killed on timeout). Exit code `0` = `OK`; non-zero or timeout = `ERROR` (alerting after 3 consecutive failures). Great for `gh auth status`, `aws sts get-caller-identity`, `wrangler whoami`, etc.

## Security & deployment

### Cloudflare Tunnel + Cloudflare Access (recommended for internet access)

1. Point a Cloudflare Tunnel ingress rule at `http://127.0.0.1:7431`.
2. Put a Cloudflare Access self-hosted application in front of `public_url` restricting access to your email(s).
3. Copy the application's **Audience (AUD) Tag** and your team domain (`<team>.cloudflareaccess.com`) into `config.toml`, and mirror the allowed email(s) in `allowed_emails`.
4. Run `authd serve` (without `--no-auth`). Every request must present a valid RS256 `Cf-Access-Jwt-Assertion` signed by your team's JWKS (`/cdn-cgi/access/certs`) with matching `iss`, `aud`, and an email in `allowed_emails`.

### Localhost / Tailscale / trusted reverse proxy

Because `authd` binds strictly to `127.0.0.1`, you can also expose it privately via Tailscale Serve (`tailscale serve http://127.0.0.1:7431`) or an SSH port forward and run with `--no-auth`.

### systemd user service

See [`systemd/authd.service.example`](systemd/authd.service.example) for a ready-to-use user unit file.

## HTTP API

| Endpoint | Method | Description |
|---|---|---|
| `/` | `GET` | ICE-monitor HTML dashboard |
| `/api/status` | `GET` | Full JSON snapshot of all client groups, targets, expiry metadata, and check history |
| `/api/check/{key}` | `POST` | Run an immediate check for target `{key}` (`client` or `client:account`) |
| `/api/default/{key}` | `POST` | Set `[defaults] account` in the CLI's `config.toml` for multi-account targets |
| `/reauth/{key}` | `GET` | Start OAuth re-authorization for `{key}` (303 redirect to provider) |
| `/reauth/{client}/add` | `GET` | Start unbound Google OAuth flow to add a new account |
| `/callback/{google,nest,spotify,google-ads}` | `GET` | OAuth callback receivers |
| `/api/reauth/{name}/start` | `POST` | Start Alexa paste-relay login child and return `{ "login_url": "..." }` |
| `/api/reauth/{name}/complete` | `POST` | Relay pasted redirect URL `{ "pasted_url": "..." }` to complete Alexa login |

## Development

```bash
cargo test
```

## License

[MIT](LICENSE)
