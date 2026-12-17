# snapie-auth

Hive account gateway and signing proxy for [Snapie](https://snapie.io).

- Google OAuth and email/password authentication
- Custodial Hive account creation using pre-claimed account tokens (ACTs)
- Server-side key custody — no wallet required for new users
- Posting-level and active-level signing proxy
- Voluntary key export (emancipation), gated behind a minimum account age to curb faucet abuse
- Admin-triggered account disable — blocks all transacting while allowing login, for abuse review
- Sponsor token system for gifting free accounts (email invites, even pre-registration)
- Daily free-account quota with public `/api/quota` endpoint for consuming apps
- HIVE + Bitcoin Lightning (v4v.app) payments for paid account creation — no KYC
- Account creation fee derived live from top-20 witness median — not hardcoded
- Admin panel at `/admin.html` — sponsorships, admin management, system controls
- Internal API for service-to-service account provisioning
- Frontend UI at `/` with API docs at `/docs.html`
- Support: [Discord](https://discord.gg/CgJP7t7nWy)

---

## Prerequisites

- Node.js 20+
- MongoDB 6+
- A Hive account with posting and active keys (the `@snapie` service account)
- A Google Cloud project with OAuth 2.0 credentials

---

## Setup

### 1. Clone and install

```bash
git clone https://github.com/your-org/snapie-auth.git
cd snapie-auth
npm install
```

### 2. Generate JWT keypair

```bash
bash scripts/gen-keys.sh
```

This writes `keys/jwt-private.pem` and `keys/jwt-public.pem`. The `keys/` directory is gitignored — back these up separately. Rotating them invalidates all active sessions.

### 3. Configure environment

```bash
cp .env.example .env
```

Fill in all values — see [Environment Variables](#environment-variables) below.

### 4. Google OAuth setup

1. Go to [console.cloud.google.com](https://console.cloud.google.com) → create a project
2. **APIs & Services → OAuth consent screen**
   - User type: External
   - App name: Snapie
   - Authorized domain: `snapie.io`
   - Scopes: `email`, `profile`, `openid`
   - Publish the app (otherwise limited to 100 test users)
3. **APIs & Services → Credentials → Create → OAuth 2.0 Client ID**
   - Type: Web application
   - Authorized JavaScript origins: `https://auth.snapie.io`
   - Authorized redirect URIs: `https://auth.snapie.io/manage.html`
4. Copy the **Client ID** → `GOOGLE_CLIENT_ID` in `.env`

No client secret is needed — verification uses Google's `tokeninfo` endpoint.

### 5. Run

```bash
# Development (auto-restart on file change)
npm run dev

# Production
npm start
```

---

## Deployment (VPS + nginx)

### nginx config

```nginx
server {
    listen 443 ssl;
    server_name auth.snapie.io;

    ssl_certificate     /etc/letsencrypt/live/auth.snapie.io/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/auth.snapie.io/privkey.pem;

    location / {
        proxy_pass         http://127.0.0.1:3500;
        proxy_http_version 1.1;
        proxy_set_header   Host $host;
        proxy_set_header   X-Real-IP $remote_addr;
        proxy_set_header   X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header   X-Forwarded-Proto $scheme;
    }
}
```

### PM2 (recommended)

```bash
pm2 start src/index.js --name snapie-auth
pm2 save
pm2 startup   # follow the printed command to enable on boot
```

Logs: `pm2 logs snapie-auth`  
Restart: `pm2 restart snapie-auth`

### systemd service (alternative)

```ini
[Unit]
Description=snapie-auth
After=network.target mongod.service

[Service]
User=meno
WorkingDirectory=/var/www/snapie-auth
ExecStart=/usr/bin/node src/index.js
Restart=always
RestartSec=5
Environment=NODE_ENV=production

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl enable --now snapie-auth
sudo journalctl -u snapie-auth -f
```

---

## Environment Variables

See `.env.example` for the full list. Key variables:

| Variable | Description |
|---|---|
| `PORT` | Port to listen on (default: 3500) |
| `FRONTEND_URL` | Comma-separated allowed CORS origins |
| `MONGODB_URI` | Full MongoDB connection string |
| `JWT_PRIVATE_KEY_PATH` | Path to RS256 private key (default: `./keys/jwt-private.pem`) |
| `JWT_PUBLIC_KEY_PATH` | Path to RS256 public key (default: `./keys/jwt-public.pem`) |
| `GOOGLE_CLIENT_ID` | Google OAuth client ID |
| `SNAPIE_ACCOUNT` | Hive service account username (e.g. `snapie`) |
| `SNAPIE_ACTIVE_KEY` | Active private key for `create_claimed_account` |
| `SNAPIE_POSTING_KEY` | Posting private key for signing proxy + RC delegation |
| `KEY_ENCRYPTION_PEPPER` | 32-byte hex secret for custodial key encryption — **never change after first deploy** |
| `EMANCIPATION_THRESHOLD_USD` | Surface a UI nudge to export keys above this account value (0 to disable) — informational only, does not block anything |
| `EMANCIPATION_MIN_AGE_DAYS` | Minimum custodial account age, in days, before emancipation is allowed (default: 30) — abuse-prevention hold, actually enforced server-side |
| `RC_DELEGATION_BN` | RC delegated to new accounts in billions (default: 5) |
| `FREE_ACCOUNTS_PER_IP_PER_DAY` | Max free account creations per IP per day (default: 2) |
| `FREE_ACCOUNTS_GLOBAL_PER_DAY` | Max free account creations globally per day (default: 10) |
| `SNAPIE_RECEIVING_ACCOUNT` | Hive account that receives HIVE/Lightning payments |
| `SNAPIE_LIGHTNING_HIVE_ACCOUNT` | Hive account registered with v4v.app (defaults to `SNAPIE_RECEIVING_ACCOUNT`) |
| `ACCOUNT_FEE_CACHE_MS` | How long to cache the witness account creation fee (default: 600000 = 10 min) |
| `V4V_RECEIVE_CURRENCY` | Currency v4v.app converts Lightning to: `hive` or `hbd` (default: `hive`) |
| `EMAIL_HOST` | SMTP host (e.g. `smtp.resend.com`) |
| `EMAIL_PORT` | SMTP port (default: 465) |
| `EMAIL_SECURE` | Use TLS (default: true) |
| `EMAIL_USER` | SMTP username |
| `EMAIL_PASS` | SMTP password / API key |
| `EMAIL_FROM` | From address for outbound email |
| `AUTH_BASE_URL` | Public base URL, used in email links (e.g. `https://auth.snapie.io`) |
| `ADMIN_EMAILS` | Comma-separated emails auto-granted admin on login (bootstrap — see [Admin](#admin)) |
| `INTERNAL_API_KEY` | Bearer token for `/api/internal/*` endpoints |
| `LICENSE_REDIRECT_HOSTS` | Comma-separated hostnames allowed as the `/login` redirect target for plugin licensing (default: `licensing.menosoft.xyz`) |

Generate secrets:
```bash
openssl rand -hex 32   # KEY_ENCRYPTION_PEPPER
openssl rand -hex 32   # INTERNAL_API_KEY
```

---

## API

Full reference at `/docs.html` or `public/docs.html`.  
Machine-readable contract at `/llms.txt`.

### Public
| Method | Path | Description |
|---|---|---|
| GET | `/api/quota` | Free account slots remaining today — no auth required |
| GET | `/api/public-config` | Frontend config (Google client ID, network) |

### Auth
| Method | Path | Description |
|---|---|---|
| POST | `/api/auth/google` | Google sign-in |
| POST | `/api/auth/email/register` | Email registration — sends verification email, returns 202 |
| POST | `/api/auth/email/login` | Email login |
| POST | `/api/auth/email/resend` | Resend verification email |
| GET  | `/api/auth/email/verify` | Email verification link handler (redirects to /manage.html) |
| GET  | `/api/auth/me` | Current session |
| POST | `/api/auth/logout` | Clear cookies |

### Payments (no KYC)
| Method | Path | Description |
|---|---|---|
| GET  | `/api/payment/fee` | Live account creation fee from witness median + USD equivalent |
| POST | `/api/payment/hive-intent` | Create a HIVE payment intent — returns memo + receiving account |
| POST | `/api/payment/lightning-intent` | Create a Bitcoin Lightning invoice via v4v.app |
| GET  | `/api/payment/intent/:memo` | Poll intent status (`pending` / `confirmed` / `expired`) |

On confirmation, the user can call `POST /api/account/create` — the paid flag bypasses the daily free quota. Both intent endpoints return `409 already_linked` if the user already has a Hive account (one account per identity is enforced).

### Account
| Method | Path | Description |
|---|---|---|
| GET  | `/api/account/eligibility` | Check if user can create a free account |
| GET  | `/api/account/check-username/:u` | Username availability |
| POST | `/api/account/create` | Create Hive account |
| GET  | `/api/account/job/:jobId` | Poll creation status |
| GET  | `/api/account/value` | Account balance and USD value; includes `emancipationRequired` |

### Link existing account
| Method | Path | Description |
|---|---|---|
| POST | `/api/link/verify-challenge` | Issue a challenge nonce; returns `{ challenge, snapieAccount }` |
| POST | `/api/link/confirm` | Confirm link with signed challenge + username |

### Hive signing proxy
| Method | Path | Description |
|---|---|---|
| POST | `/api/hive/sign-message` | Sign a challenge with posting key — custodial: server signs; emancipated: returns `{ needsClientSigning, message, account, keyType }` |
| POST | `/api/hive/broadcast` | Posting-level ops (vote, comment, custom_json, etc.) — always proxied for all users |
| POST | `/api/hive/transfer` | Transfer HIVE or HBD |
| POST | `/api/hive/transfer-to-savings` | Move funds to savings |
| POST | `/api/hive/transfer-from-savings` | Withdraw from savings (3-day delay) |
| POST | `/api/hive/power-up` | Stake HIVE as Hive Power |
| POST | `/api/hive/power-down` | Begin 13-week unstaking |
| POST | `/api/hive/delegate` | Delegate Hive Power (set to 0 to remove) |
| POST | `/api/hive/convert` | Convert HBD → HIVE (~3.5 days, median price) |
| POST | `/api/hive/collateralized-convert` | Convert HIVE → HBD instantly |
| POST | `/api/hive/limit-order-create` | Place a limit or market order on the internal HIVE/HBD market |
| POST | `/api/hive/limit-order-cancel` | Cancel an open limit order |
| POST | `/api/hive/claim-rewards` | Claim pending reward balances |

Active-level ops (everything except `broadcast`, `claim-rewards`, and `sign-message`) return:
- **Custodial**: `{ txId }` — signed and broadcast by the server
- **Emancipated**: `{ needsClientSigning: true, unsignedOp, account, keyType: "active" }` — hand off to Aioha or Keychain

### Admin (session, `isAdmin` required)
| Method | Path | Description |
|---|---|---|
| GET | `/api/admin/stats` | ACT count, pending jobs, user count |
| GET | `/api/admin/jobs` | Last 100 account creation jobs |
| POST | `/api/admin/claim-act` | Claim one ACT from the Snapie account |
| GET | `/api/admin/sponsor-tokens` | List all sponsor tokens |
| POST | `/api/admin/sponsor-tokens` | Issue token — optionally send invite email |
| DELETE | `/api/admin/sponsor-tokens/:id` | Revoke an unused token |
| GET | `/api/admin/admins` | List admin users |
| POST | `/api/admin/admins` | Grant admin by email |
| DELETE | `/api/admin/admins/:userId` | Revoke admin |
| GET | `/api/admin/users?q=` | Search accounts by Hive username or name |
| GET | `/api/admin/held-accounts` | Custodial accounts still inside the emancipation hold window |
| POST | `/api/admin/users/:userId/disable` | Disable an account for abuse (blocks all transacting, login still works) |
| POST | `/api/admin/users/:userId/enable` | Re-enable a disabled account |

### Internal (Bearer token)
| Method | Path | Description |
|---|---|---|
| POST | `/api/internal/provision-account` | Create account without user session |
| GET | `/api/internal/jobs/:jobId` | Poll + retrieve keys (one-shot) |
| POST | `/api/internal/issue-sponsor-token` | Gift a free account to an email |
| POST | `/api/internal/scheduled-broadcast` | Publish a user's scheduled post/snap with @snapie's posting authority. Body `{ username, operations }`: a `comment` by `username`, optionally followed by its `comment_options`; nothing else. Refused unless the user granted @snapie posting authority and isn't admin-disabled. |

---

## Admin

The admin panel is at `/admin.html`. Access requires `isAdmin: true` on the user's account.

### Bootstrap (first admin)

Add your email to `ADMIN_EMAILS` in `.env` and restart the process. On your next login, `isAdmin` is permanently granted to your account in the DB. Once you're in, you can grant others via the Admins tab — the env var is only needed for the initial bootstrap.

```
ADMIN_EMAILS=you@example.com,colleague@example.com
```

### Features
- **Sponsorships tab** — issue invite tokens to any email (registered or not), optionally send an invite email, view/revoke pending invites, see used invites
- **Admins tab** — grant or revoke admin access by email
- **System tab** — claim ACTs, view recent account creation jobs
- **Onboarding tab** — users who signed in but never completed Hive account creation
- **Accounts tab** — search any account, review the queue of custodial accounts still inside the emancipation hold window, and disable/re-enable accounts for abuse

---

## Sponsor Tokens

External apps can earn their users a free Hive account via the Internal API:

```bash
curl -X POST https://auth.snapie.io/api/internal/issue-sponsor-token \
  -H "Authorization: Bearer $INTERNAL_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"email": "alice@example.com", "note": "earned 500 credits", "expiresInDays": 30}'
```

When Alice registers with that email and creates an account, the token is consumed automatically — her account uses one of Snapie's ACTs at no cost to her.

---

## Emancipation

Custodial users can export their private keys — and the master password those keys derive from — via `POST /api/emancipate/start`, once the account has existed for at least `EMANCIPATION_MIN_AGE_DAYS` (default 30 — see [Abuse Prevention](#abuse-prevention) below). Snapie deletes its copy immediately. The master password can be imported into any Hive wallet (Keychain, PeakD) to regenerate all four keys. (`masterPassword` is `null` for accounts created before master-password support; their four keys are still returned.) Once emancipated:

- Posting-level ops (vote, comment, custom_json) are still proxied via Snapie's posting authority
- Active-level ops (transfer, power-up, etc.) return `{ needsClientSigning: true, unsignedOp, account, keyType: "active" }` for the consuming app to hand off to Aioha or Keychain

If `EMANCIPATION_THRESHOLD_USD` is set, users whose account value exceeds the threshold get `emancipationRequired: true` back from `GET /auth/me` / `GET /emancipate/status` as a UI nudge to export their keys — this is informational only and does not block anything server-side.

---

## Abuse Prevention

Two independent controls curb faucet abuse (someone creating a free custodial account and immediately emancipating with it, e.g. for spam):

- **Emancipation hold** — `POST /api/emancipate/start` rejects with `403 account_too_new` until the account is at least `EMANCIPATION_MIN_AGE_DAYS` old (default 30). This is enforced server-side, unlike the value-based threshold above. `GET /api/emancipate/status` exposes `minAgeDays`, `eligibleAt`, and `ageGateMet` so the frontend can show a countdown instead of a raw error.
- **Admin disable** — from the **Accounts** tab in `/admin.html`, an admin can disable any account with a reason. The user can still log in, but every transacting endpoint (`/api/hive/*`, `/api/emancipate/start`) returns `403 account_disabled` with the reason. The same tab surfaces a proactive review queue of custodial accounts still inside the hold window (`GET /api/admin/held-accounts`), so abuse can be caught before the hold expires.

---

## Account Creation Flow

```
POST /api/account/create → { jobId }
  ↓
GET /api/account/job/:jobId   (poll every 3–5s)
  pending → broadcasting → acked → confirmed
                                      ↓
                              user.hiveUsername set
```

The reconcile loop runs every `ACCOUNT_RECONCILE_INTERVAL_MS` ms (default 5000). It broadcasts pending jobs, confirms acked transactions on-chain, and delegates RC to new accounts.

---

## Security Notes

- Email addresses are never stored in plaintext — only `HMAC-SHA256(pepper, email)`
- Custodial keys are derived from a per-account master password via Hive's `fromLogin`, then encrypted with `AES-256-GCM` using a key derived from `HMAC-SHA256(pepper, userId)` — no password from the user, no stored key material. The master password is encrypted and stored the same way, and returned alongside the keys on emancipation
- All state-mutating API calls require a CSRF double-submit token
- `KEY_ENCRYPTION_PEPPER` must never change after first deploy — doing so makes all custodial keys unrecoverable
- The `INTERNAL_API_KEY` is compared with `crypto.timingSafeEqual` to prevent timing attacks

## Sign in with Snapie (third-party apps)

Lets a registered app (web or native) authenticate users through Snapie without handling Hive
keys. Configure `APP_LOGIN_CLIENTS` and generate the app keypair with `bash scripts/gen-app-keys.sh` (see `.env.example`).

1. App sends the user to `https://auth.snapie.io/login?client=<id>&redirect=<registered url>&state=<nonce>`
   (`state`: 16-128 chars `[A-Za-z0-9_-]`, generated and remembered by the app).
2. User signs in; Snapie redirects to `redirect` with `token` and `state` (https: in the URL
   fragment; custom schemes: query parameters), or `error`.
3. The app's backend verifies the token and checks `nonce === state` (single use):

| Claim | Meaning |
|---|---|
| `iss` | `APP_JWT_ISSUER` (default `https://auth.snapie.io`) |
| `aud` | the client id — reject if it isn't yours |
| `sub` | stable Snapie user id — use this as the user key |
| `name`, `hive_user` | display name; Hive account if one exists (otherwise `null`) |
| `nonce` | the `state` you sent |
| `exp` | 120 seconds after issue |

Keys: `GET /.well-known/jwks.json` (RS256, rotate via `kid`). These tokens use a different key than
Snapie sessions and cannot be used as one.
### Native Sign in with Apple (iOS apps)

An app that shows Google login must also offer Sign in with Apple (App Store guideline 4.8). Native iOS
apps skip the browser step and exchange Apple's identity token for the same app token:

1. Add the app's bundle ID to its client: `"apple":["com.example.myapp"]` in `APP_LOGIN_CLIENTS`.
2. The app creates `state` as above and starts `ASAuthorizationAppleIDRequest` with
   `nonce = hex(sha256(state))`.
3. `POST /api/app-login/apple {client, identityToken, state, name?}` (`name`: `{firstName, lastName}`,
   which Apple only provides on the first authorization) returns `{status:"ok", token}`: the same
   RS256 token as `/api/app-login/token`, verified the same way.

The identity token must carry `nonce == hex(sha256(state))`, so it only works for the login attempt it was
created for. No session or cookie is set. Apple user ids are scoped to the developer team: the same
person signing in to apps from two different teams becomes two Snapie users.

### Native Google sign-in (Android and iOS apps)

Same idea without a browser: the app gets a Google ID token from Credential Manager (Android) or the
Google Sign-In SDK (iOS) and trades it for the app token.

1. Add the Google OAuth client ID the app passes to Google as the server/web client ID:
   `"google":["1234-abc.apps.googleusercontent.com"]` in `APP_LOGIN_CLIENTS`.
2. The app creates `state` as above and requests the ID token with `nonce = hex(sha256(state))`.
3. `POST /api/app-login/google {client, idToken, state}` returns `{status:"ok", token}`: the same RS256 token
   as `/api/app-login/token`.

The token is verified locally against Google's keys, and its `nonce` must equal `hex(sha256(state))`. A
person is the same Snapie user here as in web Google login (same Google `sub`).

