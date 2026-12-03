# Context-Aware Adaptive Authentication & Session Hijack Detector

Aegis scores every request on a protected route after login. A valid JWT is not enough: the server compares the request with the context captured at login, and an Isolation Forest scores how human the timing looks. Low scores pass, mid scores demand a one-time code, and high scores revoke the session.

This is a BCA cybersecurity demonstration by **Vishal Thakur** (Lovely Professional University). It runs locally with `python app.py` and deploys as one Flask function on Vercel.

## What you can show in the viva

| Path | What it is |
| --- | --- |
| `/` | Sign-in. Demo accounts are printed on the page. |
| `/dashboard` | Simulated balance plus the score for this page load. |
| `/step-up` | OTP challenge. The demo code is on the page and in the server log. |
| `/admin` | Live telemetry and a Revoke button for each session. Admin only. |
| `/api/health`, `/api/login`, `/api/dashboard`, `/api/model`, `/api/admin/overview` | JSON used by the UI and by `attack_simulator.py`. |

Demo accounts, seeded on every cold start:

| Username | Password | Role |
| --- | --- | --- |
| `karan` | `Password@123` | Customer. Dashboard only. |
| `admin` | `Admin@123` | SOC admin. Telemetry and revoke. |

## Architecture

```mermaid
flowchart TD
  browser[Browser or attack simulator]
  flask[Flask on Vercel or python app.py]
  gate[JWT check then risk gate]
  forest[Isolation Forest timing prior]
  policy[Context penalties]
  score[Risk score 0 to 100]
  db[(SQLite in /tmp or Postgres)]

  browser -->|login: password, User-Agent, IP, fingerprint| flask
  browser -->|later: JWT plus the same signals| flask
  flask --> gate
  gate --> db
  gate --> forest
  gate --> policy
  forest --> score
  policy --> score
  score -->|0-39 ALLOW| page[Dashboard or API payload]
  score -->|40-74 STEP-UP| otp[OTP page. Demo code is visible]
  score -->|75-100 REVOKE| dead[Session row marked revoked. HTTP 403]
  otp -->|correct code rebinds baseline| db
```

The JWT carries a `jti`. The session row for that `jti` holds the baseline and can be revoked, so a stolen token stops working even though the signature is still valid.

Signals on each scored request:

- **IP.** Leftmost `X-Forwarded-For` hop, then `X-Real-IP`, then the socket address. Vercel fills `X-Forwarded-For` with the TCP client and will not keep a value the client invented. The attack simulator therefore also sends `X-Simulated-IP`, which the app prefers unless `ALLOW_SIMULATED_IP=0`. A normal browser never sends that header, so a real visitor is scored on the platform IP.
- **User-Agent.** Compared exactly with the login value.
- **Device fingerprint.** The browser SHA-256-hashes stable properties (user agent, language, color depth, time zone, CPU count, platform, device memory, touch points) and sends `X-Device-Fingerprint`. A `device_fp` cookie is the fallback, so a normal navigation that does not attach the header is not treated as a new device. Window size is not part of the hash: resizing the demo window must not look like a hijack.
- **Gap and rate.** Seconds since the previous scored request, plus how many scored requests this session made in the last 15 seconds. The first scored request uses a neutral gap and is not a burst. The rate survives a new serverless instance because it is also stored in Vercel Runtime Cache.

## Risk score

```
risk = min(100, round(base + penalties))
```

`base` is 0–30. It comes from an Isolation Forest (`scikit-learn`) trained in memory at startup on 900 synthetic normal rows, seed 42:

- 640 active gaps, lognormal with mean 0.7 and sigma 0.45, clipped to 0.75–12 seconds
- 260 reading pauses, uniform between 5 and 40 seconds
- features: gap in seconds, `1 / gap`, and how many requests this session made in the last 15 seconds
- 160 trees, contamination 0.015

The forest never sees IP, User-Agent, or fingerprint flags. Those columns would be constant in an all-normal training set, so a tree cannot split on them. Context binding is a separate, explicit policy:

| Condition | Points |
| --- | --- |
| IP differs from the login baseline | +42 |
| User-Agent differs | +40 |
| Fingerprint differs | +42 |
| Fingerprint missing | +4 |
| Gap under 300 ms | +8 |
| 5 or more consecutive fast gaps | +34 more |
| 12 or more consecutive fast gaps | +70 more, instead of the +34 |
| 6 or more scored requests in 15 seconds | +42 |
| 8 or more scored requests in 15 seconds | +80, instead of the +42 |

The rate rule is what catches a scrape from a high-latency link. A 1 second round trip never produces a 300 ms server-side gap, but eight requests inside fifteen seconds still revokes. The count is the higher of the local SQLite rows and a Runtime Cache window keyed by the JWT id. The admin console polls every 5 seconds, which stays at about four requests in that window and in the allow band. A single fast click stays in allow, because the base is capped at 30 and the short-interval penalty is only 8. The first scored request of a session never takes the burst or rate penalties. On this Flask deployment the platform did not inject `RUNTIME_CACHE_ENDPOINT` (`/api/health` reports `rate_cache: memory`), so the window that caught the live scrape was the instance SQLite file. A cold start clears `/tmp` and that window starts over. The cache client is still used when the runtime provides the endpoint.

One changed signal lands in the step-up band. Two or three changed signals land in revoke.

| Score | Decision | What the user sees |
| --- | --- | --- |
| 0–39 | ALLOW | The protected page or JSON. |
| 40–74 | STEP-UP | HTTP 401 for APIs, redirect to `/step-up` for pages. The resource is not served. |
| 75–100 | REVOKE | The session row is revoked. HTTP 403. Later uses of that JWT stay revoked. |

A correct OTP rewrites the baseline IP, User-Agent, and fingerprint to the context that presented the code, and clears the burst counter. That is the adaptive part: after the user proves it is them, the new browser becomes the baseline. `DEMO_EXPOSE_OTP` defaults to `1`, so the code is rendered and logged. Set it to `0` when you do not want the code on screen. Five wrong codes revoke the session.

## Run it on Windows

From the project folder, in Command Prompt or PowerShell:

```bat
py -m venv .venv
.venv\Scripts\activate
python -m pip install -r requirements.txt
python app.py
```

If `py` is not installed, use `python -m venv .venv` instead. `run.bat` does the same three steps. The app listens on `0.0.0.0` and port `PORT` (default **5000**). Open [http://127.0.0.1:5000](http://127.0.0.1:5000).

On macOS or Linux the activate command is `source .venv/bin/activate`. Everything after that is the same.

Leave that window running. In a second terminal, with the same virtual environment active:

```bat
python attack_simulator.py
python attack_simulator.py --url http://127.0.0.1:5000
set TARGET_URL=https://your-deployment.vercel.app
python attack_simulator.py
```

`TARGET_URL` or `BASE_URL` overrides the default `http://127.0.0.1:5000`. `--url` overrides both. `--pause` is the gap between legitimate requests (default 1.25 seconds). The script exits 0 when every scenario hits the expected band.

## Measured simulator run

Ran on 3 December 2026. The burst opens five keep-alive connections and reuses them, so a slow link does not start sixteen TLS handshakes at once. A handshake timeout is retried once and then recorded as an error. The summary table is printed even when a request fails. These are the numbers the script printed.

Local `http://127.0.0.1:5000` (earlier run of the rate-window build):

```
Scenario                Reqs  Min  Avg    Max  Outcome
----------------------  ----  ---  -----  ---  -------
Legit login + browsing  3     5    5.7    6    ALLOW
Mild UA change          1     49   49.0   49   STEP_UP
Stolen JWT replay       1     100  100.0  100  REVOKE
Burst scraping          16    31   45.0   100  REVOKE
After OTP rebind        1     9    9.0    9    ALLOW
```

The priming request before the burst was ALLOW 5. Inside the concurrent wave, four requests stayed ALLOW at 31–32, and the fifth scored 100 REVOKE. Later calls were HTTP 403 with no new score because the session was already dead. The burst average counts only responses that still carried a score. Normal browsing stayed at 5, 6 and 6.

Three consecutive runs of this simulator against `https://session-hijack-detector-two.vercel.app`. Every run printed the summary and exited 0. The burst reached REVOKE 100 on the first wave each time.

```
Run  Legit avg  Mild  Stolen  Burst min  Burst avg  Burst max  Rebind
---  ---------  ----  ------  ---------  ---------  ---------  ------
1    5.3        47    100     31         60.8       100        8
2    5.3        48    100     31         56.0       100        8
3    5.7        48    100     31         46.7       100        8
```

Run 3 in full:

```
Scenario                Reqs  Min  Avg    Max  Outcome
----------------------  ----  ---  -----  ---  -------
Legit login + browsing  3     5    5.7    6    ALLOW
Mild UA change          1     48   48.0   48   STEP_UP
Stolen JWT replay       1     100  100.0  100  REVOKE
Burst scraping          16    31   46.7   100  REVOKE
After OTP rebind        1     8    8.0    8    ALLOW
```

Legitimate scores on that run were 5, 6 and 6. The burst priming request was ALLOW 5. Request 9 of the wave scored 100 with `request_rate`. A separate probe that waits 1.1 seconds between requests, against the same URL, stayed ALLOW for the first five (5, 6, 8, 10, 10), stepped up at six and seven (both 53), and revoked at eight (91, `request_rate`).

## Live demo

https://session-hijack-detector-two.vercel.app

The project is the Flask preset on Vercel, root directory `.`, Python 3.12. `JWT_SECRET` is set on the project and `DEMO_EXPOSE_OTP` is `1`, so the step-up code is visible. Deployment protection is off. Sign in as `karan` / `Password@123` or `admin` / `Admin@123`.

```bat
python attack_simulator.py --url https://session-hijack-detector-two.vercel.app
```

SQLite on this URL lives in `/tmp` on the function instance. A cold start recreates the tables and the demo users, and signed-up accounts on that file disappear with it. Set `DATABASE_URL` to a Postgres connection string to keep accounts across restarts. The sign-up page says so when Postgres is not configured.

## Deploy on Vercel

| Setting | Value |
| --- | --- |
| Framework preset | **Flask** |
| Root directory | repository root (`.`) |
| Python | **3.12** (`.python-version`) |
| Build command | leave empty. Vercel installs `requirements.txt` and loads `app` from `app.py`. |
| Output directory | none. This is not a static export. |

No `api/` entry file is required. Current Vercel Python detects a Flask instance named `app` in `app.py`. `vercel.json` sets `maxDuration` to 60 seconds for that file so the first import of scikit-learn on a cold start is not cut off. The forest itself fits in well under a second. `pandas` is not installed. The function bundle stays inside the Python size limit.

Environment variables:

| Variable | Purpose |
| --- | --- |
| `JWT_SECRET` | HMAC secret. The code has a demo default. Set a long random value on any public URL. |
| `DEMO_EXPOSE_OTP` | `1` shows the step-up code on the page and in the logs. `0` hides it. |
| `DATABASE_URL` | Optional Postgres URL (`postgres://` or `postgresql://`). Omit it and the app uses SQLite. |
| `JWT_HOURS` | Token lifetime. Default 8. |
| `ALLOW_SIMULATED_IP` | Default `1`. Set `0` to ignore `X-Simulated-IP` and score only the platform address. |

On Vercel the SQLite file is `/tmp/ca_sentinel.db`. That disk is ephemeral and not shared across every instance. It is enough for a viva: tables and the two demo users are created on cold start. For anything that must survive, set `DATABASE_URL`.

`X-Forwarded-For` is how Vercel tells the function the visitor address. `X-Simulated-IP` exists so the attack script can still imitate a second network after the platform has replaced `X-Forwarded-For`. Anyone who can call the demo can set that header while `ALLOW_SIMULATED_IP` is on. Say that in the viva, then show `ALLOW_SIMULATED_IP=0` as the locked-down setting.

## Project layout

```
app.py                 Flask routes, JWT, and the risk gate
risk_engine.py         Isolation Forest and the penalty table
database.py            SQLite, or Postgres when DATABASE_URL is set
config.py              Environment variables and demo accounts
attack_simulator.py    The four attack scenarios plus OTP rebind
templates/             Login, dashboard, step-up, admin
public/static/         CSS and the browser fingerprint script
public/favicon.svg
vercel.json            Function duration and files kept out of the bundle
requirements.txt
run.bat                Windows venv, install, and start
tests/                 Policy checks and a full HTTP walkthrough
```

## Limits worth saying in the viva

- The OTP is shown because there is no SMS provider. Anyone holding the challenged browser can read it. That is the demo, not the production design.
- SQLite on `/tmp` resets, and two serverless instances do not share it.
- The forest is retrained on each cold start from the fixed seed. It is not loaded from a pickle.
- Login failures are counted in process memory (8 failures in 5 minutes returns HTTP 429). That counter does not span instances.
- Customer `karan` cannot open `/admin`. Admin can revoke any session, including their own.
