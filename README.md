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
- **Gap.** Seconds since the previous scored request on this session. The first scored request after login uses a neutral gap and is not a burst.

## Risk score

```
risk = min(100, round(base + penalties))
```

`base` is 0–30. It comes from an Isolation Forest (`scikit-learn`) trained in memory at startup on 900 synthetic normal rows, seed 42:

- 640 active gaps, lognormal with mean 0.7 and sigma 0.45, clipped to 0.75–12 seconds
- 260 reading pauses, uniform between 5 and 40 seconds
- features: gap in seconds, `1 / gap`, and how many requests this session made in the last 10 seconds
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

One changed signal lands in the step-up band. Two or three changed signals land in revoke. A single fast click stays in allow, because the base is capped at 30 and the short-interval penalty is only 8. A sustained scrape crosses step-up and then revoke. The first request of a session never takes the burst penalties.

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

Ran on 3 December 2026 against the local server at `http://127.0.0.1:5000`. These are the numbers the script printed, not targets.

```
[1] Legitimate login and normal browsing
  login                        HTTP 200 OK       score —       88.2 ms
  browse #1                    HTTP 200 ALLOW    score 5        7.9 ms
  browse #2                    HTTP 200 ALLOW    score 6        8.3 ms
  browse #3                    HTTP 200 ALLOW    score 6        6.3 ms

[2] Mild context change (User-Agent only)
  changed user-agent           HTTP 401 STEP_UP  score 49       7.4 ms  ua_changed

[3] Stolen JWT (different IP, User-Agent, and fingerprint)
  replay from other context    HTTP 403 REVOKE   score 100      7.8 ms  ip_changed,ua_changed,fingerprint_changed

[4] Burst scraping (same context, no delay)
  burst #1                     HTTP 200 ALLOW    score 5        6.7 ms
  burst #2 to #5               HTTP 200 ALLOW    score 31-32    short_interval
  burst #6 to #12              HTTP 401 STEP_UP  score 66       burst_pattern
  burst #13                    HTTP 403 REVOKE   score 100      sustained_burst
  burst #14 and #15            HTTP 403 REVOKE   score —        session already revoked

[5] Step-up OTP rebinds the new context
  mild drift                   HTTP 401 STEP_UP  score 46       ua_changed
  submit otp                   HTTP 200
  browse after rebind          HTTP 200 ALLOW    score 9
```

Summary table printed by `attack_simulator.py`:

```
Scenario                Reqs  Min  Avg    Max  Outcome
----------------------  ----  ---  -----  ---  -------
Legit login + browsing  3     5    5.7    6    ALLOW
Mild UA change          1     49   49.0   49   STEP_UP
Stolen JWT replay       1     100  100.0  100  REVOKE
Burst scraping          15    5    53.2   100  REVOKE
After OTP rebind        1     9    9.0    9    ALLOW
```

The burst average is over the responses that still carried a score. Requests 14 and 15 are HTTP 403 with no new score, because the session was already dead. The same code was also exercised in Chromium: signing in as `karan` and loading the dashboard scored **5 ALLOW**, one Recheck scored **4 ALLOW**, and a window resize did not leave the allow band (recheck scores 10 and 8).

The same script against the live deployment, `https://session-hijack-detector-two.vercel.app`, printed:

```
Scenario                Reqs  Min  Avg    Max  Outcome
----------------------  ----  ---  -----  ---  -------
Legit login + browsing  3     4    5.0    6    ALLOW
Mild UA change          1     48   48.0   48   STEP_UP
Stolen JWT replay       1     100  100.0  100  REVOKE
Burst scraping          15    5    53.2   100  REVOKE
After OTP rebind        1     8    8.0    8    ALLOW
```

Legitimate requests were 5, then 6, then 4. The stolen replay was HTTP 403 at 100. The burst revoked on request 13 at 100, and the rebound browse was 8. A point of difference from the laptop run is the timing feature moving inside the allow or step-up band. The tier did not change.

## Live demo

https://session-hijack-detector-two.vercel.app

The project is the Flask preset on Vercel, root directory `.`, Python 3.12. `JWT_SECRET` is set on the project and `DEMO_EXPOSE_OTP` is `1`, so the step-up code is visible. Deployment protection is off. Sign in as `karan` / `Password@123` or `admin` / `Admin@123`.

```bat
python attack_simulator.py --url https://session-hijack-detector-two.vercel.app
```

SQLite on this URL lives in `/tmp` on the function instance. A cold start recreates the tables and the two demo users. Data from a previous instance is not kept.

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
