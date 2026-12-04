(function () {
  const K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ];

  function rotr(n, x) {
    return (x >>> n) | (x << (32 - n));
  }

  function sha256Bytes(bytes) {
    const bitLen = bytes.length * 8;
    const pad = new Uint8Array((((bytes.length + 9 + 63) >> 6) << 6));
    pad.set(bytes);
    pad[bytes.length] = 0x80;
    const view = new DataView(pad.buffer);
    view.setUint32(pad.length - 8, Math.floor(bitLen / 0x100000000));
    view.setUint32(pad.length - 4, bitLen >>> 0);
    const H = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    const w = new Uint32Array(64);
    for (let i = 0; i < pad.length; i += 64) {
      for (let t = 0; t < 16; t += 1) w[t] = view.getUint32(i + t * 4);
      for (let t = 16; t < 64; t += 1) {
        const s0 = rotr(7, w[t - 15]) ^ rotr(18, w[t - 15]) ^ (w[t - 15] >>> 3);
        const s1 = rotr(17, w[t - 2]) ^ rotr(19, w[t - 2]) ^ (w[t - 2] >>> 10);
        w[t] = (w[t - 16] + s0 + w[t - 7] + s1) >>> 0;
      }
      let a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
      for (let t = 0; t < 64; t += 1) {
        const s1 = rotr(6, e) ^ rotr(11, e) ^ rotr(25, e);
        const ch = (e & f) ^ (~e & g);
        const temp1 = (h + s1 + ch + K[t] + w[t]) >>> 0;
        const s0 = rotr(2, a) ^ rotr(13, a) ^ rotr(22, a);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const temp2 = (s0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + temp1) >>> 0; d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
      }
      H[0] = (H[0] + a) >>> 0;
      H[1] = (H[1] + b) >>> 0;
      H[2] = (H[2] + c) >>> 0;
      H[3] = (H[3] + d) >>> 0;
      H[4] = (H[4] + e) >>> 0;
      H[5] = (H[5] + f) >>> 0;
      H[6] = (H[6] + g) >>> 0;
      H[7] = (H[7] + h) >>> 0;
    }
    return H.map(function (v) { return v.toString(16).padStart(8, "0"); }).join("");
  }

  async function sha256(text) {
    const bytes = new TextEncoder().encode(text);
    if (window.crypto && crypto.subtle) {
      const digest = await crypto.subtle.digest("SHA-256", bytes);
      return Array.from(new Uint8Array(digest)).map(function (b) {
        return b.toString(16).padStart(2, "0");
      }).join("");
    }
    return sha256Bytes(bytes);
  }

  function fingerprintSource() {
    const nav = window.navigator || {};
    const screenObj = window.screen || {};
    let zone = "";
    try { zone = Intl.DateTimeFormat().resolvedOptions().timeZone || ""; } catch (err) { zone = ""; }
    // Window size is intentionally left out. Resizing the demo window, or
    // docking devtools, must not look like a different device.
    return [
      nav.userAgent || "",
      nav.language || "",
      String(screenObj.colorDepth || ""),
      zone,
      String(nav.hardwareConcurrency || ""),
      nav.platform || "",
      String(nav.deviceMemory || ""),
      String(nav.maxTouchPoints || ""),
    ].join("||");
  }

  async function deviceFingerprint() {
    return sha256(fingerprintSource());
  }

  function writeCookie(name, value) {
    document.cookie = name + "=" + value + "; Path=/; Max-Age=2592000; SameSite=Lax";
  }

  async function ensureFingerprint() {
    const fp = await deviceFingerprint();
    writeCookie("device_fp", fp);
    window.__deviceFp = fp;
    const field = document.getElementById("fingerprint");
    if (field) field.value = fp;
    return fp;
  }

  function escapeHtml(value) {
    return String(value == null ? "" : value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function localTime(iso) {
    if (!iso) return "—";
    const date = new Date(iso);
    if (Number.isNaN(date.getTime())) return iso;
    return date.toLocaleString();
  }

  async function api(path, options) {
    const opts = options || {};
    const headers = Object.assign({
      "Accept": "application/json",
      "X-Requested-With": "fetch",
    }, opts.headers || {});
    if (opts.body) headers["Content-Type"] = "application/json";
    if (opts.poll) headers["X-Aegis-Poll"] = "1";
    if (window.__deviceFp) headers["X-Device-Fingerprint"] = window.__deviceFp;
    const response = await fetch(path, {
      method: opts.method || "GET",
      headers: headers,
      body: opts.body ? JSON.stringify(opts.body) : undefined,
      credentials: "same-origin",
    });
    let payload = {};
    try { payload = await response.json(); } catch (err) { payload = {}; }
    return { response: response, payload: payload };
  }

  const page = document.body.getAttribute("data-page");

  ensureFingerprint().catch(function () { /* cookie fallback still works after the next load */ });

  if (page === "login") {
    document.querySelectorAll(".cred").forEach(function (button) {
      button.addEventListener("click", function () {
        document.getElementById("username").value = button.getAttribute("data-user");
        document.getElementById("password").value = button.getAttribute("data-pass");
      });
    });
    const form = document.getElementById("login-form");
    form.addEventListener("submit", async function (event) {
      event.preventDefault();
      const error = document.getElementById("login-error");
      error.hidden = true;
      try {
        const fp = window.__deviceFp || await ensureFingerprint();
        const result = await api("/api/login", {
          method: "POST",
          body: {
            username: document.getElementById("username").value,
            password: document.getElementById("password").value,
            fingerprint: fp,
            next: form.querySelector("[name=next]").value,
          },
        });
        if (!result.response.ok) {
          error.textContent = result.payload.message || "Sign in failed";
          error.hidden = false;
          return;
        }
        window.location.href = result.payload.redirect || "/dashboard";
      } catch (err) {
        error.textContent = "Could not reach the server.";
        error.hidden = false;
      }
    });
  }

  if (page === "signup") {
    const form = document.getElementById("signup-form");
    function showError(id, message) {
      const node = document.getElementById(id);
      if (!node) return;
      node.textContent = message || "";
      node.hidden = !message;
    }
    form.addEventListener("submit", async function (event) {
      event.preventDefault();
      const username = document.getElementById("username").value.trim();
      const email = document.getElementById("email").value.trim();
      const password = document.getElementById("password").value;
      const confirm = document.getElementById("confirm").value;
      let invalid = false;
      showError("username-error", "");
      showError("email-error", "");
      showError("password-error", "");
      showError("confirm-error", "");
      if (!/^[a-z0-9_]{3,32}$/i.test(username)) {
        showError("username-error", "3–32 letters, numbers, or underscores");
        invalid = true;
      }
      if (email && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) {
        showError("email-error", "Enter a valid email or leave it blank");
        invalid = true;
      }
      const passwordIssues = [];
      if (password.length < 8) passwordIssues.push("At least 8 characters");
      if (!/[A-Za-z]/.test(password)) passwordIssues.push("One letter");
      if (!/\d/.test(password)) passwordIssues.push("One number");
      if (passwordIssues.length) {
        showError("password-error", passwordIssues.join(". "));
        invalid = true;
      }
      if (password !== confirm) {
        showError("confirm-error", "Passwords do not match");
        invalid = true;
      }
      const banner = document.getElementById("signup-error");
      banner.hidden = true;
      if (invalid) return;
      try {
        const fp = window.__deviceFp || await ensureFingerprint();
        const result = await api("/api/signup", {
          method: "POST",
          body: { username: username, email: email, password: password, confirm: confirm, fingerprint: fp },
        });
        if (!result.response.ok) {
          const fields = result.payload.fields || {};
          showError("username-error", fields.username || "");
          showError("email-error", fields.email || "");
          showError("password-error", fields.password || "");
          showError("confirm-error", fields.confirm || "");
          if (!fields.username && !fields.email && !fields.password && !fields.confirm) {
            banner.textContent = result.payload.message || "Could not create the account";
            banner.hidden = false;
          }
          return;
        }
        window.location.href = result.payload.redirect || "/dashboard";
      } catch (err) {
        banner.textContent = "Could not reach the server.";
        banner.hidden = false;
      }
    });
  }

  function scoreLabel(score) {
    if (score == null) return "Dangerous";
    if (score >= 75) return "Dangerous";
    if (score >= 40) return "Suspicious";
    return "Safe";
  }

  function showOwnerAlert(alert) {
    const box = document.getElementById("owner-alert");
    if (!box) return;
    if (!alert || !alert.message) {
      box.hidden = true;
      return;
    }
    box.hidden = false;
    const text = document.getElementById("owner-alert-text");
    if (text) text.textContent = alert.message;
    const meta = document.getElementById("owner-alert-meta");
    if (meta) meta.textContent = "Score " + (alert.score == null ? "—" : alert.score) + " · " + (alert.label || scoreLabel(alert.score));
    const code = document.getElementById("owner-otp");
    if (code) code.textContent = alert.demo_otp || "";
  }

  if (page === "dashboard") {
    const button = document.getElementById("recheck");
    async function refreshDashboard() {
      const note = document.getElementById("recheck-note");
      const result = await api("/api/dashboard", { poll: true });
      const payload = result.payload;
      if (result.response.status === 403 || payload.revoked) {
        window.location.href = "/login?revoked=1";
        return;
      }
      if (payload.decision === "STEP_UP" || result.response.status === 401) {
        if (payload.owner_alert) {
          showOwnerAlert(payload.owner_alert);
          return;
        }
        note.textContent = "Step-up required. Opening the challenge…";
        window.location.href = "/step-up";
        return;
      }
      if (!result.response.ok) {
        note.textContent = payload.message || "Recheck failed.";
        return;
      }
      showOwnerAlert(payload.owner_alert);
      const score = payload.risk_score;
      const decision = payload.decision;
      const tone = decision === "ALLOW" ? "allow" : decision === "STEP_UP" ? "step" : "revoke";
      document.getElementById("score-num").textContent = score;
      const label = document.getElementById("score-label");
      if (label) {
        label.textContent = payload.label || scoreLabel(score);
        label.className = "score-label label-" + (payload.label || scoreLabel(score)).toLowerCase();
      }
      const badge = document.getElementById("score-decision");
      badge.textContent = decision;
      badge.className = "tag tag-" + String(decision || "").toLowerCase();
      document.getElementById("formula").textContent = "Base " + payload.base_score + " + " + payload.penalties;
      const fill = document.getElementById("meter-fill");
      const meter = document.getElementById("meter");
      if (fill) fill.style.width = score + "%";
      if (meter) meter.className = "meter tone-" + tone;
      const signals = payload.signals || {};
      const fpText = signals.fp_match == null ? "missing" : signals.fp_match ? "matches" : "changed";
      document.getElementById("checks").innerHTML = [
        "<li class='" + (signals.ip_match ? "ok" : "bad") + "'>IP " + (signals.ip_match ? "matches" : "changed") + "</li>",
        "<li class='" + (signals.ua_match ? "ok" : "bad") + "'>User-Agent " + (signals.ua_match ? "matches" : "changed") + "</li>",
        "<li class='" + (signals.fp_match ? "ok" : "bad") + "'>Fingerprint " + fpText + "</li>",
        "<li class='" + ((signals.gap_ms == null || signals.gap_ms >= 300) ? "ok" : "bad") + "'>" +
          (signals.first_request ? "First request — burst penalty skipped" : "Interval " + (signals.gap_ms == null ? "n/a" : signals.gap_ms + " ms")) +
          "</li>",
      ].join("");
      const reasons = payload.reasons && payload.reasons.length ? payload.reasons.join(", ") : "Baseline match";
      document.getElementById("reasons").innerHTML = "<span>" + escapeHtml(reasons) + "</span>";
      note.textContent = "Rescored just now: " + (payload.label || scoreLabel(score)) + " " + score + ".";
    }
    button.addEventListener("click", refreshDashboard);
    const simulate = document.getElementById("simulate-hijack");
    if (simulate) {
      simulate.addEventListener("click", async function () {
        simulate.disabled = true;
        const result = await api("/api/demo/hijack", { method: "POST", body: {} });
        simulate.disabled = false;
        if (result.response.status === 403) {
          window.location.href = "/login?revoked=1";
          return;
        }
        if (result.payload.owner_alert) showOwnerAlert(result.payload.owner_alert);
      });
    }
    const ownerForm = document.getElementById("owner-otp-form");
    if (ownerForm) {
      ownerForm.addEventListener("submit", async function (event) {
        event.preventDefault();
        const error = document.getElementById("owner-otp-error");
        error.hidden = true;
        const result = await api("/api/step-up/verify", {
          method: "POST",
          body: { otp: document.getElementById("owner-otp-input").value.trim() },
        });
        if (result.response.ok) {
          window.location.href = result.payload.redirect || "/dashboard";
          return;
        }
        if (result.response.status === 403) {
          window.location.href = "/login?revoked=1";
          return;
        }
        error.textContent = result.payload.message || "Verification failed";
        error.hidden = false;
      });
    }
    window.setInterval(refreshDashboard, 5000);
  }

  if (page === "stepup") {
    const copy = document.getElementById("copy-otp");
    if (copy) {
      copy.addEventListener("click", async function () {
        const code = document.getElementById("demo-otp").textContent.trim();
        try {
          await navigator.clipboard.writeText(code);
          copy.textContent = "Copied";
        } catch (err) {
          copy.textContent = code;
        }
      });
    }
    const form = document.getElementById("otp-form");
    form.addEventListener("submit", async function (event) {
      event.preventDefault();
      const error = document.getElementById("otp-error");
      error.hidden = true;
      const result = await api("/api/step-up/verify", {
        method: "POST",
        body: { otp: document.getElementById("otp").value.trim() },
      });
      if (result.response.ok) {
        window.location.href = result.payload.redirect || "/dashboard";
        return;
      }
      if (result.payload.decision === "REVOKE") {
        window.location.href = "/login?revoked=1";
        return;
      }
      error.textContent = result.payload.message || "Verification failed";
      error.hidden = false;
    });
  }

  if (page === "admin") {
    const root = document.getElementById("admin-root");
    const view = root ? root.getAttribute("data-view") : "sessions";
    let timer = null;
    function tag(decision) {
      const kind = String(decision || "").toLowerCase();
      return "<span class='tag tag-" + escapeHtml(kind) + "'>" + escapeHtml(decision || "—") + "</span>";
    }
    function flag(value) {
      return value == null ? "—" : String(value);
    }
    function istTime(value) {
      if (!value) return "—";
      const parsed = new Date(value);
      if (Number.isNaN(parsed.getTime())) return String(value).slice(11, 19);
      const clock = new Intl.DateTimeFormat("en-GB", {
        timeZone: "Asia/Kolkata",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
        hourCycle: "h23",
      }).format(parsed);
      return clock + " IST";
    }
    function query() {
      const user = (document.getElementById("filter-user") || {}).value || "";
      const decision = (document.getElementById("filter-decision") || {}).value || "";
      const params = new URLSearchParams();
      if (user.trim()) params.set("user", user.trim());
      if (decision) params.set("decision", decision);
      const suffix = params.toString();
      return "/api/admin/overview" + (suffix ? "?" + suffix : "");
    }
    async function refresh() {
      const note = document.getElementById("admin-note");
      const result = await api(query(), { poll: true });
      if (result.response.status === 401 || result.response.status === 403) {
        window.clearInterval(timer);
        window.location.href = "/login?revoked=1";
        return;
      }
      if (!result.response.ok) {
        note.textContent = "Could not load the monitor.";
        return;
      }
      const cards = document.querySelectorAll("#stats strong");
      if (cards.length) {
        const stats = result.payload.stats || {};
        cards[0].textContent = stats.active_sessions ?? "—";
        cards[1].textContent = stats.revoked_sessions ?? "—";
        cards[2].textContent = stats.step_ups ?? "—";
        cards[3].textContent = stats.avg_score == null ? "—" : stats.avg_score;
      }
      const sessionBody = document.getElementById("sessions");
      if (sessionBody) {
        const sessions = result.payload.sessions || [];
        sessionBody.innerHTML = sessions.map(function (row) {
          const action = row.active
            ? "<button class='btn danger' type='button' data-revoke='" + row.id + "'>Revoke</button>"
            : "<span class='muted'>Terminated</span>";
          const alertLabel = row.alert === "otp_pending" ? " OTP pending" : row.alert === "otp_verified" ? " OTP verified" : "";
          return "<tr><td>" + escapeHtml(row.username) + (row.current ? " · you" : "") + "</td><td>" +
            tag(row.status) + (alertLabel ? "<span class='fine'> " + alertLabel + "</span>" : "") + "</td><td>" + (row.active ? "True" : "False") + "</td><td>" + action +
            "</td><td class='mono'>" + escapeHtml(row.session_uid) + "</td><td class='mono'>" +
            escapeHtml(row.ip) + "</td><td class='mono'>" + escapeHtml(row.fingerprint) +
            "</td><td class='mono'>" + escapeHtml(istTime(row.last_seen)) + "</td></tr>";
        }).join("") || "<tr class='empty'><td colspan='8'>No sessions</td></tr>";
      }
      const telemetryBody = document.getElementById("telemetry");
      if (telemetryBody) {
        const rows = result.payload.telemetry || [];
        telemetryBody.innerHTML = rows.map(function (row) {
          const interval = row.interval_s == null ? "—" : row.interval_s;
          const eventName = row.event === "blocked_attacker" ? "Attacker blocked"
            : row.event === "owner_otp_verified" ? "OTP verified"
            : row.event === "forced_relogin" ? "Forced re-login"
            : (row.event || "—");
          return "<tr><td class='mono'>" + escapeHtml(istTime(row.created_at)) + "</td><td>" +
            escapeHtml(row.username) + "</td><td class='mono'>" +
            escapeHtml(row.risk_score == null ? "—" : row.risk_score) + "</td><td>" +
            escapeHtml(row.label || scoreLabel(row.risk_score)) + "</td><td>" +
            tag(row.decision) + "</td><td>" + escapeHtml(eventName) + "</td><td class='mono'>" + escapeHtml(interval) +
            "</td><td class='mono'>" + flag(row.ip_drift) + "</td><td class='mono'>" +
            flag(row.ua_drift) + "</td><td class='mono'>" + flag(row.fp_drift) +
            "</td><td class='mono'>" + escapeHtml(row.endpoint) + "</td><td class='mono'>" +
            escapeHtml(row.ip) + "</td></tr>";
        }).join("") || "<tr class='empty'><td colspan='12'>No requests</td></tr>";
      }
      note.textContent = "Updated " + new Intl.DateTimeFormat("en-GB", {
        timeZone: "Asia/Kolkata",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
        hourCycle: "h23",
      }).format(new Date()) + " IST";
    }
    const sessionBody = document.getElementById("sessions");
    if (sessionBody) {
      sessionBody.addEventListener("click", async function (event) {
        const button = event.target.closest("[data-revoke]");
        if (!button) return;
        button.disabled = true;
        const result = await api("/api/admin/sessions/" + button.getAttribute("data-revoke") + "/revoke", { method: "POST" });
        if (!result.response.ok) {
          button.disabled = false;
          document.getElementById("admin-note").textContent = result.payload.message || "Revoke failed.";
          return;
        }
        refresh();
      });
    }
    let filterTimer = null;
    ["filter-user", "filter-decision"].forEach(function (id) {
      const field = document.getElementById(id);
      if (!field) return;
      field.addEventListener("input", function () {
        window.clearTimeout(filterTimer);
        filterTimer = window.setTimeout(refresh, 400);
      });
      field.addEventListener("change", function () {
        window.clearTimeout(filterTimer);
        filterTimer = window.setTimeout(refresh, 400);
      });
    });
    document.getElementById("refresh-now").addEventListener("click", refresh);
    refresh();
    timer = window.setInterval(refresh, 5000);
    void view;
  }
})();
