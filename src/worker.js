/** * Granshi CMS Worker v4 — department-centric * Pages/categories/media under departments · articles homepage · reply UX */
const enc = new TextEncoder();
const b64 = (b) =>
  btoa(String.fromCharCode(...new Uint8Array(b)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
const unb64 = (s) =>
  Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) =>
    c.charCodeAt(0)
  );
const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      ...headers,
    },
  });

async function hmac(secret, value) {
  const k = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  return b64(await crypto.subtle.sign("HMAC", k, enc.encode(value)));
}
async function passwordHash( password, salt = b64(crypto.getRandomValues(new Uint8Array(16))), iterations = 100000 ) {
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: unb64(salt), iterations, hash: "SHA-256" },
    key,
    256
  );
  const prefix = iterations === 100000 ? "v2:" : "";
  return { salt, hash: prefix + b64(bits) };
}
async function verifyPassword(password, salt, storedHash) {
  const isV2 = String(storedHash || "").startsWith("v2:");
  const iterations = isV2 ? 100000 : 10000;
  const x = await passwordHash(password, salt, iterations);
  return x.hash === storedHash;
}
function cookie(req, name) {
  const c = req.headers.get("Cookie") || "";
  const m = c.match(new RegExp("(?:^|;\\s*)" + name + "=([^;]+)"));
  return m ? decodeURIComponent(m[1]) : "";
}
async function sessionToken(env, email) {
  const admin = await env.DB.prepare("SELECT session_version FROM admins WHERE email=?").bind(email).first();
  const payload = b64(enc.encode(JSON.stringify({ email, version: Number(admin?.session_version || 0), exp: Date.now() + 7 * 86400000 })));
  return payload + "." + (await hmac(env.SESSION_SECRET, payload));
}
async function auth(req, env) {
  try {
    const [p, s] = cookie(req, "granshi_session").split(".");
    if (!p || !s || (await hmac(env.SESSION_SECRET, p)) !== s) return null;
    const v = JSON.parse(new TextDecoder().decode(unb64(p)));
    if (v.exp < Date.now()) return null;
    const a = await env.DB.prepare("SELECT email,session_version,locked_at FROM admins WHERE email=?").bind(v.email).first();
    if (!a || a.locked_at || Number(v.version) !== Number(a.session_version || 0)) return null;
    return a.email;
  } catch { return null; }
}
const sessionCookie = (token) =>
  `granshi_session=${encodeURIComponent( token )}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=604800`;
const clearCookie =
  "granshi_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0";
async function body(req) {
  try {
    return await req.json();
  } catch {
    return {};
  }
}
async function ensurePushTable(env) {
  if (!env.DB) return;
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS push_subscriptions (id INTEGER PRIMARY KEY AUTOINCREMENT, admin_email TEXT NOT NULL, endpoint TEXT NOT NULL UNIQUE, p256dh TEXT NOT NULL, auth TEXT NOT NULL, user_agent TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL)"
  ).run();
}

const HUB_APP_TYPES = new Set(["website", "web", "apk", "hybrid"]);
const HUB_EVENT_TYPES = new Set(["feedback", "message", "email", "alert", "security", "error", "report", "health", "info"]);
const HUB_SEVERITIES = new Set(["info", "warn", "critical"]);
const HUB_NOTICE_LEVELS = new Set(["info", "warn", "critical"]);
const HUB_EVENT_STATUSES = new Set(["unread", "read", "resolved"]);

async function ensureHubTables(env) {
  if (!env.DB) return;
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS connected_apps (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    app_id TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    app_type TEXT NOT NULL DEFAULT 'web',
    page_slug TEXT NOT NULL DEFAULT '',
    base_url TEXT NOT NULL DEFAULT '',
    admin_api_url TEXT NOT NULL DEFAULT '',
    health_url TEXT NOT NULL DEFAULT '',
    secret_prefix TEXT NOT NULL DEFAULT '',
    secret_hash TEXT NOT NULL DEFAULT '',
    latest_version TEXT NOT NULL DEFAULT '',
    min_version TEXT NOT NULL DEFAULT '',
    apk_url TEXT NOT NULL DEFAULT '',
    notice_en TEXT NOT NULL DEFAULT '',
    notice_ne TEXT NOT NULL DEFAULT '',
    notice_level TEXT NOT NULL DEFAULT 'info',
    maintenance_mode INTEGER NOT NULL DEFAULT 0,
    maintenance_msg_en TEXT NOT NULL DEFAULT '',
    maintenance_msg_ne TEXT NOT NULL DEFAULT '',
    config_json TEXT NOT NULL DEFAULT '{}',
    enabled INTEGER NOT NULL DEFAULT 1,
    is_builtin INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'pending',
    last_seen_at TEXT,
    last_health_ms INTEGER,
    last_health_error TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    description_en TEXT NOT NULL DEFAULT '',
    description_ne TEXT NOT NULL DEFAULT '',
    icon_url TEXT NOT NULL DEFAULT '',
    show_in_public INTEGER NOT NULL DEFAULT 1,
    sort_order INTEGER NOT NULL DEFAULT 0,
    download_count INTEGER NOT NULL DEFAULT 0,
    apk_sha256 TEXT NOT NULL DEFAULT '',
    apk_size TEXT NOT NULL DEFAULT '',
    release_notes_en TEXT NOT NULL DEFAULT '',
    release_notes_ne TEXT NOT NULL DEFAULT '',
    package_name TEXT NOT NULL DEFAULT '',
    play_store_url TEXT NOT NULL DEFAULT '',
    privacy_url TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT 'Utilities',
    min_android TEXT NOT NULL DEFAULT '',
    content_rating TEXT NOT NULL DEFAULT 'Everyone',
    support_email TEXT NOT NULL DEFAULT '',
    features_en TEXT NOT NULL DEFAULT '',
    features_ne TEXT NOT NULL DEFAULT '',
    data_safety_en TEXT NOT NULL DEFAULT '',
    data_safety_ne TEXT NOT NULL DEFAULT '',
    permissions_summary_en TEXT NOT NULL DEFAULT '',
    permissions_summary_ne TEXT NOT NULL DEFAULT '',
    screenshots_json TEXT NOT NULL DEFAULT '[]',
    auto_sync_at TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`).run();
  // Safe incremental column upgrades for existing Cloudflare D1 databases
  for (const colDef of [
    "description_en TEXT NOT NULL DEFAULT ''",
    "description_ne TEXT NOT NULL DEFAULT ''",
    "icon_url TEXT NOT NULL DEFAULT ''",
    "show_in_public INTEGER NOT NULL DEFAULT 1",
    "sort_order INTEGER NOT NULL DEFAULT 0",
    "download_count INTEGER NOT NULL DEFAULT 0",
    "apk_sha256 TEXT NOT NULL DEFAULT ''",
    "apk_size TEXT NOT NULL DEFAULT ''",
    "release_notes_en TEXT NOT NULL DEFAULT ''",
    "release_notes_ne TEXT NOT NULL DEFAULT ''",
    "package_name TEXT NOT NULL DEFAULT ''",
    "play_store_url TEXT NOT NULL DEFAULT ''",
    "privacy_url TEXT NOT NULL DEFAULT ''",
    "category TEXT NOT NULL DEFAULT 'Utilities'",
    "min_android TEXT NOT NULL DEFAULT ''",
    "content_rating TEXT NOT NULL DEFAULT 'Everyone'",
    "support_email TEXT NOT NULL DEFAULT ''",
    "features_en TEXT NOT NULL DEFAULT ''",
    "features_ne TEXT NOT NULL DEFAULT ''",
    "data_safety_en TEXT NOT NULL DEFAULT ''",
    "data_safety_ne TEXT NOT NULL DEFAULT ''",
    "permissions_summary_en TEXT NOT NULL DEFAULT ''",
    "permissions_summary_ne TEXT NOT NULL DEFAULT ''",
    "screenshots_json TEXT NOT NULL DEFAULT '[]'",
    "auto_sync_at TEXT NOT NULL DEFAULT ''",
    "notice_html TEXT NOT NULL DEFAULT ''",
  ]) {
    try { await env.DB.prepare(`ALTER TABLE connected_apps ADD COLUMN ${colDef}`).run(); } catch {}
  }
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS hero_slides (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    slide_type TEXT NOT NULL DEFAULT 'broadcast',
    page_slug TEXT NOT NULL DEFAULT '',
    title_en TEXT NOT NULL DEFAULT '',
    title_ne TEXT NOT NULL DEFAULT '',
    subtitle_en TEXT NOT NULL DEFAULT '',
    subtitle_ne TEXT NOT NULL DEFAULT '',
    image_url TEXT NOT NULL DEFAULT '',
    custom_html TEXT NOT NULL DEFAULT '',
    target_url TEXT NOT NULL DEFAULT '',
    cta_en TEXT NOT NULL DEFAULT '',
    cta_ne TEXT NOT NULL DEFAULT '',
    theme TEXT NOT NULL DEFAULT 'navy',
    duration_sec INTEGER NOT NULL DEFAULT 6,
    enabled INTEGER NOT NULL DEFAULT 1,
    sort_order INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`).run();
  try { await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_hero_slides_enabled_order ON hero_slides(enabled, sort_order, id)").run(); } catch {}
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS hub_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    app_id TEXT NOT NULL,
    event_type TEXT NOT NULL DEFAULT 'info',
    severity TEXT NOT NULL DEFAULT 'info',
    title TEXT NOT NULL,
    body TEXT NOT NULL DEFAULT '',
    sender_name TEXT NOT NULL DEFAULT '',
    sender_email TEXT NOT NULL DEFAULT '',
    meta_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'unread',
    created_at TEXT NOT NULL
  )`).run();
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS hub_audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    admin_email TEXT NOT NULL,
    app_id TEXT NOT NULL,
    action TEXT NOT NULL,
    summary TEXT NOT NULL,
    created_at TEXT NOT NULL
  )`).run();
  const existing = await env.DB.prepare("SELECT id FROM connected_apps WHERE app_id=?").bind("granshi").first().catch(() => null);
  if (!existing) {
    const now = new Date().toISOString();
    await env.DB.prepare(
      "INSERT INTO connected_apps(app_id,name,app_type,page_slug,base_url,health_url,enabled,is_builtin,status,last_seen_at,notes,created_at,updated_at) VALUES(?,?,?,?,?,?,1,1,'live',?,?,?,?)"
    ).bind(
      "granshi",
      "Granshi Website",
      "website",
      "",
      "https://gopalkoirala.com.np",
      "",
      now,
      "Main website & content hub (built-in).",
      now,
      now
    ).run().catch(() => {});
  }
}

function sanitizeBannerHtml(raw) {
  let s = String(raw || "").trim().slice(0, 6000);
  if (!s) return "";
  s = s.replace(/<script\b[\s\S]*?<\/script\s*>/gi, "");
  s = s.replace(/<(iframe|object|embed|applet|form|input|textarea|select|meta|link|base|noscript)\b[\s\S]*?(<\/\1\s*>|>)/gi, "");
  s = s.replace(/<(script|iframe|object|embed|form|input|meta|link|base)\b[^>]*>/gi, "");
  s = s.replace(/<\/(script|iframe|object|embed|form|meta|link|base)\s*>/gi, "");
  s = s.replace(/\son[a-z0-9_-]+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, "");
  s = s.replace(/\ssrcdoc\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, "");
  s = s.replace(/(href|src|xlink:href)\s*=\s*(?:"\s*(?:javascript|vbscript|data\s*:\s*text\/html)[^"]*"|'\s*(?:javascript|vbscript|data\s*:\s*text\/html)[^']*'|(?:javascript|vbscript|data\s*:\s*text\/html)[^\s>]*)/gi, '$1="#"');
  s = s.replace(/@import\b[^;]*(;|$)/gi, "");
  s = s.replace(/expression\s*\([^)]*\)/gi, "");
  s = s.replace(/url\s*\(\s*['"]?\s*(?:javascript|vbscript|data\s*:\s*text\/html)[^)]*\)/gi, "none");
  s = s.replace(/-moz-binding\s*:[^;]*(;|$)/gi, "");
  s = s.replace(/behavior\s*:[^;]*(;|$)/gi, "");
  return s.trim();
}

function normalizeHubAppId(raw) {
  return String(raw || "").trim().toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 48);
}

function bytesToHex(u8) {
  return [...u8].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function sha256HexStr(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(String(text || "")));
  return bytesToHex(new Uint8Array(digest));
}

function timingSafeHexEqual(a, b) {
  const s1 = String(a || "");
  const s2 = String(b || "");
  if (!s1 || s1.length !== s2.length) return false;
  let diff = 0;
  for (let i = 0; i < s1.length; i++) diff |= s1.charCodeAt(i) ^ s2.charCodeAt(i);
  return diff === 0;
}

function generateHubSecret() {
  const raw = new Uint8Array(24);
  crypto.getRandomValues(raw);
  const secret = "ghub_" + bytesToHex(raw);
  return { secret, prefix: secret.slice(0, 11) + "…" };
}

function isSafeExternalHttpsUrl(raw, allowEmpty = true) {
  const s = String(raw || "").trim();
  if (!s) return allowEmpty;
  let parsed;
  try { parsed = new URL(s); } catch { return false; }
  if (parsed.protocol !== "https:") return false;
  const host = parsed.hostname.toLowerCase();
  if (!host || host === "localhost" || host.endsWith(".local") || host.endsWith(".internal") || host.endsWith(".localhost")) return false;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":")) return false;
  if (parsed.username || parsed.password) return false;
  return true;
}

function sanitizePublicAppConfigUrl(raw) {
  const s = String(raw || "").trim();
  if (!s) return "";
  if (s.startsWith("/") && !s.startsWith("//")) return s;
  try {
    const parsed = new URL(s);
    if (parsed.protocol === "https:" || parsed.protocol === "http:") return parsed.toString();
  } catch {}
  return "";
}

function isSelfDownloadRedirectUrl(raw, appId, originUrl = null) {
  const s = sanitizePublicAppConfigUrl(raw);
  if (!s || !appId) return false;
  const targetPath = "/download/" + normalizeHubAppId(appId);
  if (s.startsWith("/")) {
    const clean = s.split("?")[0].split("#")[0].replace(/\/+$/, "").toLowerCase();
    return clean === targetPath;
  }
  try {
    const parsed = new URL(s);
    const cleanPath = parsed.pathname.replace(/\/+$/, "").toLowerCase();
    if (cleanPath !== targetPath) return false;
    if (!originUrl) return parsed.hostname.toLowerCase() === "gopalkoirala.com.np";
    return parsed.origin.toLowerCase() === String(originUrl).toLowerCase() || parsed.hostname.toLowerCase() === "gopalkoirala.com.np";
  } catch {
    return false;
  }
}

function parseSafeJsonObject(raw) {
  if (raw && typeof raw === "object" && !Array.isArray(raw)) return raw;
  try {
    const v = JSON.parse(String(raw || "{}"));
    return v && typeof v === "object" && !Array.isArray(v) ? v : {};
  } catch {
    return {};
  }
}

function normalizeBridgeBaseUrl(raw) {
  let s = String(raw || "").trim().replace(/\/+$/, "");
  s = s.replace(/\/(summary|items|action)$/i, "").replace(/\/+$/, "");
  try {
    const parsed = new URL(s);
    if (!parsed.pathname || parsed.pathname === "/") {
      s = `${parsed.origin}/api/hub/admin`;
    }
  } catch {}
  return s;
}

async function signAndCallAdminBridge(env, app, method, subPath, queryStr = "", bodyObj = null) {
  const secret = String(env.GRANSHI_BRIDGE_SECRET || "").trim();
  if (!secret) {
    return { ok: false, status: 503, code: "missing_secret", error: "Server secret GRANSHI_BRIDGE_SECRET is not configured yet on Granshi Worker." };
  }
  const baseRaw = normalizeBridgeBaseUrl(app?.admin_api_url || "");
  if (!baseRaw || !isSafeExternalHttpsUrl(baseRaw, false)) {
    return { ok: false, status: 400, code: "missing_url", error: "Set a valid public https:// Admin Bridge URL under Setup & Key first." };
  }
  const allowedPaths = new Set(["/summary", "/items", "/action"]);
  if (!allowedPaths.has(subPath)) {
    return { ok: false, status: 400, code: "bad_path", error: "Unsupported bridge path." };
  }
  const fullUrl = baseRaw + subPath + (queryStr || "");
  if (!isSafeExternalHttpsUrl(fullUrl, false)) {
    return { ok: false, status: 400, code: "bad_url", error: "Invalid bridge target URL." };
  }
  const bodyStr = bodyObj !== null && method === "POST" ? JSON.stringify(bodyObj) : "";
  const bodyHash = await sha256HexStr(bodyStr);
  const ts = String(Date.now());
  const canonical = `${ts}.${method}.${subPath}.${bodyHash}.${app.app_id}`;
  const sigBytes = await hmacSha256Raw(new TextEncoder().encode(secret), new TextEncoder().encode(canonical));
  const signature = bytesToHex(sigBytes);
  const headers = {
    "x-granshi-app-id": app.app_id,
    "x-granshi-timestamp": ts,
    "x-granshi-signature": signature,
    "user-agent": "Granshi-Central-Bridge/1.0",
    "accept": "application/json",
    "cache-control": "no-cache",
  };
  if (method === "POST") headers["content-type"] = "application/json";
  try {
    const resp = await fetch(fullUrl, {
      method,
      headers,
      body: method === "POST" ? bodyStr : undefined,
      redirect: "manual",
      cf: { cacheTtl: 0 },
      signal: AbortSignal.timeout(6000),
    });
    const text = await resp.text();
    if (text.length > 512 * 1024) {
      return { ok: false, status: 502, error: "Bridge response exceeded 512 KB limit." };
    }
    let parsed = null;
    try { parsed = text ? JSON.parse(text) : {}; } catch {
      return {
        ok: false,
        status: resp.ok ? 502 : resp.status,
        error: resp.ok ? "Bridge endpoint did not return valid JSON." : `Bridge returned HTTP ${resp.status}.`,
      };
    }
    if (!resp.ok) {
      return { ok: false, status: resp.status, error: String(parsed?.error || `Bridge returned HTTP ${resp.status}.`).slice(0, 260), data: parsed };
    }
    return { ok: true, status: resp.status, data: parsed };
  } catch (e) {
    return { ok: false, status: 502, error: `Could not reach Admin Bridge: ${String(e?.message || e).slice(0, 200)}` };
  }
}

async function markAppBridgeLive(env, app, ms = null) {
  if (!app?.app_id || app.is_builtin) return null;
  const now = new Date().toISOString();
  const nextStatus = app.maintenance_mode ? "maintenance" : "live";
  const nextMs = ms != null && Number.isFinite(Number(ms)) ? Math.max(1, Math.round(Number(ms))) : app.last_health_ms;
  await env.DB.prepare(
    "UPDATE connected_apps SET status=?, last_seen_at=?, last_health_ms=?, last_health_error='', updated_at=? WHERE app_id=?"
  ).bind(nextStatus, now, nextMs, now, app.app_id).run().catch(() => {});
  return nextStatus;
}

function notifyAppsConfigSync(env, ctx, apps) {
  if (!String(env.GRANSHI_BRIDGE_SECRET || "").trim()) return;
  const list = (Array.isArray(apps) ? apps : []).filter(
    (a) => a && !a.is_builtin && a.enabled && normalizeBridgeBaseUrl(a.admin_api_url || "")
  );
  if (!list.length) return;
  const work = Promise.allSettled(
    list.map((a) =>
      signAndCallAdminBridge(env, a, "POST", "/action", "", {
        action: "sync_config",
        id: a.app_id,
        payload: publicAppConfigRow(a),
      }).catch(() => {})
    )
  );
  if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(work);
}

async function getSiteHubConfig(env) {
  try {
    await ensureHubTables(env);
    return await env.DB.prepare("SELECT * FROM connected_apps WHERE app_id='granshi' LIMIT 1").first().catch(() => null);
  } catch {
    return null;
  }
}

function buildSiteNoticeData(siteApp) {
  if (!siteApp) return null;
  const en = String(siteApp.notice_en || "").trim();
  const ne = String(siteApp.notice_ne || "").trim();
  const html = sanitizeBannerHtml(siteApp.notice_html || "");
  if (!en && !ne && !html) return null;
  const level = HUB_NOTICE_LEVELS.has(siteApp.notice_level) ? siteApp.notice_level : "info";
  return { en, ne, html, level, updated_at: siteApp.updated_at || "" };
}

function simpleHashStr(str) {
  let h = 5381;
  const s = String(str || "");
  for (let i = 0; i < s.length; i++) h = ((h << 5) + h + s.charCodeAt(i)) | 0;
  return (h >>> 0).toString(36);
}

function renderSiteNoticeBarHtml(noticeData, lang = "en") {
  if (!noticeData) return "";
  const ne = lang === "ne";
  const msg = ne ? (noticeData.ne || noticeData.en || "") : (noticeData.en || noticeData.ne || "");
  const customHtml = sanitizeBannerHtml(noticeData.html || "");
  if (!msg && !customHtml) return "";
  const lvl = HUB_NOTICE_LEVELS.has(noticeData.level) ? noticeData.level : "info";
  const nKey = simpleHashStr(`${lvl}|${noticeData.en}|${noticeData.ne}|${customHtml.slice(0, 120)}|${noticeData.updated_at || ""}`);
  const badge = lvl === "critical"
    ? (ne ? "अत्यावश्यक सूचना" : "IMPORTANT")
    : lvl === "warn"
      ? (ne ? "सूचना" : "NOTICE")
      : (ne ? "जानकारी" : "UPDATE");
  const bodyBlock = customHtml
    ? `<div class="gsn-html">${customHtml}${msg ? `<div class="gsn-sub">${escapeHtml(msg)}</div>` : ""}</div>`
    : `<span class="gsn-badge">${escapeHtml(badge)}</span><span class="gsn-msg">${escapeHtml(msg)}</span>`;
  return `<div id="granshi-site-notice" class="gsn-bar gsn-${escapeHtml(lvl)}${customHtml ? " gsn-custom" : ""}" data-notice-key="${escapeHtml(nKey)}" role="region" aria-label="${ne ? "वेबसाइट सूचना" : "Site Notice"}"><div class="gsn-in">${bodyBlock}<button type="button" class="gsn-close" aria-label="${ne ? "बन्द गर्नुहोस्" : "Dismiss"}" onclick="(function(){var el=document.getElementById('granshi-site-notice');if(!el)return;window.__gsnDismissed=window.__gsnDismissed||{};window.__gsnDismissed['${escapeHtml(nKey)}']=true;el.style.display='none';})();">✕</button></div></div><style>.gsn-bar{position:relative;z-index:35;width:100%;padding:9px 12px;font:500 13.5px/1.45 "Plus Jakarta Sans","Noto Sans Devanagari",system-ui,sans-serif;border-bottom:1px solid #bfdbfe;background:#eff6ff;color:#1e3a8a;box-sizing:border-box}.gsn-bar.gsn-warn{background:#fffbeb;border-bottom-color:#fde68a;color:#92400e}.gsn-bar.gsn-critical{background:#fef2f2;border-bottom-color:#fecaca;color:#991b1b}.gsn-bar.gsn-custom{padding:0;background:transparent;border-bottom:0}.gsn-bar.gsn-custom .gsn-in{width:100%;max-width:none;position:relative;display:block}.gsn-bar.gsn-custom .gsn-close{position:absolute;top:8px;right:10px;background:rgba(15,23,42,.55);color:#fff;border-radius:999px;width:28px;height:28px;padding:0;display:grid;place-items:center}.gsn-html{width:100%;overflow:hidden}.gsn-sub{padding:6px 12px;font-size:13px}.gsn-in{width:min(1120px,96%);margin:0 auto;display:flex;align-items:center;gap:10px}.gsn-badge{flex-shrink:0;font-size:10.5px;font-weight:800;letter-spacing:.04em;text-transform:uppercase;padding:2px 7px;border-radius:4px;background:rgba(15,23,42,.08)}.gsn-msg{flex:1;min-width:0;word-break:break-word}.gsn-close{flex-shrink:0;border:0;background:transparent;color:inherit;font-size:14px;line-height:1;padding:4px 6px;border-radius:6px;cursor:pointer;opacity:.78}.gsn-close:hover{opacity:1;background:rgba(15,23,42,.08)}@media print{.gsn-bar{display:none!important}}</style><script>(function(){if(window.__gsnResumeBound)return;window.__gsnResumeBound=true;var wasHidden=false;function restore(){var el=document.getElementById('granshi-site-notice');if(el&&el.style.display==='none'){el.style.display='';window.__gsnDismissed={};}}document.addEventListener('visibilitychange',function(){if(document.hidden){wasHidden=true;}else if(wasHidden){wasHidden=false;restore();}});window.addEventListener('pageshow',function(e){if(e&&e.persisted)restore();});})();</script>`;
}

function renderSiteMaintenanceHtml(siteApp, lang = "en", settings = {}) {
  const ne = lang === "ne";
  const brand = String(settings.brand_name || "Granshi").split("—")[0].trim() || "Granshi";
  const msg = ne
    ? (siteApp?.maintenance_msg_ne || siteApp?.maintenance_msg_en || "वेबसाइट अहिले मर्मत तथा सुधारको क्रममा छ। कृपया केही समयपछि पुनः प्रयास गर्नुहोस्।")
    : (siteApp?.maintenance_msg_en || siteApp?.maintenance_msg_ne || "The website is currently undergoing scheduled maintenance. Please check back shortly.");
  const title = ne ? `${brand} — मर्मत सूचना` : `${brand} — Scheduled Maintenance`;
  const altHref = ne ? "?lang=en" : "?lang=ne";
  const altLabel = ne ? "English" : "नेपाली";
  return `<!doctype html><html lang="${ne ? "ne" : "en"}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escapeHtml(title)}</title><meta name="robots" content="noindex, nofollow"><link rel="icon" type="image/svg+xml" href="/icon.svg"><style>*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:20px;background:#faf9f6;color:#111827;font-family:"Plus Jakarta Sans","Noto Sans Devanagari",system-ui,-apple-system,sans-serif;-webkit-font-smoothing:antialiased}.gm-card{width:min(520px,100%);background:#fff;border:1px solid #e5e3dc;border-radius:16px;padding:30px 26px;box-shadow:0 12px 32px rgba(15,23,42,.08);text-align:center}.gm-brand{display:inline-flex;align-items:center;gap:9px;font-weight:800;font-size:17px;color:#0f172a;margin-bottom:18px}.gm-mark{width:30px;height:30px;border-radius:8px;background:#0f172a;color:#f5e4ba;display:grid;place-items:center;font-weight:800}.gm-pill{display:inline-block;padding:4px 10px;border-radius:999px;background:#fff7ed;border:1px solid #fed7aa;color:#9a3412;font-size:11.5px;font-weight:700;letter-spacing:.04em;text-transform:uppercase;margin-bottom:12px}.gm-card h1{margin:0 0 10px;font-size:clamp(1.35rem,3vw,1.7rem);line-height:1.25;color:#0f172a}.gm-msg{margin:0 0 22px;font-size:15px;line-height:1.65;color:#334155;white-space:pre-wrap}.gm-acts{display:flex;justify-content:center;gap:10px;flex-wrap:wrap}.gm-btn{display:inline-flex;align-items:center;justify-content:center;min-height:40px;padding:0 16px;border-radius:9px;font:600 13.5px system-ui,sans-serif;text-decoration:none;border:1px solid #cbd5e1;background:#f8fafc;color:#0f172a;cursor:pointer}.gm-btn-pri{background:#0f172a;border-color:#0f172a;color:#f5e4ba}</style></head><body><main class="gm-card"><div class="gm-brand"><span class="gm-mark">${escapeHtml(brand.slice(0, 1).toUpperCase())}</span><span>${escapeHtml(brand)}</span></div><div><span class="gm-pill">${ne ? "मर्मत मोड सक्रिय" : "Maintenance Mode"}</span></div><h1>${ne ? "हामी छिट्टै फर्किनेछौं" : "We’ll be right back"}</h1><p class="gm-msg">${escapeHtml(msg)}</p><div class="gm-acts"><button type="button" class="gm-btn gm-btn-pri" onclick="location.reload()">${ne ? "पुनः प्रयास गर्नुहोस्" : "Try Again"}</button><a class="gm-btn" href="${altHref}">${altLabel}</a></div></main></body></html>`;
}

async function logHubAudit(env, adminEmail, appId, action, summary) {
  try {
    await env.DB.prepare(
      "INSERT INTO hub_audit_logs(admin_email,app_id,action,summary,created_at) VALUES(?,?,?,?,?)"
    ).bind(String(adminEmail || ""), String(appId || "system"), String(action || "").slice(0, 60), String(summary || "").slice(0, 300), new Date().toISOString()).run();
  } catch {}
}

function parseScreenshotsList(raw) {
  let arr = [];
  if (Array.isArray(raw)) arr = raw;
  else if (typeof raw === "string" && raw.trim()) {
    try {
      const p = JSON.parse(raw);
      if (Array.isArray(p)) arr = p;
    } catch {
      arr = raw.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    }
  }
  const out = [];
  for (const u of arr) {
    const clean = sanitizePublicAppConfigUrl(String(u || "").trim());
    if (clean && !out.includes(clean)) out.push(clean);
    if (out.length >= 8) break;
  }
  return out;
}

function resolveAppIconUrl(row) {
  const custom = sanitizePublicAppConfigUrl(row.icon_url);
  if (custom) return custom;
  return "/apps/" + encodeURIComponent(row.app_id) + "/icon.svg";
}

function generateAutoAppIconSvg(name, appId) {
  const palettes = [
    ["#0f172a", "#1e3a5f", "#f5e4ba"],
    ["#14253e", "#0f766e", "#fef3c7"],
    ["#1e1b4b", "#3730a3", "#fde68a"],
    ["#1f2937", "#7c2d12", "#fed7aa"],
    ["#064e3b", "#047857", "#ecfdf5"],
    ["#312e81", "#4c1d95", "#f5f3ff"],
  ];
  const seedStr = String(appId || name || "granshi");
  let hash = 0;
  for (let i = 0; i < seedStr.length; i++) hash = ((hash << 5) - hash + seedStr.charCodeAt(i)) | 0;
  const [c1, c2, fg] = palettes[Math.abs(hash) % palettes.length];
  const words = String(name || appId || "G").trim().split(/[\s_-]+/).filter(Boolean);
  const monogram = words.length >= 2
    ? (words[0].charAt(0) + words[1].charAt(0)).toUpperCase()
    : String(words[0] || "G").slice(0, 2).toUpperCase();
  const safeMono = escapeHtml(monogram);
  const gradId = "g" + Math.abs(hash);
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" role="img" aria-label="${escapeHtml(name || appId)}">
  <defs>
    <linearGradient id="${gradId}" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="${c1}"/>
      <stop offset="100%" stop-color="${c2}"/>
    </linearGradient>
  </defs>
  <rect width="256" height="256" rx="56" fill="url(#${gradId})"/>
  <rect x="14" y="14" width="228" height="228" rx="44" fill="none" stroke="${fg}" stroke-opacity="0.22" stroke-width="4"/>
  <circle cx="204" cy="54" r="14" fill="${fg}" fill-opacity="0.18"/>
  <text x="128" y="156" text-anchor="middle" fill="${fg}" font-family="Plus Jakarta Sans,system-ui,-apple-system,sans-serif" font-size="${safeMono.length > 1 ? "96" : "114"}" font-weight="800" letter-spacing="-4">${safeMono}</text>
</svg>`;
}

function publicAppConfigRow(row) {
  const safeApk = sanitizePublicAppConfigUrl(row.apk_url);
  const isApkOnly = row.app_type === "apk";
  const resolvedIcon = resolveAppIconUrl(row);
  const privacyHref = sanitizePublicAppConfigUrl(row.privacy_url) || ("/apps/" + encodeURIComponent(row.app_id) + "/privacy");
  return {
    ok: true,
    app_id: row.app_id,
    name: row.name,
    app_type: row.app_type,
    description_en: row.description_en || "",
    description_ne: row.description_ne || "",
    icon_url: resolvedIcon,
    custom_icon_url: sanitizePublicAppConfigUrl(row.icon_url),
    detail_url: "/apps/" + encodeURIComponent(row.app_id),
    privacy_url: privacyHref,
    play_store_url: sanitizePublicAppConfigUrl(row.play_store_url || ""),
    page_url: row.page_slug ? "/" + encodeURIComponent(row.page_slug) : "",
    open_url: isApkOnly ? "" : sanitizePublicAppConfigUrl(row.base_url || ""),
    enabled: Boolean(row.enabled),
    show_in_public: row.show_in_public === undefined ? true : Boolean(row.show_in_public),
    status: row.maintenance_mode ? "maintenance" : (row.status || "live"),
    latest_version: row.latest_version || "",
    min_version: row.min_version || "",
    package_name: row.package_name || "",
    category: row.category || "Utilities",
    min_android: row.min_android || "",
    content_rating: row.content_rating || "Everyone",
    support_email: row.support_email || "",
    features_en: row.features_en || "",
    features_ne: row.features_ne || "",
    data_safety_en: row.data_safety_en || "",
    data_safety_ne: row.data_safety_ne || "",
    permissions_summary_en: row.permissions_summary_en || "",
    permissions_summary_ne: row.permissions_summary_ne || "",
    screenshots: parseScreenshotsList(row.screenshots_json),
    apk_url: safeApk,
    apk_sha256: String(row.apk_sha256 || "").trim().toLowerCase(),
    apk_size: String(row.apk_size || "").trim(),
    release_notes_en: row.release_notes_en || "",
    release_notes_ne: row.release_notes_ne || "",
    public_download_url: safeApk ? "/download/" + encodeURIComponent(row.app_id) : "",
    download_count: Number(row.download_count || 0),
    notice_en: row.notice_en || "",
    notice_ne: row.notice_ne || "",
    notice_html: sanitizeBannerHtml(row.notice_html || ""),
    notice_level: HUB_NOTICE_LEVELS.has(row.notice_level) ? row.notice_level : "info",
    maintenance_mode: Boolean(row.maintenance_mode),
    maintenance_msg_en: row.maintenance_msg_en || "",
    maintenance_msg_ne: row.maintenance_msg_ne || "",
    auto_sync_at: row.auto_sync_at || "",
    config: parseSafeJsonObject(row.config_json),
    updated_at: row.updated_at || "",
  };
}

function adminAppRow(row, unreadMap = {}) {
  const safeApk = sanitizePublicAppConfigUrl(row.apk_url);
  const resolvedIcon = resolveAppIconUrl(row);
  return {
    id: row.id,
    app_id: row.app_id,
    name: row.name,
    app_type: row.app_type,
    page_slug: row.page_slug || "",
    base_url: row.base_url || "",
    admin_api_url: row.admin_api_url || "",
    health_url: row.health_url || "",
    has_secret: Boolean(row.secret_hash),
    secret_prefix: row.secret_prefix || "",
    latest_version: row.latest_version || "",
    min_version: row.min_version || "",
    apk_url: row.apk_url || "",
    apk_sha256: String(row.apk_sha256 || "").trim().toLowerCase(),
    apk_size: String(row.apk_size || "").trim(),
    release_notes_en: row.release_notes_en || "",
    release_notes_ne: row.release_notes_ne || "",
    package_name: row.package_name || "",
    play_store_url: row.play_store_url || "",
    privacy_url: row.privacy_url || "",
    auto_privacy_url: "/apps/" + encodeURIComponent(row.app_id) + "/privacy",
    category: row.category || "Utilities",
    min_android: row.min_android || "",
    content_rating: row.content_rating || "Everyone",
    support_email: row.support_email || "",
    features_en: row.features_en || "",
    features_ne: row.features_ne || "",
    data_safety_en: row.data_safety_en || "",
    data_safety_ne: row.data_safety_ne || "",
    permissions_summary_en: row.permissions_summary_en || "",
    permissions_summary_ne: row.permissions_summary_ne || "",
    screenshots: parseScreenshotsList(row.screenshots_json),
    auto_sync_at: row.auto_sync_at || "",
    detail_url: "/apps/" + encodeURIComponent(row.app_id),
    public_download_url: safeApk ? "/download/" + encodeURIComponent(row.app_id) : "",
    download_count: Number(row.download_count || 0),
    description_en: row.description_en || "",
    description_ne: row.description_ne || "",
    icon_url: resolvedIcon,
    custom_icon_url: sanitizePublicAppConfigUrl(row.icon_url),
    show_in_public: row.show_in_public === undefined ? true : Boolean(row.show_in_public),
    sort_order: Number(row.sort_order || 0),
    notice_en: row.notice_en || "",
    notice_ne: row.notice_ne || "",
    notice_html: row.notice_html || "",
    notice_level: row.notice_level || "info",
    maintenance_mode: Boolean(row.maintenance_mode),
    maintenance_msg_en: row.maintenance_msg_en || "",
    maintenance_msg_ne: row.maintenance_msg_ne || "",
    config_json: row.config_json || "{}",
    enabled: Boolean(row.enabled),
    is_builtin: Boolean(row.is_builtin),
    status: row.maintenance_mode ? "maintenance" : (row.status || "pending"),
    last_seen_at: row.last_seen_at || null,
    last_health_ms: row.last_health_ms ?? null,
    last_health_error: row.last_health_error || "",
    notes: row.notes || "",
    unread_events: Number(unreadMap[row.app_id] || 0),
    created_at: row.created_at || "",
    updated_at: row.updated_at || "",
  };
}

async function verifyHubBridgeAuth(req, env) {
  await ensureHubTables(env);
  const appId = normalizeHubAppId(req.headers.get("x-app-id") || "");
  const providedKey = String(req.headers.get("x-hub-key") || "").trim();
  const tsRaw = String(req.headers.get("x-hub-timestamp") || "").trim();
  if (!appId || !providedKey || !providedKey.startsWith("ghub_")) {
    return { ok: false, status: 401, error: "Missing or invalid Hub credentials." };
  }
  if (tsRaw) {
    const tsNum = Number(tsRaw);
    if (!Number.isFinite(tsNum) || Math.abs(Date.now() - tsNum) > 5 * 60 * 1000) {
      return { ok: false, status: 401, error: "Request timestamp expired." };
    }
  }
  const app = await env.DB.prepare("SELECT * FROM connected_apps WHERE app_id=? AND enabled=1 AND is_builtin=0").bind(appId).first();
  if (!app || !app.secret_hash) {
    return { ok: false, status: 401, error: "App not registered or disabled." };
  }
  const providedHash = await sha256HexStr(providedKey);
  if (!timingSafeHexEqual(providedHash, app.secret_hash)) {
    return { ok: false, status: 401, error: "Invalid Hub key." };
  }
  return { ok: true, app };
}
function concatUint8(...arrays) {
  const len = arrays.reduce((acc, a) => acc + a.byteLength, 0);
  const out = new Uint8Array(len);
  let off = 0;
  for (const a of arrays) {
    out.set(a, off);
    off += a.byteLength;
  }
  return out;
}
async function hmacSha256Raw(keyBytes, dataBytes) {
  const k = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, dataBytes));
}
async function hkdfExpandSingle(prk, info, length) {
  const out = await hmacSha256Raw(prk, concatUint8(info, new Uint8Array([1])));
  return out.slice(0, length);
}
function getVapidConfig(env) {
  const publicKey = String(env.VAPID_PUBLIC_KEY || "").trim();
  const privateKey = String(env.VAPID_PRIVATE_KEY || "").trim();
  const subject = String(env.VAPID_SUBJECT || "mailto:info@gopalkoirala.com.np").trim() || "mailto:info@gopalkoirala.com.np";
  return { publicKey, privateKey, subject, configured: Boolean(publicKey && privateKey) };
}
function isSafePushEndpoint(rawUrl) {
  try {
    const parsed = new URL(String(rawUrl || ""));
    if (parsed.protocol !== "https:") return false;
    const host = parsed.hostname.toLowerCase();
    if (!host || host === "localhost" || host === "127.0.0.1" || host === "::1" || host.endsWith(".local")) return false;
    if (/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|127\.)/.test(host)) return false;
    return true;
  } catch {
    return false;
  }
}
async function importVapidPrivateKey(publicKeyB64, privateKeyB64) {
  const pubRaw = unb64(publicKeyB64);
  if (pubRaw.length !== 65 || pubRaw[0] !== 4) {
    throw new Error("VAPID_PUBLIC_KEY must be an uncompressed 65-byte P-256 key.");
  }
  const privRaw = unb64(privateKeyB64);
  if (privRaw.length !== 32) {
    throw new Error("VAPID_PRIVATE_KEY must be a 32-byte P-256 private key.");
  }
  const x = b64(pubRaw.slice(1, 33));
  const y = b64(pubRaw.slice(33, 65));
  const d = b64(privRaw);
  return await crypto.subtle.importKey(
    "jwk",
    { kty: "EC", crv: "P-256", x, y, d, ext: true },
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"]
  );
}
async function createVapidJwt(endpointUrl, vapidKey, subject) {
  const aud = new URL(endpointUrl).origin;
  const exp = Math.floor(Date.now() / 1000) + 12 * 3600;
  const header = b64(enc.encode(JSON.stringify({ typ: "JWT", alg: "ES256" })));
  const claims = b64(enc.encode(JSON.stringify({ aud, exp, sub: subject })));
  const input = `${header}.${claims}`;
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, vapidKey, enc.encode(input));
  return `${input}.${b64(sig)}`;
}
async function encryptWebPushPayload(sub, payloadText) {
  const uaPub = unb64(sub.p256dh);
  const authSecret = unb64(sub.auth);
  if (uaPub.length !== 65 || uaPub[0] !== 4) throw new Error("Invalid subscription p256dh key.");
  if (authSecret.length !== 16) throw new Error("Invalid subscription auth secret.");
  const asPair = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const asPub = new Uint8Array(await crypto.subtle.exportKey("raw", asPair.publicKey));
  const uaKey = await crypto.subtle.importKey("raw", uaPub, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const sharedSecret = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: uaKey }, asPair.privateKey, 256));
  const prkKey = await hmacSha256Raw(authSecret, sharedSecret);
  const keyInfo = concatUint8(enc.encode("WebPush: info\0"), uaPub, asPub);
  const ikm = await hkdfExpandSingle(prkKey, keyInfo, 32);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const prk = await hmacSha256Raw(salt, ikm);
  const cek = await hkdfExpandSingle(prk, enc.encode("Content-Encoding: aes128gcm\0"), 16);
  const nonce = await hkdfExpandSingle(prk, enc.encode("Content-Encoding: nonce\0"), 12);
  const aesKey = await crypto.subtle.importKey("raw", cek, { name: "AES-GCM" }, false, ["encrypt"]);
  const plaintext = concatUint8(enc.encode(payloadText), new Uint8Array([2]));
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, tagLength: 128 }, aesKey, plaintext));
  const header = new Uint8Array(21 + asPub.length);
  header.set(salt, 0);
  new DataView(header.buffer).setUint32(16, 4096, false);
  header[20] = asPub.length;
  header.set(asPub, 21);
  return concatUint8(header, ciphertext);
}
async function notifyAdminsPush(env, payloadObj) {
  const cfg = getVapidConfig(env);
  if (!cfg.configured || !env.DB) return { attempted: 0, sent: 0, removed: 0, error: "VAPID secrets not set." };
  await ensurePushTable(env);
  const subs = await safeAll(env, "SELECT * FROM push_subscriptions ORDER BY updated_at DESC LIMIT 25");
  if (!subs.length) return { attempted: 0, sent: 0, removed: 0, error: "No subscribed devices." };
  const vapidKey = await importVapidPrivateKey(cfg.publicKey, cfg.privateKey);
  const payloadText = JSON.stringify(payloadObj || {});
  let sent = 0, removed = 0;
  const details = [];
  await Promise.all(subs.map(async (sub) => {
    try {
      if (!isSafePushEndpoint(sub.endpoint)) throw new Error("Unsafe push endpoint");
      const jwt = await createVapidJwt(sub.endpoint, vapidKey, cfg.subject);
      const bodyBytes = await encryptWebPushPayload(sub, payloadText);
      const res = await fetch(sub.endpoint, {
        method: "POST",
        headers: {
          "authorization": `vapid t=${jwt}, k=${cfg.publicKey}`,
          "content-encoding": "aes128gcm",
          "content-type": "application/octet-stream",
          "ttl": "86400",
          "urgency": "high"
        },
        body: bodyBytes,
        signal: AbortSignal.timeout(6500)
      });
      if (res.status >= 200 && res.status < 300) {
        sent++;
        details.push({ status: res.status, ok: true });
      } else if (res.status === 404 || res.status === 410) {
        removed++;
        await env.DB.prepare("DELETE FROM push_subscriptions WHERE endpoint=?").bind(sub.endpoint).run().catch(() => {});
        details.push({ status: res.status, removed: true });
      } else {
        const errText = await res.text().catch(() => "");
        details.push({ status: res.status, error: errText.slice(0, 120) });
      }
    } catch (e) {
      details.push({ error: String(e).slice(0, 120) });
    }
  }));
  return { attempted: subs.length, sent, removed, details };
}
function queueAdminPush(ctx, env, payloadObj) {
  const work = notifyAdminsPush(env, payloadObj).catch(() => {});
  if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(work);
}
function escapeHtml(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}
function slugify(s) {
  return String(s || "")
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-|-$/g, "");
}

async function getSettings(env) {
  try {
    const r = await env.DB.prepare("SELECT key,value FROM settings").all();
    return Object.fromEntries((r.results || []).map((x) => [x.key, x.value]));
  } catch {
    return {};
  }
}

async function safeAll(env, sql, ...binds) {
  try {
    const stmt = env.DB.prepare(sql);
    const r = binds.length ? await stmt.bind(...binds).all() : await stmt.all();
    return r.results || [];
  } catch {
    return [];
  }
}

function searchablePageText(content) {
  try {
    const blocks = typeof content === "string" ? JSON.parse(content) : content;
    if (!Array.isArray(blocks)) return "";
    return blocks.map((b) => {
      if (!b || typeof b !== "object") return "";
      if (["heading","paragraph","quote"].includes(b.type)) return [b.text, b.text_ne, b.cite, b.cite_ne].filter(Boolean).join(" ");
      if (b.type === "columns") return (b.columns || []).map(c => [c.text, c.text_ne].filter(Boolean).join(" ")).join(" ");
      if (b.type === "cards") return (b.cards || []).map(c => [c.title, c.title_ne, c.text, c.text_ne].filter(Boolean).join(" ")).join(" ");
      if (b.type === "hero") return [b.title, b.title_ne, b.subtitle, b.subtitle_ne].filter(Boolean).join(" ");
      if (b.type === "button") return [b.text, b.text_ne].filter(Boolean).join(" ");
      return "";
    }).join(" ").replace(/<[^>]*>/g," ").replace(/\s+/g," ").trim().slice(0,30000);
  } catch { return ""; }
}
function htmlToSearchText(html) {
  return String(html || "").replace(/<script\b[\s\S]*?<\/script>/gi," ")
    .replace(/<style\b[\s\S]*?<\/style>/gi," ")
    .replace(/<!--([\s\S]*?)-->/g," ")
    .replace(/<\/(p|div|li|h[1-6]|section|article|br|tr)>/gi," ")
    .replace(/<[^>]+>/g," ")
    .replace(/&nbsp;/gi," ").replace(/&amp;/gi,"&")
    .replace(/&lt;/gi,"<").replace(/&gt;/gi,">")
    .replace(/&#39;|&apos;/gi,"'").replace(/&quot;/gi,'"')
    .replace(/\s+/g," ").trim().slice(0,30000);
}
function zipCoverFromHtml(html, slug) {
  const source = String(html || "");
  const og = source.match(/<meta[^>]+(?:property|name)=["'](?:og:image|twitter:image)["'][^>]+content=["']([^"']+)/i)
    || source.match(/<meta[^>]+content=["']([^"']+)["'][^>]+(?:property|name)=["'](?:og:image|twitter:image)/i);
  const img = source.match(/<img[^>]+src=["']([^"']+)/i);
  const value = (og && og[1]) || (img && img[1]) || "";
  if (!value || value.startsWith("data:")) return "";
  if (/^https?:\/\//i.test(value) || value.startsWith("/")) return value;
  return "/_p/" + encodeURIComponent(slug) + "/" + value.split("/").map(encodeURIComponent).join("/");
}
function pageExcerpt(text, query) {
  let source = String(text || "");
  try { const parsed=JSON.parse(source); if(Array.isArray(parsed)) source=searchablePageText(parsed); } catch {}
  const clean = source.replace(/\s+/g," ").trim();
  if (!clean) return "";
  const terms = query.toLowerCase().split(/\s+/).filter(x=>x.length>1);
  let at = -1;
  for (const term of terms) { at = clean.toLowerCase().indexOf(term); if (at >= 0) break; }
  const start = Math.max(0, (at < 0 ? 0 : at) - 100);
  return (start ? "…" : "") + clean.slice(start,start+360) + (start+360<clean.length ? "…" : "");
}

async function ensureQaTable(env) {
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS site_qa_index (id INTEGER PRIMARY KEY AUTOINCREMENT, page_slug TEXT NOT NULL, question TEXT NOT NULL, answer TEXT NOT NULL, keywords TEXT NOT NULL DEFAULT '', title TEXT NOT NULL DEFAULT '', url TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL)"
  ).run();
}

function decodeBasicEntities(s) {
  return String(s || "")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&quot;/gi, '"')
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function extractQaPairsFromPage(page, searchText, rawHtml = "") {
  const pairs = [];
  const seenQ = new Set();
  const slug = String(page.slug || "");
  const titleEn = String(page.title_en || slug).trim();
  const titleNe = String(page.title_ne || "").trim();
  const descEn = String(page.description_en || page.thumbnail_summary_en || "").trim();
  const descNe = String(page.description_ne || page.thumbnail_summary_ne || "").trim();
  const bodyClean = String(searchText || "").replace(/\s+/g, " ").trim();
  const title = titleEn || titleNe || slug;
  const pageUrl = "/" + encodeURIComponent(slug);
  const kwList = [...new Set((title + " " + titleNe + " " + descEn + " " + bodyClean.slice(0, 1200))
    .toLowerCase()
    .split(/[^\p{L}\p{N}]+/u)
    .filter((w) => w.length > 2))].slice(0, 45).join(" ");

  const pushQa = (q, a) => {
    const cleanQ = String(q || "").replace(/\s+/g, " ").trim().slice(0, 220);
    const cleanA = String(a || "").replace(/\s+/g, " ").trim().slice(0, 750);
    if (cleanQ.length < 4 || cleanA.length < 12) return;
    const key = cleanQ.toLowerCase();
    if (seenQ.has(key)) return;
    seenQ.add(key);
    pairs.push({ page_slug: slug, question: cleanQ, answer: cleanA, keywords: kwList, title, url: pageUrl });
  };

  const isLink = String(page.template || "").startsWith("link:");
  const overviewAnsEn = [descEn, bodyClean.slice(0, 380)].filter(Boolean).join(" ").trim();
  if (titleEn && overviewAnsEn) {
    pushQa(isLink ? `What is ${titleEn} app and how does it work?` : `What is ${titleEn}?`, overviewAnsEn);
    if (isLink) {
      pushQa(`Where can I access or open ${titleEn}?`, `${overviewAnsEn} You can open it directly from the ${titleEn} page on this site.`);
    }
  }
  if (titleNe && (descNe || overviewAnsEn)) {
    pushQa(`${titleNe} के हो र यसमा के छ?`, descNe || overviewAnsEn);
  }

  // Extract section-level Q&A from Blocks JSON (EN + NE)
  if (!String(page.template || "").startsWith("zip:") && !isLink) {
    try {
      const blocks = typeof page.content === "string" ? JSON.parse(page.content) : page.content;
      if (Array.isArray(blocks)) {
        const collectLangBlocks = (isNe) => {
          let curHeading = "";
          let curChunks = [];
          const flush = () => {
            if (curHeading && curChunks.length) {
              const qText = /\?$|के|कसरी|किन|कहाँ|कति|को\s|What|How|Why|When|Where|Who/i.test(curHeading)
                ? curHeading
                : `${curHeading} — ${isNe && titleNe ? titleNe : title}`;
              pushQa(qText, curChunks.join(" "));
            }
            curHeading = "";
            curChunks = [];
          };
          for (const b of blocks) {
            if (!b || typeof b !== "object") continue;
            if (b.type === "heading") {
              const hVal = isNe ? String(b.text_ne || "").trim() : String(b.text || "").trim();
              if (hVal) { flush(); curHeading = hVal; }
            } else if (["paragraph", "quote"].includes(b.type)) {
              const tVal = isNe ? String(b.text_ne || "").trim() : String(b.text || "").trim();
              if (tVal) curChunks.push(tVal);
            } else if (b.type === "columns" && Array.isArray(b.columns)) {
              const cVal = b.columns.map((c) => (isNe ? (c.text_ne || "") : (c.text || ""))).filter(Boolean).join(" ").trim();
              if (cVal) curChunks.push(cVal);
            } else if (b.type === "cards" && Array.isArray(b.cards)) {
              for (const c of b.cards) {
                const ct = isNe ? c.title_ne : c.title;
                const cx = isNe ? c.text_ne : c.text;
                if (ct && cx) pushQa(`${ct} (${isNe && titleNe ? titleNe : title})`, cx);
              }
            }
          }
          flush();
        };
        collectLangBlocks(false);
        collectLangBlocks(true);
      }
    } catch {}
  }

  // Extract heading + paragraph pairs from uploaded HTML (ZIP/single HTML)
  if (rawHtml) {
    const cleanHtml = String(rawHtml)
      .replace(/<script\b[\s\S]*?<\/script>/gi, " ")
      .replace(/<style\b[\s\S]*?<\/style>/gi, " ");
    const secRe = /<h([1-4])\b[^>]*>([\s\S]*?)<\/h\1>([\s\S]*?)(?=<h[1-4]\b|<footer\b|<\/body>|$)/gi;
    let match;
    let count = 0;
    while ((match = secRe.exec(cleanHtml)) !== null && count < 12) {
      const h = decodeBasicEntities(match[2]);
      const secBody = decodeBasicEntities(match[3]).slice(0, 520);
      if (h.length >= 3 && secBody.length >= 20) {
        const qText = /\?$|के|कसरी|किन|What|How|Why|Which|When|Where/i.test(h) ? h : `${h} (${title})`;
        pushQa(qText, secBody);
        count++;
      }
    }
  }

  return pairs.slice(0, 16);
}

async function syncPageQa(env, page, searchText = "", rawHtml = "") {
  try {
    await ensureQaTable(env);
    await env.DB.prepare("DELETE FROM site_qa_index WHERE page_slug=?").bind(page.slug).run();
    if (!page.published) return;
    const pairs = extractQaPairsFromPage(page, searchText, rawHtml);
    const now = new Date().toISOString();
    for (const item of pairs) {
      await env.DB.prepare(
        "INSERT INTO site_qa_index(page_slug,question,answer,keywords,title,url,updated_at) VALUES(?,?,?,?,?,?,?)"
      ).bind(item.page_slug, item.question, item.answer, item.keywords, item.title, item.url, now).run();
    }
  } catch {}
}

async function syncSiteProfileQa(env, settings) {
  try {
    await ensureQaTable(env);
    await env.DB.prepare("DELETE FROM site_qa_index WHERE page_slug=?").bind("_site_profile").run();
    const brand = String(settings.brand_name || "Granshi").split("—")[0].trim() || "Granshi";
    const aboutEn = String(settings.about_en || settings.hero_desc_en || "").trim();
    const aboutNe = String(settings.about_ne || settings.hero_desc_ne || "").trim();
    const now = new Date().toISOString();
    const profilePairs = [
      {
        q: `Who is the owner of ${brand} website?`,
        a: `${brand} is the personal website owned and operated by Gopal Prasad Koirala (gopalkoirala.com.np). ${aboutEn}`.trim(),
        kw: `owner gopal prasad koirala ${brand.toLowerCase()} personal website about contact`
      },
      {
        q: `यो वेबसाइट (${brand}) कसको हो र यहाँ के पाइन्छ?`,
        a: `यो वेबसाइट गोपाल प्रसाद कोइराला (Gopal Prasad Koirala) को व्यक्तिगत वेबसाइट हो, जसको ब्रान्ड नाम ${brand} हो। ${aboutNe || aboutEn}`.trim(),
        kw: `gopal prasad koirala गोपाल प्रसाद कोइराला व्यक्तिगत वेबसाइट परिचय ${brand.toLowerCase()}`
      }
    ];
    for (const item of profilePairs) {
      await env.DB.prepare(
        "INSERT INTO site_qa_index(page_slug,question,answer,keywords,title,url,updated_at) VALUES(?,?,?,?,?,?,?)"
      ).bind("_site_profile", item.q, item.a, item.kw, `${brand} — Gopal Prasad Koirala`, "/legal/about", now).run();
    }
  } catch {}
}

async function rebuildAllQa(env) {
  await ensureQaTable(env);
  const settings = await getSettings(env);
  await env.DB.prepare("DELETE FROM site_qa_index").run();
  await syncSiteProfileQa(env, settings);
  const pages = await safeAll(env, "SELECT * FROM pages WHERE published=1 ORDER BY updated_at DESC LIMIT 500");
  let indexedPages = 0;
  for (const pg of pages) {
    let rawHtml = "";
    let text = searchablePageText(pg.content);
    const tmpl = String(pg.template || "");
    if (tmpl.startsWith("zip:") && env.MEDIA) {
      const entry = tmpl.slice(4) || "index.html";
      const obj = await env.MEDIA.get(`pages/${pg.slug}/${entry}`);
      if (obj) {
        rawHtml = await obj.text();
        text = htmlToSearchText(rawHtml);
      }
    } else if (tmpl.startsWith("link:")) {
      text = [pg.description_en, pg.description_ne, pg.thumbnail_summary_en, pg.thumbnail_summary_ne].filter(Boolean).join(" ");
    }
    await syncPageQa(env, pg, text, rawHtml);
    indexedPages++;
  }
  const cnt = await env.DB.prepare("SELECT COUNT(*) AS n FROM site_qa_index").first();
  return { pages: indexedPages, questions: Number(cnt?.n || 0) };
}

async function ensureQaPopulated(env) {
  try {
    await ensureQaTable(env);
    const cnt = await env.DB.prepare("SELECT COUNT(*) AS n FROM site_qa_index").first();
    if (Number(cnt?.n || 0) === 0) {
      await rebuildAllQa(env);
    }
  } catch {}
}

function isDisallowedHost(hostname) {
  const h = String(hostname || "").toLowerCase().replace(/^\[|\]$/g, "");
  if (!h || h === "localhost" || h.endsWith(".local") || h.endsWith(".internal") || h === "::1") return true;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(h)) {
    const [a, b] = h.split(".").map(Number);
    if (a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) return true;
  }
  if (/^(fc|fd|fe80)/i.test(h)) return true;
  return false;
}

function makeLinkThumbnailSvg(title, domain) {
  const cleanTitle = escapeHtml(String(title || domain || "Web App").slice(0, 46));
  const cleanDomain = escapeHtml(String(domain || "gopalkoirala.com.np").slice(0, 42));
  const initial = escapeHtml(String(title || domain || "A").trim().slice(0, 1).toUpperCase());
  return `<svg xmlns="http://www.w3.org/2000/svg" width="800" height="500" viewBox="0 0 800 500">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#0f172a"/>
      <stop offset="100%" stop-color="#1e3a5f"/>
    </linearGradient>
  </defs>
  <rect width="800" height="500" fill="url(#bg)"/>
  <circle cx="700" cy="95" r="140" fill="#d8b46a" fill-opacity="0.10"/>
  <rect x="64" y="64" width="68" height="68" rx="16" fill="#d8b46a"/>
  <text x="98" y="112" text-anchor="middle" font-family="Georgia,serif" font-size="36" font-weight="700" fill="#0f172a">${initial}</text>
  <text x="64" y="218" font-family="system-ui,-apple-system,sans-serif" font-size="22" font-weight="600" fill="#f5e4ba">${cleanDomain}</text>
  <text x="64" y="278" font-family="Georgia,serif" font-size="38" font-weight="700" fill="#ffffff">${cleanTitle}</text>
  <line x1="64" y1="350" x2="736" y2="350" stroke="#ffffff" stroke-opacity="0.18" stroke-width="1"/>
  <text x="64" y="405" font-family="system-ui,sans-serif" font-size="20" fill="#cbd5e1">Interactive App &amp; Curated Resource · Granshi</text>
</svg>`;
}

function stripPrivateSettings(settings) {
  const pub = { ...(settings || {}) };
  delete pub.site_management_links;
  delete pub.security_alert_email;
  return pub;
}

function extractMediaKeyFromUrl(url) {
  let s = String(url || "").trim();
  if (!s) return "";
  if (/^https?:\/\//i.test(s)) {
    try {
      const u = new URL(s);
      if (u.hostname === "gopalkoirala.com.np" || u.hostname === "www.gopalkoirala.com.np") {
        s = u.pathname;
      } else {
        return "";
      }
    } catch { return ""; }
  }
  const clean = s.split("?")[0].split("#")[0];
  let raw = "";
  if (clean.startsWith("/media/")) raw = clean.slice(7);
  else if (clean.startsWith("/_m/")) raw = clean.slice(4);
  else return "";
  if (!raw || raw.startsWith("inbound/")) return "";
  try { return decodeURIComponent(raw); } catch { return raw; }
}

async function deleteR2Prefix(env, prefix) {
  if (!env.MEDIA || !prefix) return 0;
  let removed = 0;
  let cursor;
  try {
    do {
      const batch = await env.MEDIA.list({ prefix, limit: 1000, ...(cursor ? { cursor } : {}) });
      const objs = batch.objects || [];
      for (const obj of objs) {
        if (obj?.key) {
          try { await env.MEDIA.delete(obj.key); removed++; } catch {}
        }
      }
      cursor = batch.truncated ? batch.cursor : undefined;
    } while (cursor);
  } catch {}
  return removed;
}

async function deletePageCascade(env, slug) {
  const seenKeys = new Set();
  let deletedObjects = 0;
  const pageRow = await env.DB.prepare("SELECT thumbnail_image FROM pages WHERE slug=?").bind(slug).first().catch(() => null);
  const mediaRows = await safeAll(env, "SELECT key FROM media WHERE page_slug=?", slug);
  if (env.MEDIA) {
    if (pageRow?.thumbnail_image) {
      const thumbKey = extractMediaKeyFromUrl(pageRow.thumbnail_image);
      if (thumbKey && !seenKeys.has(thumbKey)) {
        seenKeys.add(thumbKey);
        try { await env.MEDIA.delete(thumbKey); deletedObjects++; } catch {}
      }
    }
    for (const row of mediaRows) {
      if (row?.key && !seenKeys.has(row.key)) {
        seenKeys.add(row.key);
        try { await env.MEDIA.delete(row.key); deletedObjects++; } catch {}
      }
    }
    deletedObjects += await deleteR2Prefix(env, `pages/${slug}/`);
    const fallbackThumb = `thumbs/${slug}.svg`;
    if (!seenKeys.has(fallbackThumb)) {
      seenKeys.add(fallbackThumb);
      try { await env.MEDIA.delete(fallbackThumb); deletedObjects++; } catch {}
    }
  }
  await env.DB.prepare("DELETE FROM media WHERE page_slug=?").bind(slug).run().catch(() => {});
  await env.DB.prepare("DELETE FROM comments WHERE page_slug=?").bind(slug).run().catch(() => {});
  await env.DB.prepare("DELETE FROM page_search_index WHERE page_slug=?").bind(slug).run().catch(() => {});
  try { await env.DB.prepare("DELETE FROM site_qa_index WHERE page_slug=?").bind(slug).run(); } catch {}
  await env.DB.prepare("DELETE FROM pages WHERE slug=?").bind(slug).run();
  return deletedObjects;
}

async function allPublic(env) {
  const settings = stripPrivateSettings(await getSettings(env));
  if (!settings.contact_email || settings.contact_email === "hello@gopalkoirala.com.np") {
    settings.contact_email = "info@gopalkoirala.com.np";
  }
  let pages = await safeAll(
    env,
    `SELECT p.slug,p.title_en,p.title_ne,p.description_en,p.description_ne,p.thumbnail_image,p.thumbnail_title_en,p.thumbnail_title_ne,p.thumbnail_summary_en,p.thumbnail_summary_ne,p.thumbnail_alt,p.thumbnail_focal_x,p.thumbnail_focal_y,p.updated_at,p.department_id,p.is_popular,CASE WHEN (p.thumbnail_summary_en='' OR p.thumbnail_summary_en IS NULL) AND (p.description_en='' OR p.description_en IS NULL) THEN p.content ELSE '' END AS content,d.name_en AS dept_en,d.name_ne AS dept_ne,d.slug AS dept_slug FROM pages p LEFT JOIN departments d ON d.id=p.department_id WHERE p.published=1 ORDER BY p.updated_at DESC LIMIT 300`
  );
  if (!pages.length) {
    pages = await safeAll(
      env,
      `SELECT slug,title_en,title_ne,description_en,description_ne,updated_at FROM pages WHERE published=1 ORDER BY updated_at DESC LIMIT 100`
    );
  }
  pages = pages.map((pg) => {
    if (!pg.thumbnail_summary_en && !pg.description_en && pg.content) pg.thumbnail_summary_en = pageExcerpt(searchablePageText(pg.content), "");
    if (!pg.thumbnail_summary_ne && !pg.description_ne) pg.thumbnail_summary_ne = pg.thumbnail_summary_en || "";
    delete pg.content;
    return pg;
  });
  let depts = await safeAll(
    env,
    "SELECT id,name_en,name_ne,description_en,description_ne,url,icon,image,slug,sort_order FROM departments WHERE visible=1 ORDER BY sort_order"
  );
  if (!depts.length) {
    depts = await safeAll(
      env,
      "SELECT id,name_en,name_ne,description_en,description_ne,url,icon,image,sort_order FROM departments WHERE visible=1 ORDER BY sort_order"
    );
  }
  const menus = await safeAll(
    env,
    "SELECT id,label_en,label_ne,url,parent_id,sort_order FROM menus WHERE visible=1 ORDER BY sort_order"
  );
  const latest = pages.slice(0, 8);
  const popular = pages.filter((p) => p.is_popular == 1).slice(0, 8);
  return { settings, pages, departments: depts, menus, latest, popular };
}

async function publicHome(env) {
  const settings = stripPrivateSettings(await getSettings(env));
  if (!settings.contact_email || settings.contact_email === "hello@gopalkoirala.com.np") {
    settings.contact_email = "info@gopalkoirala.com.np";
  }
  const pageCols = "p.slug,p.title_en,p.title_ne,p.description_en,p.description_ne,p.thumbnail_image,p.thumbnail_title_en,p.thumbnail_title_ne,p.thumbnail_summary_en,p.thumbnail_summary_ne,p.thumbnail_alt,p.thumbnail_focal_x,p.thumbnail_focal_y,p.updated_at,p.department_id,p.is_popular,d.name_en AS dept_en,d.name_ne AS dept_ne,d.slug AS dept_slug";
  let pages = await safeAll(
    env,
    `SELECT ${pageCols} FROM pages p LEFT JOIN departments d ON d.id=p.department_id WHERE p.published=1 ORDER BY p.updated_at DESC LIMIT 24`
  );
  if (!pages.length) {
    pages = await safeAll(
      env,
      `SELECT slug,title_en,title_ne,description_en,description_ne,updated_at FROM pages WHERE published=1 ORDER BY updated_at DESC LIMIT 24`
    );
  }
  const popular = await safeAll(
    env,
    `SELECT ${pageCols} FROM pages p LEFT JOIN departments d ON d.id=p.department_id WHERE p.published=1 AND p.is_popular=1 ORDER BY p.updated_at DESC LIMIT 4`
  );
  const countRow = await env.DB.prepare("SELECT COUNT(*) AS n FROM pages WHERE published=1").first().catch(() => ({ n: pages.length }));
  const total = Number(countRow?.n || pages.length);
  const deptCountsRows = await safeAll(
    env,
    "SELECT department_id, COUNT(*) AS n FROM pages WHERE published=1 GROUP BY department_id"
  );
  const deptCounts = {};
  for (const r of deptCountsRows) {
    if (r.department_id != null) deptCounts[String(r.department_id)] = Number(r.n || 0);
  }
  let depts = await safeAll(
    env,
    "SELECT id,name_en,name_ne,icon,slug,sort_order FROM departments WHERE visible=1 ORDER BY sort_order"
  );
  if (!depts.length) {
    depts = await safeAll(
      env,
      "SELECT id,name_en,name_ne,sort_order FROM departments WHERE visible=1 ORDER BY sort_order"
    );
  }
  depts = depts.map((d) => ({ ...d, count: deptCounts[String(d.id)] || 0 }));
  const menus = await safeAll(
    env,
    "SELECT id,label_en,label_ne,url,parent_id,sort_order FROM menus WHERE visible=1 ORDER BY sort_order"
  );
  const siteApp = await getSiteHubConfig(env);
  const site_notice = buildSiteNoticeData(siteApp);
  const site_maintenance = siteApp && Number(siteApp.maintenance_mode) === 1
    ? {
        active: true,
        message_en: siteApp.maintenance_msg_en || "",
        message_ne: siteApp.maintenance_msg_ne || "",
      }
    : { active: false, message_en: "", message_ne: "" };
  const hero_slides = await publicHeroSlides(env);
  return { settings, pages, departments: depts, menus, popular, total, hasMore: pages.length < total, site_notice, site_maintenance, hero_slides };
}

async function publicHeroSlides(env) {
  await ensureHubTables(env);
  const rows = await safeAll(
    env,
    "SELECT * FROM hero_slides WHERE enabled=1 ORDER BY COALESCE(sort_order,0) ASC, id ASC LIMIT 20"
  );
  if (!rows.length) return [];
  const pubPages = await safeAll(
    env,
    "SELECT slug, title_en, title_ne, description_en, description_ne, thumbnail_image, thumbnail_title_en, thumbnail_title_ne, thumbnail_summary_en, thumbnail_summary_ne FROM pages WHERE published=1"
  );
  const pageBySlug = new Map(pubPages.map((pg) => [String(pg.slug || "").toLowerCase(), pg]));
  const out = [];
  for (const s of rows) {
    const stype = s.slide_type === "page" ? "page" : (s.slide_type === "html" ? "html" : "broadcast");
    const rawSlug = String(s.page_slug || "").trim().replace(/^\/+|\/+$/g, "");
    const linked = rawSlug ? pageBySlug.get(rawSlug.toLowerCase()) : null;
    if (stype === "page" && !linked) {
      // Auto-skip unpublished/deleted pinned pages so GSC never sees a 404 link on /.
      continue;
    }
    const targetUrl = stype === "page"
      ? "/" + encodeURIComponent(linked.slug)
      : sanitizePublicAppConfigUrl(s.target_url || "");
    const imageUrl = sanitizePublicAppConfigUrl(s.image_url || linked?.thumbnail_image || "");
    const customHtml = stype === "html" || s.custom_html ? sanitizeBannerHtml(s.custom_html || "") : "";
    out.push({
      id: s.id,
      slide_type: stype,
      page_slug: linked?.slug || "",
      title_en: String(s.title_en || linked?.thumbnail_title_en || linked?.title_en || "").trim(),
      title_ne: String(s.title_ne || linked?.thumbnail_title_ne || linked?.title_ne || "").trim(),
      subtitle_en: String(s.subtitle_en || linked?.thumbnail_summary_en || linked?.description_en || "").trim(),
      subtitle_ne: String(s.subtitle_ne || linked?.thumbnail_summary_ne || linked?.description_ne || "").trim(),
      image_url: imageUrl,
      custom_html: customHtml,
      target_url: targetUrl,
      cta_en: String(s.cta_en || (stype === "page" ? "Open Tool →" : "")).trim(),
      cta_ne: String(s.cta_ne || (stype === "page" ? "खोल्नुहोस् →" : "")).trim(),
      theme: String(s.theme || "navy").trim() || "navy",
      duration_sec: Math.max(3, Math.min(20, Number(s.duration_sec || 6))),
    });
  }
  return out;
}

function renderBlocks(content, lang = "en") {
  let blocks = [];
  try {
    blocks = typeof content === "string" ? JSON.parse(content) : content || [];
  } catch {
    blocks = [];
  }
  const pick = (enVal, neVal) =>
    lang === "ne" ? (neVal || enVal || "") : (enVal || neVal || "");
  const langUrl = (raw) => {
    const u = String(raw || "").trim();
    if (!u || lang !== "ne") return u;
    if (u.startsWith("/") && !u.startsWith("//") && !u.includes("?")) {
      const hashIdx = u.indexOf("#");
      if (hashIdx >= 0) return u.slice(0, hashIdx) + "?lang=ne" + u.slice(hashIdx);
      return u + "?lang=ne";
    }
    return u;
  };
  return blocks
    .map((b) => {
      const t = b.type;
      if (t === "heading") {
        const level = Math.min(Math.max(Number(b.level) || 2, 1), 4);
        const txt = pick(b.text, b.text_ne);
        return txt ? `<h${level} class="blk-h">${escapeHtml(txt)}</h${level}>` : "";
      }
      if (t === "paragraph") {
        const txt = pick(b.text, b.text_ne);
        return txt ? `<p class="blk-p">${escapeHtml(txt).replace( /\n/g, "<br>" )}</p>` : "";
      }
      if (t === "image" && b.url) {
        const alt = pick(b.alt, b.alt_ne);
        const cap = pick(b.caption, b.caption_ne);
        return `<figure class="blk-img"><img src="${escapeHtml( b.url )}" alt="${escapeHtml(alt)}" loading="lazy">${ cap ? `<figcaption>${escapeHtml(cap)}</figcaption>` : "" }</figure>`;
      }
      if (t === "button" && b.url) {
        const txt = pick(b.text, b.text_ne) || (lang === "ne" ? "थप हेर्नुहोस्" : "Learn more");
        return `<p class="blk-btn"><a class="btn" href="${escapeHtml(langUrl(b.url))}">${escapeHtml(txt)}</a></p>`;
      }
      if (t === "html") return `<div class="blk-html">${pick(b.html, b.html_ne)}</div>`;
      if (t === "spacer")
        return `<div style="height:${Number(b.height) || 32}px"></div>`;
      if (t === "divider") return `<hr class="blk-hr">`;
      if (t === "quote") {
        const txt = pick(b.text, b.text_ne);
        const cite = pick(b.cite, b.cite_ne);
        return txt ? `<blockquote class="blk-quote"><p>${escapeHtml(txt)}</p>${ cite ? `<cite>${escapeHtml(cite)}</cite>` : "" }</blockquote>` : "";
      }
      if (t === "columns") {
        const cols = Array.isArray(b.columns) ? b.columns : [];
        return `<div class="blk-cols" style="--cols:${cols.length || 2}">${cols .map( (c) => `<div class="blk-col">${escapeHtml(pick(c.text, c.text_ne)).replace( /\n/g, "<br>" )}</div>` ) .join("")}</div>`;
      }
      if (t === "cards") {
        const cards = Array.isArray(b.cards) ? b.cards : [];
        return `<div class="blk-cards">${cards .map( (c) => `<article class="blk-card">${ c.icon ? `<div class="ico">${escapeHtml(c.icon)}</div>` : "" }<h3>${escapeHtml(pick(c.title, c.title_ne))}</h3><p>${escapeHtml(pick(c.text, c.text_ne))}</p>${ c.url ? `<a href="${escapeHtml(langUrl(c.url))}">${escapeHtml(pick(c.linktext, c.linktext_ne) || "→")}</a>` : "" }</article>` ) .join("")}</div>`;
      }
      if (t === "hero")
        return `<section class="blk-hero" style="background-image:url('${escapeHtml( b.image || "" )}')"><div class="blk-hero-inner"><h1>${escapeHtml(pick(b.title, b.title_ne))}</h1><p>${escapeHtml(pick(b.subtitle, b.subtitle_ne))}</p>${ b.button_url ? `<a class="btn" href="${escapeHtml(langUrl(b.button_url))}">${escapeHtml(pick(b.button_text, b.button_text_ne) || (lang === "ne" ? "खोल्नुहोस्" : "Explore"))}</a>` : "" }</div></section>`;
      if (t === "video" && b.url) {
        const src = escapeHtml(b.url);
        if (
          src.includes("youtube") ||
          src.includes("youtu.be") ||
          src.includes("vimeo")
        )
          return `<div class="blk-video"><iframe src="${src}" frameborder="0" allowfullscreen loading="lazy"></iframe></div>`;
        return `<div class="blk-video"><video src="${src}" controls playsinline></video></div>`;
      }
      return "";
    })
    .join("\n");
}

const CANONICAL_PROD_ORIGIN = "https://gopalkoirala.com.np";

// Verified legacy slug redirects observed in live uploaded ZIP tool language-switchers and old nav aliases.
// Each target is verified against published D1 records before redirecting (never blind 301s).
const LEGACY_SLUG_REDIRECTS = {
  "explore": "/",
  "snake-ladder": "/games/?game=snake_ladder",
  "nepal-udharo-daily-cashbook": "/shop-borrowing-account-and-daily-account-book",
  "nepal-bmi-health-guide": "/health-bmi-ideal-weight-and-daily-water-calorie-guide",
  "mobile-phone-hardware-tester": "/mobile-first-advanced-hardware-and-sensor-testing-studio",
  "nepali-invitation-card-maker": "/nepali-invitation-and-greeting-card-maker",
  "image-kb-resizer-pdf-studio": "/photo-compressed-and-pdf-creation-studio",
  "wifi-qr-poster-password-studio": "/wi-fi-qr-poster-and-secure-password-studio",
  "nepal-house-construction-estimator": "/nepal-house-construction-cost-and-materials-estimate-studio",
  "nepal-vat-invoice-studio": "/vat-bill-studio",
  "emi-interest-calculator-nepal": "/emi-interest-calculator",
  "nepali-date-converter-bs-ad": "/nepali-date-converter",
};

const LEGACY_DEPT_REDIRECTS = {
  "smart-tools": "tools",
  "games-entertainment": "games",
  "g-apps": "gapps",
};

const _seoRedirectReadyDbs = new WeakSet();

function appendLangNe(target, cleanQs) {
  const t = String(target || "/");
  if (!cleanQs) return t;
  if (t.includes("?")) {
    if (/[?&]lang=ne(?:&|$)/.test(t)) return t;
    return `${t}&lang=ne`;
  }
  return `${t}${cleanQs}`;
}

function normalizeRedirectKey(rawPath) {
  let p = String(rawPath || "").trim();
  if (!p) return "";
  p = p.split("#")[0].split("?")[0];
  if (!p.startsWith("/")) p = "/" + p;
  if (p.length > 1) p = p.replace(/\/+$/, "");
  return p.toLowerCase();
}

function normalizeRedirectTarget(rawTarget) {
  let t = String(rawTarget || "").trim();
  if (!t) return "";
  t = t.split("#")[0];
  if (!t.startsWith("/")) t = "/" + t;
  const qIdx = t.indexOf("?");
  let pathPart = qIdx >= 0 ? t.slice(0, qIdx) : t;
  const queryPart = qIdx >= 0 ? t.slice(qIdx) : "";
  if (pathPart === "/games" || pathPart === "/games/") {
    pathPart = "/games/";
  } else if (pathPart.length > 1) {
    pathPart = pathPart.replace(/\/+$/, "");
  }
  return pathPart + queryPart;
}

async function ensureSeoRedirectTable(env) {
  if (!env?.DB) return false;
  if (_seoRedirectReadyDbs.has(env.DB)) return true;
  try {
    await env.DB.prepare(
      "CREATE TABLE IF NOT EXISTS url_redirects (old_path TEXT PRIMARY KEY, new_path TEXT NOT NULL, reason TEXT DEFAULT 'auto', created_at TEXT NOT NULL, updated_at TEXT NOT NULL)"
    ).run();
    _seoRedirectReadyDbs.add(env.DB);
    return true;
  } catch {
    return false;
  }
}

async function recordAutoRedirect(env, oldPath, newPath, reason = "auto") {
  const fromKey = normalizeRedirectKey(oldPath);
  const toTarget = normalizeRedirectTarget(newPath);
  const toKey = normalizeRedirectKey(toTarget);
  if (!fromKey || !toTarget || fromKey === "/") return;
  // Ignore pure self-loops (same path with no meaningful query difference).
  if (fromKey === toKey && !toTarget.includes("?")) return;
  if (!(await ensureSeoRedirectTable(env))) return;
  const now = new Date().toISOString();
  try {
    await env.DB.prepare(
      `INSERT INTO url_redirects(old_path, new_path, reason, created_at, updated_at)
       VALUES(?,?,?,?,?)
       ON CONFLICT(old_path) DO UPDATE SET new_path=excluded.new_path, reason=excluded.reason, updated_at=excluded.updated_at`
    ).bind(fromKey, toTarget, String(reason || "auto"), now, now).run();
    // Flatten any existing chains pointing to oldPath so every redirect resolves in 1 hop.
    await env.DB.prepare(
      "UPDATE url_redirects SET new_path=?, updated_at=? WHERE LOWER(new_path)=? AND old_path<>?"
    ).bind(toTarget, now, fromKey, toKey).run();
    await env.DB.prepare(
      "DELETE FROM url_redirects WHERE old_path=LOWER(new_path)"
    ).run();
  } catch {}
}

async function clearAutoRedirect(env, path) {
  const key = normalizeRedirectKey(path);
  if (!key) return;
  if (!(await ensureSeoRedirectTable(env))) return;
  try {
    await env.DB.prepare("DELETE FROM url_redirects WHERE old_path=?").bind(key).run();
  } catch {}
}

async function purgeAutoRedirectsTo(env, targetPath) {
  const key = normalizeRedirectKey(targetPath);
  if (!key || key === "/") return;
  if (!(await ensureSeoRedirectTable(env))) return;
  try {
    await env.DB.prepare(
      "DELETE FROM url_redirects WHERE LOWER(new_path)=? OR LOWER(new_path) LIKE ?"
    ).bind(key, `${key}?%`).run();
  } catch {}
}

async function resolveVerifiedAutoRedirect(env, rawPath) {
  const key = normalizeRedirectKey(rawPath);
  if (!key || key === "/") return null;
  if (!(await ensureSeoRedirectTable(env))) return null;
  try {
    const row = await env.DB.prepare(
      "SELECT new_path FROM url_redirects WHERE old_path=? LIMIT 1"
    ).bind(key).first();
    const target = row?.new_path ? normalizeRedirectTarget(row.new_path) : "";
    if (!target) return null;
    if (normalizeRedirectKey(target) === key && !target.includes("?")) return null;
    if (target === "/" || target === "/games/" || target.startsWith("/games/")) return target;
    const tPath = target.split("?")[0];
    const tSegs = tPath.replace(/^\/+|\/+$/g, "").split("/").filter(Boolean);
    if (tSegs.length === 1) {
      let tSlug = tSegs[0];
      try { tSlug = decodeURIComponent(tSlug); } catch {}
      const livePage = await env.DB.prepare(
        "SELECT slug FROM pages WHERE LOWER(slug)=LOWER(?) AND published=1 LIMIT 1"
      ).bind(tSlug).first().catch(() => null);
      if (livePage?.slug) return `/${encodeURIComponent(livePage.slug)}`;
      const liveDept = await findVisibleDepartment(env, tSlug).catch(() => null);
      if (liveDept) {
        if (String(liveDept.slug || "").toLowerCase() === "games") return "/games/";
        return `/${encodeURIComponent(liveDept.slug || liveDept.id)}`;
      }
      return null;
    }
    return target;
  } catch {
    return null;
  }
}

function seoOrigin(u) {
  try {
    const host = String(u?.hostname || "").toLowerCase();
    if (host === "gopalkoirala.com.np" || host === "www.gopalkoirala.com.np") {
      return CANONICAL_PROD_ORIGIN;
    }
    return u?.origin || CANONICAL_PROD_ORIGIN;
  } catch {
    return CANONICAL_PROD_ORIGIN;
  }
}

function normalizeSeoPathname(pathname) {
  const raw = String(pathname || "/").trim();
  if (!raw || raw === "/") return "/";
  const clean = raw.startsWith("/") ? raw : "/" + raw;
  return clean.replace(/\/+$/, "") || "/";
}

function buildSeoHeadTags({ origin, pathname = "/", lang = "en", hasNepaliVariant = true, title = "", desc = "", image = "", noindex = false } = {}) {
  if (noindex) {
    return `<meta name="robots" content="noindex, follow">`;
  }
  const baseOrigin = origin || CANONICAL_PROD_ORIGIN;
  const cleanPath = normalizeSeoPathname(pathname);
  const enUrl = baseOrigin + cleanPath;
  const neUrl = baseOrigin + cleanPath + "?lang=ne";
  const selfUrl = lang === "ne" && hasNepaliVariant ? neUrl : enUrl;
  const tags = [
    `<link rel="canonical" href="${escapeHtml(selfUrl)}">`,
  ];
  if (hasNepaliVariant) {
    tags.push(`<link rel="alternate" hreflang="en" href="${escapeHtml(enUrl)}">`);
    tags.push(`<link rel="alternate" hreflang="ne" href="${escapeHtml(neUrl)}">`);
    tags.push(`<link rel="alternate" hreflang="x-default" href="${escapeHtml(enUrl)}">`);
  }
  tags.push(`<meta property="og:type" content="website">`);
  tags.push(`<meta property="og:url" content="${escapeHtml(selfUrl)}">`);
  if (title) tags.push(`<meta property="og:title" content="${escapeHtml(title)}">`);
  if (desc) tags.push(`<meta property="og:description" content="${escapeHtml(desc)}">`);
  if (image && /^https?:\/\//i.test(image)) {
    tags.push(`<meta property="og:image" content="${escapeHtml(image)}">`);
  } else if (image && image.startsWith("/") && !image.startsWith("//")) {
    tags.push(`<meta property="og:image" content="${escapeHtml(baseOrigin + image)}">`);
  }
  tags.push(`<meta name="twitter:card" content="${image ? "summary_large_image" : "summary"}">`);
  if (title) tags.push(`<meta name="twitter:title" content="${escapeHtml(title)}">`);
  if (desc) tags.push(`<meta name="twitter:description" content="${escapeHtml(desc)}">`);
  return tags.join("");
}

function injectSeoHead(html, tags) {
  let out = String(html || "");
  out = out.replace(/<link\b[^>]*rel=["']canonical["'][^>]*>\s*/gi, "");
  out = out.replace(/<link\b[^>]*hreflang=["'][^"']*["'][^>]*>\s*/gi, "");
  out = out.replace(/<meta\b[^>]*property=["']og:url["'][^>]*>\s*/gi, "");
  out = out.replace(/<meta\b[^>]*property=["']og:type["'][^>]*>\s*/gi, "");
  out = out.replace(/<meta\b[^>]*property=["']og:title["'][^>]*>\s*/gi, "");
  out = out.replace(/<meta\b[^>]*property=["']og:description["'][^>]*>\s*/gi, "");
  out = out.replace(/<meta\b[^>]*name=["']twitter:card["'][^>]*>\s*/gi, "");
  out = out.replace(/<meta\b[^>]*name=["']twitter:title["'][^>]*>\s*/gi, "");
  out = out.replace(/<meta\b[^>]*name=["']twitter:description["'][^>]*>\s*/gi, "");
  if (/<\/head>/i.test(out)) {
    return out.replace(/<\/head>/i, () => tags + "\n</head>");
  }
  if (/<head[^>]*>/i.test(out)) {
    return out.replace(/<head[^>]*>/i, (m) => m + "\n" + tags);
  }
  return tags + "\n" + out;
}

function sanitizeZipToolInternalLinks(html, currentSlug) {
  const rawSlug = String(currentSlug || "");
  const safeSlug = encodeURIComponent(rawSlug);
  const pageBase = safeSlug ? `/${safeSlug}` : "/";
  let out = String(html || "");
  // Rewrite hardcoded ZIP language-switcher anchors (swEn / swNe) to the real current slug with clean EN URL.
  if (safeSlug) {
    out = out.replace(
      /(<a\b[^>]*\bid=["']swEn["'][^>]*\bhref=["'])[^"']*?(["'])/gi,
      `$1/${safeSlug}$2`
    );
    out = out.replace(
      /(<a\b[^>]*\bhref=["'])[^"']*?(["'][^>]*\bid=["']swEn["'])/gi,
      `$1/${safeSlug}$2`
    );
    out = out.replace(
      /(<a\b[^>]*\bid=["']swNe["'][^>]*\bhref=["'])[^"']*?(["'])/gi,
      `$1/${safeSlug}?lang=ne$2`
    );
    out = out.replace(
      /(<a\b[^>]*\bhref=["'])[^"']*?(["'][^>]*\bid=["']swNe["'])/gi,
      `$1/${safeSlug}?lang=ne$2`
    );
    // Because ZIP pages inject <base href="/_p/{slug}/">, relative/empty/hash/index.html hrefs resolve into /_p/{slug}/.
    // Rewrite them to the real canonical page URL so Googlebot and users never hit /_p/ redirects, duplicates, or 404s.
    out = out.replace(
      /(<a\b[^>]*\bhref=["'])(?:\.\/)?(?:index\.html)?(["'])/gi,
      `$1${pageBase}$2`
    );
    out = out.replace(
      /(<a\b[^>]*\bhref=["'])(?:\.\/)?(?:index\.html)?\?lang=en(["'])/gi,
      `$1${pageBase}$2`
    );
    out = out.replace(
      /(<a\b[^>]*\bhref=["'])(?:\.\/)?(?:index\.html)?\?lang=ne(["'])/gi,
      `$1${pageBase}?lang=ne$2`
    );
    out = out.replace(
      /(<a\b[^>]*\bhref=["'])#([^"']+)(["'])/gi,
      `$1${pageBase}#$2$3`
    );
  }
  // Remove redundant ?lang=en from internal JS onclick redirects (location.pathname+'?lang=en' -> location.pathname)
  out = out.replace(/location\.pathname\s*\+\s*['"]\?lang=en['"]/gi, "location.pathname");
  // Strip redundant ?lang=en on same-origin root-relative href="/...?lang=en" links (preserve any other query params)
  out = out.replace(/(\bhref=["'])(\/[^"'#]*)\?lang=en(&|(?=["'#]))/gi, (_m, pre, path, tail) => {
    return tail === "&" ? `${pre}${path}?` : `${pre}${path}`;
  });
  out = out.replace(/(\bhref=["']\/[^"'#]*\?[^"'#]*?)&amp;lang=en(?=&|["'#])/gi, "$1");
  out = out.replace(/(\bhref=["']\/[^"'#]*\?[^"'#]*?)&lang=en(?=&|["'#])/gi, "$1");
  // Rewrite legacy /dept/<slug> links inside uploaded tools directly to clean /<slug> (avoid 301 hops)
  out = out.replace(/(\bhref=["'])\/dept\/([^"'?#]+)(\?lang=ne)?(["'#])/gi, (_m, pre, dSlug, qs, tail) => {
    const low = String(dSlug || "").replace(/\/+$/, "").toLowerCase();
    const mapped = LEGACY_DEPT_REDIRECTS[low] || low;
    const base = mapped === "games" ? "/games/" : `/${encodeURIComponent(mapped)}`;
    return `${pre}${appendLangNe(base, qs || "")}${tail}`;
  });
  // Rewrite verified legacy page slug hrefs (e.g. class="g-lang" links inside ZIP tools) directly to canonical target
  out = out.replace(/(\bhref=["'])\/([a-z0-9-]+)(\?lang=ne)?(["'#])/gi, (m, pre, slugPart, qs, tail) => {
    const mapped = LEGACY_SLUG_REDIRECTS[String(slugPart || "").toLowerCase()];
    if (!mapped) return m;
    return `${pre}${appendLangNe(mapped, qs || "")}${tail}`;
  });
  // Neutralize JS string-literal false positives that Googlebot crawls as 404 URLs (e.g. O+'/td'+C, '/kg', PDF '/Height')
  // and rewrite legacy slug strings inside inline <script> blocks (e.g. toolUrl:'/nepal-vat-invoice-studio').
  out = neutralizeScriptFalsePositiveUrls(out);
  return out;
}

const SCRIPT_FALSE_POS_TOKENS = new Set([
  "a", "b", "i", "u", "p", "s", "em", "br", "hr", "tr", "td", "th",
  "h1", "h2", "h3", "h4", "h5", "h6", "ul", "ol", "li", "div", "span",
  "body", "head", "html", "style", "table", "thead", "tbody", "tfoot",
  "title", "script", "section", "article", "header", "footer", "main",
  "nav", "form", "label", "button", "select", "option", "textarea",
  "strong", "small", "code", "pre", "svg", "path",
  "kg", "pc", "pcs", "bag", "bags", "cft", "sqft", "sqm", "unit", "ltr", "litre",
]);

const SCRIPT_PDF_DICT_RE = /(^|[\s<\[(])\/(BitsPerComponent|Catalog|ColorSpace|Contents|Count|DCTDecode|DeviceRGB|Filter|Height|Im\d*|Image|Kids|Length|MediaBox|Page|Pages|Parent|Resources|Root|Size|Subtype|Type|Width|XObject)(?=$|[\s/\[\]<>()'"])/g;

function transformInlineJsStringLiterals(code, isPdfScript) {
  let res = "";
  let i = 0;
  const n = code.length;
  while (i < n) {
    const ch = code[i];
    // Skip single-line comments untouched
    if (ch === "/" && code[i + 1] === "/") {
      const end = code.indexOf("\n", i + 2);
      if (end === -1) { res += code.slice(i); break; }
      res += code.slice(i, end + 1);
      i = end + 1;
      continue;
    }
    // Skip multi-line comments untouched
    if (ch === "/" && code[i + 1] === "*") {
      const end = code.indexOf("*/", i + 2);
      if (end === -1) { res += code.slice(i); break; }
      res += code.slice(i, end + 2);
      i = end + 2;
      continue;
    }
    // Transform single- or double-quoted string literals safely
    if (ch === "'" || ch === '"') {
      const q = ch;
      let j = i + 1;
      while (j < n) {
        if (code[j] === "\\") { j += 2; continue; }
        if (code[j] === q) break;
        if (code[j] === "\n" || code[j] === "\r") break; // guard against unterminated quote in regex
        j++;
      }
      if (j < n && code[j] === q) {
        const inner = code.slice(i + 1, j);
        let nextInner = inner;
        if (/^\/[a-z][a-z0-9]{0,11}$/i.test(inner) && SCRIPT_FALSE_POS_TOKENS.has(inner.slice(1).toLowerCase())) {
          nextInner = "\\x2f" + inner.slice(1);
        } else if (/^\/[a-z0-9-]+$/i.test(inner) && LEGACY_SLUG_REDIRECTS[inner.slice(1).toLowerCase()]) {
          nextInner = LEGACY_SLUG_REDIRECTS[inner.slice(1).toLowerCase()];
        } else if (isPdfScript && inner.includes("/")) {
          nextInner = inner.replace(SCRIPT_PDF_DICT_RE, "$1\\x2f$2");
        }
        res += q + nextInner + q;
        i = j + 1;
        continue;
      }
    }
    res += ch;
    i++;
  }
  return res;
}

function neutralizeScriptFalsePositiveUrls(html) {
  return String(html || "").replace(
    /(<script\b([^>]*)>)([\s\S]*?)(<\/script>)/gi,
    (full, openTag, attrs, body, closeTag) => {
      if (/\bsrc\s*=/i.test(attrs)) return full;
      if (/\btype\s*=\s*["']application\/(?:ld\+)?json["']/i.test(attrs)) return full;
      if (!body || !body.includes("/")) return full;
      const isPdfScript = /\/(?:Type|MediaBox|XObject|Catalog|DCTDecode|BitsPerComponent)\b/.test(body);
      return openTag + transformInlineJsStringLiterals(body, isPdfScript) + closeTag;
    }
  );
}

function pageHasNepaliContent(page) {
  if (!page) return false;
  const titleEn = String(page.title_en || "").trim();
  const titleNe = String(page.title_ne || "").trim();
  const descNe = String(page.description_ne || "").trim();
  const content = String(page.content || "");
  if (titleNe && titleNe !== titleEn) return true;
  if (descNe) return true;
  if (/"(?:text_ne|title_ne|html_ne|subtitle_ne|caption_ne)"\s*:\s*"[^"]+/.test(content)) return true;
  return false;
}

function granshiHeader(lang = "en", settings = {}, pathname = "", hasNepaliVariant = true) {
  const shortBrand = String(settings.brand_name || "Granshi").split("—")[0].trim() || "Granshi";
  const initial = shortBrand.slice(0, 1).toUpperCase();
  const homeUrl = lang === "ne" ? "/?lang=ne" : "/";
  const cleanPath = normalizeSeoPathname(pathname || "/");
  const switchHref = lang === "en" ? cleanPath + "?lang=ne" : cleanPath;
  const switchRel = lang === "en" && !hasNepaliVariant ? ' rel="nofollow"' : "";
  return '<header id="granshi-site-header"><div class="granshi-header-inner"><a class="granshi-header-logo" href="' + homeUrl + '" aria-label="' + escapeHtml(shortBrand) + ' Home"><span class="granshi-header-mark" aria-hidden="true">' + escapeHtml(initial) + '</span><span class="granshi-header-wordmark">' + escapeHtml(shortBrand) + '</span></a><nav class="granshi-header-actions" aria-label="Website controls"><a class="granshi-header-home" href="' + homeUrl + '">' + (lang === "en" ? "← Home" : "← गृहपृष्ठ") + '</a><a class="granshi-header-language" href="' + escapeHtml(switchHref) + '"' + switchRel + '>' + (lang === "en" ? "नेपाली" : "English") + '</a></nav></div></header>';
}

const GRANSHI_HEADER_CSS = `
  #granshi-site-header{position:sticky;top:0;z-index:10000;width:100%;margin:0;background:rgba(250,249,246,.94);backdrop-filter:blur(12px);-webkit-backdrop-filter:blur(12px);color:#111827;border-bottom:1px solid #e5e7eb;font-family:"Plus Jakarta Sans","Noto Sans Devanagari",system-ui,-apple-system,sans-serif}
  #granshi-site-header *{box-sizing:border-box}
  #granshi-site-header .granshi-header-inner{width:min(1100px,92%);min-height:66px;margin:0 auto;display:flex;align-items:center;justify-content:space-between;gap:16px}
  #granshi-site-header .granshi-header-logo{display:inline-flex;align-items:center;gap:10px;min-width:0;text-decoration:none;color:#111827}
  #granshi-site-header .granshi-header-mark{width:30px;height:30px;border-radius:8px;background:var(--navy,#0f172a);color:#f5e4ba;display:grid;place-items:center;font-family:"Fraunces",Georgia,serif;font-weight:700;font-size:16px;flex-shrink:0}
  #granshi-site-header .granshi-header-wordmark{font-family:"Fraunces","Noto Sans Devanagari",Georgia,serif;font-weight:700;font-size:18px;letter-spacing:-0.02em;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:46vw}
  #granshi-site-header .granshi-header-actions{display:flex;align-items:center;justify-content:flex-end;gap:8px;margin:0;padding:0;flex-shrink:0}
  #granshi-site-header .granshi-header-actions a{display:inline-flex;align-items:center;justify-content:center;min-height:38px;padding:0 13px;border-radius:8px;text-decoration:none;white-space:nowrap;font:600 13px/1 "Plus Jakarta Sans","Noto Sans Devanagari",system-ui,sans-serif}
  #granshi-site-header .granshi-header-language{color:#111827;border:1px solid #d1d5db;background:#fff}
  #granshi-site-header .granshi-header-home{color:#111827;background:transparent}
  #granshi-site-header .granshi-header-home:hover{background:#f3f1ec}
  #granshi-site-header .granshi-header-language:hover{border-color:#111827}
  @media(max-width:520px){#granshi-site-header .granshi-header-inner{min-height:58px;gap:8px}#granshi-site-header .granshi-header-actions a{min-height:36px;padding:0 10px;font-size:12px}}
`;
function granshiContentNoteText(lang = "en") {
  return lang === "ne"
    ? `<p style="margin:0"><strong>सामग्रीसम्बन्धी सूचना:</strong> यस पेजमा प्रस्तुत जानकारी अध्ययन, अनुभव र सार्वजनिक सन्दर्भहरूमा आधारित हुन सक्छ। महत्त्वपूर्ण निर्णय गर्नुअघि आधिकारिक मूल स्रोतबाट पुष्टि गर्नुहोस्। कुनै सुझाव वा सुधार आवश्यक देखिएमा <a href="/legal/contact?lang=ne" style="color:#f5e4ba;text-decoration:underline">सम्पर्क पेज</a> मार्फत जानकारी दिनुहोस्।</p>`
    : `<p style="margin:0"><strong>Content Note:</strong> Information on this page is shared for general reading and learning and may draw on public references. Please verify critical details with authoritative sources. Corrections and feedback are welcome via <a href="/legal/contact" style="color:#f5e4ba;text-decoration:underline">Contact</a>.</p>`;
}
function granshiContentNoteFooterHtml(settings, lang = "en") {
  const ne = lang === "ne";
  const primary = settings?.primary_color || "#0f172a";
  const noteHtml = granshiContentNoteText(lang);
  const footText = escapeHtml(settings?.footer_text || "© Granshi — Gopal Prasad Koirala");
  const qs = ne ? "?lang=ne" : "";
  return `<footer id="granshi-content-note" style="background:${escapeHtml(primary)};color:#cbd5e1;padding:24px 16px 26px;font:13px/1.6 system-ui,-apple-system,sans-serif;box-sizing:border-box;width:100%;text-align:left;border-top:1px solid rgba(216,180,106,.28)">
<div class="gcn-wrap">
  <div class="gcn-top">
    <span>${footText}</span>
  </div>
  <details class="gcn-policies">
    <summary>${ne ? "बारेमा तथा नीतिहरू" : "About &amp; Policies"}</summary>
    <nav aria-label="About and website policies">
      <a href="/legal/about${qs}">${ne ? "हाम्रोबारे" : "About"}</a>
      <a href="/legal/contact${qs}">${ne ? "सम्पर्क" : "Contact"}</a>
      <a href="/legal/privacy${qs}">${ne ? "गोपनीयता नीति" : "Privacy Policy"}</a>
      <a href="/legal/terms${qs}">${ne ? "प्रयोगका सर्तहरू" : "Terms &amp; Conditions"}</a>
      <a href="/legal/disclaimer${qs}">${ne ? "अस्वीकरण" : "Disclaimer"}</a>
      <a href="/legal/cookies${qs}">${ne ? "कुकी नीति" : "Cookie Policy"}</a>
      <a href="/legal/copyright${qs}">${ne ? "प्रतिलिपि अधिकार" : "Copyright Policy"}</a>
    </nav>
  </details>
  <div class="gcn-note">${noteHtml}</div>
</div>
</footer>
<style>
#granshi-content-note .gcn-wrap{max-width:960px;margin:0 auto;box-sizing:border-box}
#granshi-content-note .gcn-top{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;color:#e2e8f0;font-size:13px}
#granshi-content-note a{color:#cbd5e1;text-decoration:none}
#granshi-content-note a:hover{color:#fff;text-decoration:underline}
#granshi-content-note .gcn-policies{margin:12px 0 0;border-top:1px solid rgba(255,255,255,.14);padding-top:12px}
#granshi-content-note .gcn-policies summary{cursor:pointer;color:#f5e4ba;font-weight:600;font-size:13px;list-style:revert}
#granshi-content-note .gcn-policies nav{display:flex;flex-wrap:wrap;gap:8px 16px;margin-top:9px}
#granshi-content-note .gcn-policies nav a{font-size:12.5px}
#granshi-content-note .gcn-note{margin:12px 0 0;border-top:1px solid rgba(255,255,255,.14);padding-top:11px;font-size:12px;line-height:1.65;color:#94a3b8}
#granshi-content-note .gcn-note a{color:#f5e4ba;text-decoration:underline}
@media print{#granshi-content-note{display:none!important}}
</style>`;
}
function pageChrome(title, desc, bodyHtml, settings, lang = "en", seo = null) {
  const brand = settings.brand_name || "Granshi";
  const shortBrand = String(brand).split("—")[0].trim() || "Granshi";
  const primary = settings.primary_color || "#0f172a";
  const accent = settings.accent_color || "#b8862d";
  const noteHtml = granshiContentNoteText(lang);
  const qs = lang === "ne" ? "?lang=ne" : "";
  const fullTitle = `${title} · ${shortBrand}`;
  const seoTags = seo
    ? buildSeoHeadTags({
        origin: seo.origin || CANONICAL_PROD_ORIGIN,
        pathname: seo.pathname || "/",
        lang,
        hasNepaliVariant: seo.hasNepaliVariant !== false,
        title: fullTitle,
        desc: desc || "",
        image: seo.image || "",
        noindex: !!seo.noindex,
      })
    : "";
  const siteNoticeHtml = seo?.siteNotice ? renderSiteNoticeBarHtml(seo.siteNotice, lang) : "";
  return `<!doctype html><html lang="${lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escapeHtml(fullTitle)}</title><meta name="description" content="${escapeHtml(desc || "")}">${seoTags}<meta name="theme-color" content="${escapeHtml(primary)}"><link rel="manifest" href="/manifest.webmanifest"><link rel="icon" type="image/svg+xml" href="/icon.svg"><link rel="apple-touch-icon" href="/apple-touch-icon.png"><meta name="apple-mobile-web-app-capable" content="yes"><meta name="apple-mobile-web-app-title" content="${escapeHtml(shortBrand)}"><link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin><link href="https://fonts.googleapis.com/css2?family=Fraunces:opsz,wght@9..144,600;9..144,700&family=Noto+Sans+Devanagari:wght@400;500;600;700&family=Plus+Jakarta+Sans:wght@400;500;600;700&display=swap" rel="stylesheet"><style>:root{--navy:${escapeHtml(primary)};--gold:${escapeHtml(accent)};--paper:#faf9f6;--surface:#ffffff;--ink:#111827;--muted:#525d70;--line:#e5e7eb}*{box-sizing:border-box}body{margin:0;font-family:"Plus Jakarta Sans","Noto Sans Devanagari",system-ui,sans-serif;color:var(--ink);background:var(--paper);line-height:1.7;-webkit-font-smoothing:antialiased}a{text-decoration:none;color:inherit}.wrap{width:min(1060px,92%);margin:auto}.btn{display:inline-flex;align-items:center;padding:11px 18px;border-radius:9px;font-weight:600;font-size:14px;background:var(--navy);color:#fff}${GRANSHI_HEADER_CSS}.page-hero{background:var(--surface);border-bottom:1px solid var(--line);padding:42px 0 32px}.page-hero h1{margin:0;font-family:"Fraunces","Noto Sans Devanagari",Georgia,serif;font-size:clamp(1.85rem,4vw,2.75rem);line-height:1.15;letter-spacing:-0.02em;color:var(--ink);text-wrap:balance;max-width:24ch}.page-hero p{color:var(--muted);margin:12px 0 0;max-width:62ch;font-size:16px}article{padding:36px 0 56px}article.wrap{max-width:min(800px,92%)}.blk-h{margin:30px 0 12px;font-family:"Fraunces","Noto Sans Devanagari",Georgia,serif;line-height:1.25;color:var(--ink)}.blk-p{line-height:1.78;color:#27303f;margin:0 0 16px;font-size:16px}.blk-img{margin:24px 0}.blk-img img{max-width:100%;border-radius:12px;border:1px solid var(--line)}.blk-img figcaption{font-size:13px;color:var(--muted);margin-top:8px}.blk-quote{border-top:1px solid var(--line);border-bottom:1px solid var(--line);padding:18px 4px;margin:26px 0;font-family:"Fraunces","Noto Sans Devanagari",Georgia,serif;font-size:1.12rem;color:var(--ink)}.blk-quote p{margin:0}.blk-quote cite{display:block;margin-top:8px;font-family:"Plus Jakarta Sans",sans-serif;font-size:13px;font-style:normal;color:var(--muted)}.blk-hr{border:0;border-top:1px solid var(--line);margin:32px 0}.blk-cols{display:grid;grid-template-columns:repeat(var(--cols,2),1fr);gap:18px;margin:22px 0}.blk-col{background:var(--surface);padding:18px;border-radius:12px;border:1px solid var(--line)}.blk-cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:16px;margin:22px 0}.blk-card{background:var(--surface);border:1px solid var(--line);border-radius:14px;padding:18px}.blk-card h3{margin:6px 0 8px;font-size:16px}.blk-card p{margin:0 0 10px;color:var(--muted);font-size:14px}.blk-card a{font-size:13px;font-weight:600;color:var(--navy)}.blk-hero{min-height:260px;background-size:cover;background-position:center;color:#fff;border-radius:16px;position:relative;margin:12px 0 28px;overflow:hidden}.blk-hero:before{content:"";position:absolute;inset:0;background:linear-gradient(90deg,#0f172ae6,#0f172a70)}.blk-hero-inner{position:relative;padding:38px}.blk-video{position:relative;padding-bottom:56.25%;height:0;margin:22px 0;border-radius:12px;overflow:hidden;border:1px solid var(--line)}.blk-video iframe,.blk-video video{position:absolute;inset:0;width:100%;height:100%}footer.site-foot{background:var(--navy);color:#cbd5e1;padding:32px 0 28px;font-size:13.5px}.legal-footer-policies{margin:16px 0 0;border-top:1px solid rgba(255,255,255,.14);padding-top:14px;text-align:left}.legal-footer-policies summary{cursor:pointer;color:#f5e4ba;font-weight:600;font-size:13px}.legal-footer-policies nav{display:flex;flex-wrap:wrap;gap:8px 18px;margin-top:10px}.legal-footer-policies a{color:#cbd5e1;font-size:12.5px}.legal-footer-policies a:hover{color:#fff}@media(max-width:700px){.blk-cols{grid-template-columns:1fr}.page-hero{padding:30px 0 24px}}</style></head><body>${granshiHeader(lang, settings, seo?.pathname || "", seo ? seo.hasNepaliVariant !== false : true)}${siteNoticeHtml}${bodyHtml}<footer class="site-foot"><div class="wrap"><div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap"><span>${escapeHtml(settings.footer_text || "© Granshi — Gopal Prasad Koirala")}</span></div><details class="legal-footer-policies"><summary>${lang === "ne" ? "बारेमा तथा नीतिहरू" : "About &amp; Policies"}</summary><nav aria-label="About and website policies"><a href="/legal/about${qs}">${lang === "ne" ? "हाम्रोबारे" : "About"}</a><a href="/legal/contact${qs}">${lang === "ne" ? "सम्पर्क" : "Contact"}</a><a href="/legal/privacy${qs}">${lang === "ne" ? "गोपनीयता नीति" : "Privacy Policy"}</a><a href="/legal/terms${qs}">${lang === "ne" ? "प्रयोगका सर्तहरू" : "Terms &amp; Conditions"}</a><a href="/legal/disclaimer${qs}">${lang === "ne" ? "अस्वीकरण" : "Disclaimer"}</a><a href="/legal/cookies${qs}">${lang === "ne" ? "कुकी नीति" : "Cookie Policy"}</a><a href="/legal/copyright${qs}">${lang === "ne" ? "प्रतिलिपि अधिकार" : "Copyright Policy"}</a></nav></details><div style="margin:14px 0 0;border-top:1px solid rgba(255,255,255,.14);padding-top:12px;font-size:12px;line-height:1.65;color:#94a3b8">${noteHtml}</div></div></footer></body></html>`;
}

async function sendEmail(env, { to, subject, html, replyTo, attachments = [], from = "info@gopalkoirala.com.np" }) {
  if (!env.RESEND_API_KEY || !to) return { sent: false, error: "Email service is not configured." };
  try {
    const outbound = [];
    let totalAttachmentBytes = 0;
    for (const item of attachments.slice(0, 10)) {
      const key = String(item.key || "");
      if (!key.startsWith("replies/") || !env.MEDIA) continue;
      const object = await env.MEDIA.get(key);
      if (!object) throw new Error("An attachment is missing from storage.");
      const bytes = new Uint8Array(await object.arrayBuffer());
      if (bytes.byteLength > 15 * 1024 * 1024) throw new Error("An attachment exceeds 15 MB.");
      totalAttachmentBytes += bytes.byteLength;
      if (totalAttachmentBytes > 20 * 1024 * 1024) throw new Error("Combined attachments must be 20 MB or less.");
      let binary = "";
      const chunk = 0x8000;
      for (let i = 0; i < bytes.length; i += chunk) {
        binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
      }
      outbound.push({
        filename: String(item.name || "attachment").replace(/[^a-zA-Z0-9._-]/g, "_"),
        content: btoa(binary),
      });
    }

    const brandedFooter = '<div style="margin:24px 0 0;padding:14px 0 0;border-top:1px solid #e7eaf0;font:12px/1.55 Arial,sans-serif;color:#667085"><a href="https://gopalkoirala.com.np" style="display:inline-block;text-decoration:none"><img src="https://gopalkoirala.com.np/granshi-brand.webp" alt="Granshi" width="72" style="display:block;width:72px;max-width:100%;height:auto;border:0"></a><p style="margin:8px 0 0">Granshi · Learn Together · Explore Freely · Grow Together</p></div>';
    const emailHtml = String(html || '');
    const footerHtml = brandedFooter.replace('<div style=', '<div id="granshi-email-footer" style=');
    const finalHtml = emailHtml.includes('granshi-email-footer') ? emailHtml : /<\/body>/i.test(emailHtml) ? emailHtml.replace(/<\/body>/i, footerHtml + '</body>') : emailHtml + footerHtml;
    const res = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.RESEND_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        from: `Granshi <${from}>`,
        to: [to],
        subject,
        html: finalHtml,
        reply_to: replyTo,
        ...(outbound.length ? { attachments: outbound } : {}),
      }),
    });
    if (!res.ok) return { sent: false, error: (await res.text()).slice(0, 500) };
    return { sent: true };
  } catch (error) {
    return { sent: false, error: String(error).slice(0, 500) };
  }
}

async function verifyResendWebhook(req, raw, secret) {
  if (!secret) return false;
  const id = req.headers.get("svix-id") || "";
  const timestamp = req.headers.get("svix-timestamp") || "";
  const signatures = req.headers.get("svix-signature") || "";
  if (!id || !timestamp || !signatures) return false;
  const ts = Number(timestamp);
  if (!Number.isFinite(ts) || Math.abs(Date.now()/1000-ts)>300) return false;
  const keyText = secret.startsWith("whsec_") ? secret.slice(6) : secret;
  let key;
  try { key = Uint8Array.from(atob(keyText), ch => ch.charCodeAt(0)); } catch { return false; }
  const cryptoKey = await crypto.subtle.importKey("raw", key, {name:"HMAC",hash:"SHA-256"}, false, ["sign"]);
  const signed = new TextEncoder().encode(id+"."+timestamp+"."+raw);
  const digest = new Uint8Array(await crypto.subtle.sign("HMAC",cryptoKey,signed));
  let binary=""; digest.forEach(v=>binary+=String.fromCharCode(v));
  const expected=btoa(binary);
  return signatures.split(" ").some(part=>part.startsWith("v1,") && part.slice(3)===expected);
}

async function importReceivedEmail(env, emailId, fallback = {}) {
  if (!emailId || !env.RESEND_API_KEY || !env.DB) return false;
  const exists=await env.DB.prepare("SELECT id FROM inbound_email_events WHERE resend_email_id=?").bind(emailId).first();
  if (exists) return false;
  const response=await fetch("https://api.resend.com/emails/receiving/"+encodeURIComponent(emailId),{headers:{Authorization:"Bearer "+env.RESEND_API_KEY}});
  if(!response.ok) throw new Error("Resend could not retrieve email "+emailId+": "+response.status);
  const payload=await response.json(), mail=payload.data||payload;
  const from=String(mail.from||fallback.from||"").slice(0,250);
  const match=from.match(/<([^>]+)>/), address=(match?match[1]:from).trim();
  const name=(match?from.replace(match[0],"").replace(/["']/g,"").trim():address).slice(0,120)||address;
  const to=Array.isArray(mail.to)?mail.to:(Array.isArray(fallback.to)?fallback.to:[String(mail.to||"")]);
  const recipientAddresses=to.map(v=>{const s=String(v||"").toLowerCase();const m=s.match(/<([^>]+)>/);return (m?m[1]:s).trim()});
  if(!recipientAddresses.includes("info@gopalkoirala.com.np")) return false;
  const subject=String(mail.subject||fallback.subject||"Incoming email").slice(0,200);
  const textBody=String(mail.text||"").slice(0,30000);
  const htmlBody=String(mail.html||"").slice(0,60000);
  const received=String(mail.created_at||fallback.created_at||new Date().toISOString());
  const attachmentRows=[];
  for(const item of (Array.isArray(mail.attachments)?mail.attachments:[]).slice(0,10)){
    if(!env.MEDIA) break;
    const aid=String(item.id||""); if(!aid) continue;
    const ar=await fetch("https://api.resend.com/emails/receiving/"+encodeURIComponent(emailId)+"/attachments/"+encodeURIComponent(aid),{headers:{Authorization:"Bearer "+env.RESEND_API_KEY}});
    if(!ar.ok) continue;
    const ad=await ar.json(), obj=ad.data||ad, download=obj.download_url||obj.url;
    if(!download) continue;
    const file=await fetch(download); if(!file.ok) continue;
    const bytes=await file.arrayBuffer(); if(bytes.byteLength>15*1024*1024) continue;
    const filename=String(item.filename||obj.filename||"attachment").replace(/[^a-zA-Z0-9._-]/g,"_");
    const key="inbound/"+crypto.randomUUID()+"-"+filename;
    await env.MEDIA.put(key,bytes,{httpMetadata:{contentType:item.content_type||"application/octet-stream"}});
    attachmentRows.push({key,url:"/api/admin/messages/attachment?key="+encodeURIComponent(key),name:filename,content_type:item.content_type||"",size:bytes.byteLength});
  }
  const cleanText=textBody||String(htmlBody||"").replace(/<\/(p|div|br|li|h[1-6])>/gi,"\n").replace(/<[^>]*>/g," ").replace(/&nbsp;/g," ").replace(/&amp;/g,"&").trim()||"(No message body)";
  const inserted=await env.DB.prepare("INSERT INTO messages(name,email,subject,body,status,created_at,reply_text,replied_at) VALUES(?,?,?,?,?,?,?,?)")
    .bind(name,address,subject,cleanText.slice(0,30000),"new",received,JSON.stringify({inbound:true,html:htmlBody,attachments:attachmentRows}),null).run();
  await env.DB.prepare("INSERT INTO inbound_email_events(id,resend_email_id,message_id,sender,recipients,subject,body_text,body_html,headers_json,attachments_json,received_at,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)")
    .bind(crypto.randomUUID(),emailId,inserted.meta?.last_row_id||null,from,JSON.stringify(to),subject,textBody,htmlBody,JSON.stringify(mail.headers||{}),JSON.stringify(attachmentRows),received,new Date().toISOString()).run();
  return true;
}

async function handleResendWebhook(req, env, ctx = null) {
  const raw=await req.text();
  if (!(await verifyResendWebhook(req,raw,env.RESEND_WEBHOOK_SECRET))) return json({error:"Invalid webhook signature."},401);
  let event; try { event=JSON.parse(raw); } catch { return json({error:"Invalid JSON."},400); }
  if (event.type!=="email.received") return json({received:true,ignored:true});
  const meta=event.data||{}, emailId=String(meta.email_id||"");
  if (!emailId || !env.RESEND_API_KEY || !env.DB) return json({error:"Receiving is not configured."},503);
  const exists=await env.DB.prepare("SELECT id FROM inbound_email_events WHERE resend_email_id=?").bind(emailId).first();
  if (exists) return json({received:true,duplicate:true});
  const response=await fetch("https://api.resend.com/emails/receiving/"+encodeURIComponent(emailId),{headers:{Authorization:"Bearer "+env.RESEND_API_KEY}});
  if(!response.ok) return json({error:"Could not retrieve received email from Resend."},502);
  const payload=await response.json(), mail=payload.data||payload;
  const from=String(mail.from||meta.from||"").slice(0,250);
  const match=from.match(/<([^>]+)>/), address=(match?match[1]:from).trim();
  const name=(match?from.replace(match[0],"").replace(/["']/g,"").trim():address).slice(0,120)||address;
  const to=Array.isArray(mail.to)?mail.to:(Array.isArray(meta.to)?meta.to:[String(mail.to||"")]);
  const recipientAddresses=to.map(v=>{const s=String(v||"").toLowerCase();const m=s.match(/<([^>]+)>/);return (m?m[1]:s).trim()});
  if(!recipientAddresses.includes("info@gopalkoirala.com.np")){
    await env.DB.prepare("INSERT INTO inbound_email_events(id,resend_email_id,message_id,sender,recipients,subject,body_text,body_html,headers_json,attachments_json,received_at,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)")
      .bind(crypto.randomUUID(),emailId,null,String(mail.from||meta.from||""),JSON.stringify(to),String(mail.subject||meta.subject||""),"","","{}", "[]",String(mail.created_at||event.created_at||new Date().toISOString()),new Date().toISOString()).run();
    return json({received:true,ignored:true,reason:"Recipient is not the Granshi info mailbox."});
  }
  const subject=String(mail.subject||meta.subject||"Incoming email").slice(0,200);
  const textBody=String(mail.text||"").slice(0,30000);
  const htmlBody=String(mail.html||"").slice(0,60000);
  const received=String(mail.created_at||event.created_at||new Date().toISOString());
  const attachmentRows=[];
  const listed=Array.isArray(mail.attachments)?mail.attachments:[];
  for(const item of listed.slice(0,10)){
    if(!env.MEDIA) break;
    const aid=String(item.id||""); if(!aid) continue;
    const ar=await fetch("https://api.resend.com/emails/receiving/"+encodeURIComponent(emailId)+"/attachments/"+encodeURIComponent(aid),{headers:{Authorization:"Bearer "+env.RESEND_API_KEY}});
    if(!ar.ok) continue;
    const ad=await ar.json(), obj=ad.data||ad, download=obj.download_url||obj.url;
    if(!download) continue;
    const file=await fetch(download); if(!file.ok) continue;
    const bytes=await file.arrayBuffer(); if(bytes.byteLength>15*1024*1024) continue;
    const filename=String(item.filename||obj.filename||"attachment").replace(/[^a-zA-Z0-9._-]/g,"_");
    const key="inbound/"+crypto.randomUUID()+"-"+filename;
    await env.MEDIA.put(key,bytes,{httpMetadata:{contentType:item.content_type||"application/octet-stream"}});
    attachmentRows.push({key,url:"/api/admin/messages/attachment?key="+encodeURIComponent(key),name:filename,content_type:item.content_type||"",size:bytes.byteLength});
  }
  const cleanText = textBody || String(htmlBody||"").replace(/<\/(p|div|br|li|h[1-6])>/gi,"\n").replace(/<[^>]*>/g," ").replace(/&nbsp;/g," ").replace(/&amp;/g,"&").trim() || "(No message body)";
  const inserted=await env.DB.prepare("INSERT INTO messages(name,email,subject,body,status,created_at,reply_text,replied_at) VALUES(?,?,?,?,?,?,?,?)")
    .bind(name,address,subject,cleanText.slice(0,30000), "new",received, JSON.stringify({inbound:true,html:htmlBody,attachments:attachmentRows}),null).run();
  await env.DB.prepare("INSERT INTO inbound_email_events(id,resend_email_id,message_id,sender,recipients,subject,body_text,body_html,headers_json,attachments_json,received_at,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)")
    .bind(crypto.randomUUID(),emailId,inserted.meta?.last_row_id||null,from,JSON.stringify(to),subject,textBody,htmlBody,JSON.stringify(mail.headers||{}),JSON.stringify(attachmentRows),received,new Date().toISOString()).run();
  queueAdminPush(ctx, env, {
    title: "New Email · info@gopalkoirala.com.np",
    body: `${name}: ${subject}`,
    url: "/admin#messages",
    tag: "granshi-email-" + (inserted.meta?.last_row_id || Date.now())
  });
  return json({received:true});
}


const DIAG_PUBLIC_ORIGIN = "https://gopalkoirala.com.np";
const DIAG_BATCH_SIZE = 10;
async function buildDiagnosisChecks(env) {
  const checks = [];
  const add = (id,label,kind,target,solution,cause,affected,can_fix="developer") =>
    checks.push({id,label,kind,target:target||"",status:"pending",ok:null,detail:"Waiting",solution,cause,affected,can_fix,resolved:false});
  add("d1_connection","D1 database connection","d1","","Verify the Worker D1 binding named DB and database availability.","D1 binding, database availability or query failure.","Cloudflare Worker → D1 binding DB");
  for (const table of ["pages","departments","messages","admin_message_reads","inbound_email_events","pending_work_items","diagnostics_state"]) {
    add("table_"+table,"D1 table: "+table,"table",table,"Apply the required D1 migration and confirm the table exists.","The table may be missing or the migration may not have been applied.","D1 database schema: "+table,"developer");
  }
  add("r2_connection","R2 bucket connection","r2","","Check Worker R2 binding MEDIA and bucket granshi-media.","Missing binding, bucket permission or R2 service error.","Worker R2 binding MEDIA → granshi-media","developer");
  for (const path of ["/","/sitemap.xml","/robots.txt","/api/health"]) {
    add("url_"+path.replace(/[^a-z0-9]/gi,"_"),"Public route: "+path,"url",path,"Check Cloudflare route, asset deployment and the relevant public file or API route.","The route may be unavailable, misrouted or returning an HTTP error.","Public URL "+path,"developer");
  }
  let pages=[];
  try { pages=(await env.DB.prepare("SELECT slug,title_en,title_ne,description_en,description_ne,thumbnail_summary_en,thumbnail_image FROM pages WHERE published=1 ORDER BY updated_at DESC LIMIT 80").all()).results||[]; }
  catch(e) { add("pages_query","Published pages query","d1_query","","Repair the pages table or database permissions, then rerun diagnosis.",String(e).slice(0,220),"D1 pages table","developer"); }
  for (const pg of pages) {
    const slug=String(pg.slug||"");
    if (!slug) continue;
    add("page_"+slug,"Published page: /"+slug,"url","/"+encodeURIComponent(slug),"Check the page publication state, slug and Worker page rendering.","The page may be unpublished, missing or failing during render.","D1 pages.slug="+slug+" and public route","admin");
    if (pg.thumbnail_image && /^\//.test(pg.thumbnail_image))
      add("thumb_"+slug,"Thumbnail: /"+slug,"url",pg.thumbnail_image,"Check the image URL and confirm the referenced object exists in R2.","The thumbnail path may be invalid or the R2 object may be missing.","Page "+slug+" → thumbnail_image","admin");
  }
  const missingTitle=pages.filter(p=>!String(p.title_en||p.title_ne||"").trim()).length;
  const missingDesc=pages.filter(p=>!String(p.description_en||p.description_ne||p.thumbnail_summary_en||"").trim()).length;
  add("seo_metadata","Published page SEO metadata","seo","", "Edit missing title and description fields in Departments → Pages.","Published pages are missing one or more search metadata fields.","D1 pages.title_en/title_ne and description_en/description_ne","admin");
  checks.find(x=>x.id==="seo_metadata").seo={total:pages.length,missingTitle,missingDesc};
  return checks;
}
async function runDiagnosisCheckInner(env, check) {
  try {
    if (check.kind==="d1") {
      const row=await env.DB.prepare("SELECT 1 AS ok").first();
      return {ok:!!row?.ok,detail:"D1 SELECT 1 "+(row?.ok?"succeeded":"returned no result")};
    }
    if (check.kind==="table") {
      const row=await env.DB.prepare("SELECT COUNT(*) AS n FROM "+check.target).first();
      return {ok:true,detail:"Table accessible · "+Number(row?.n||0)+" rows"};
    }
    if (check.kind==="d1_query") {
      const row=await env.DB.prepare("SELECT COUNT(*) AS n FROM pages").first();
      return {ok:true,detail:"Published pages query succeeded · "+Number(row?.n||0)+" rows"};
    }
    if (check.kind==="r2") {
      if(!env.MEDIA) throw new Error("MEDIA binding missing");
      const r=await env.MEDIA.list({limit:1});
      return {ok:true,detail:"R2 bucket listing succeeded · "+(r.objects||[]).length+" sample object(s) returned"};
    }
    if (check.kind==="url") {
      const controller=new AbortController();
      const timer=setTimeout(()=>controller.abort("Check timed out after 5 seconds"),5000);
      try {
        const response=await fetch(DIAG_PUBLIC_ORIGIN+check.target,{method:check.target==="/api/health"?"GET":"HEAD",cache:"no-store",signal:controller.signal});
        return {ok:response.ok,detail:"HTTP "+response.status+(response.ok?" · reachable":" · route returned an error")};
      } finally { clearTimeout(timer); }
    }
    if (check.kind==="seo") {
      const s=check.seo||{};
      const ok=!s.missingTitle&&!s.missingDesc;
      return {ok,detail:s.total+" published pages · "+s.missingTitle+" missing titles · "+s.missingDesc+" missing descriptions"};
    }
    return {ok:false,detail:"Unsupported diagnostic check type"};
  } catch(e) {
    const timed=String(e).toLowerCase().includes("abort")||String(e).toLowerCase().includes("timeout");
    return {ok:false,detail:(timed?"TIMEOUT · ":"")+String(e).slice(0,260),timeout:timed};
  }
}
async function runDiagnosisCheck(env, check) {
  let timer;
  try {
    return await Promise.race([
      runDiagnosisCheckInner(env,check),
      new Promise((_,reject)=>{timer=setTimeout(()=>reject(new Error("TIMEOUT · check exceeded 5 seconds")),5000);})
    ]);
  } catch(e) {
    const detail=String(e).slice(0,260);
    return {ok:false,detail,timeout:/timeout/i.test(detail)};
  } finally { if(timer) clearTimeout(timer); }
}
async function createDiagnosisRun(env, triggerType="manual") {
  const checks=await buildDiagnosisChecks(env);
  const now=new Date().toISOString();
  const old=await env.DB.prepare("SELECT latest_report_json FROM diagnostics_state WHERE id=1").first();
  await env.DB.prepare("INSERT INTO diagnostics_state(id,status,trigger_type,run_id,started_at,updated_at,completed_at,current_index,checks_json,latest_report_json) VALUES(1,'running',?,?,?, ?,NULL,0,?,?) ON CONFLICT(id) DO UPDATE SET status='running',trigger_type=excluded.trigger_type,run_id=excluded.run_id,started_at=excluded.started_at,updated_at=excluded.updated_at,completed_at=NULL,current_index=0,checks_json=excluded.checks_json")
    .bind(triggerType,crypto.randomUUID(),now,now,JSON.stringify(checks),old?.latest_report_json||null).run();
}
async function advanceDiagnosis(env) {
  const nowDate=new Date();
  const now=nowDate.toISOString();
  const leaseUntil=new Date(nowDate.getTime()+45000).toISOString();
  const claim=await env.DB.prepare("UPDATE diagnostics_state SET lease_until=? WHERE id=1 AND status='running' AND (lease_until IS NULL OR lease_until<?)")
    .bind(leaseUntil,now).run();
  if(!claim.meta?.changes) return await env.DB.prepare("SELECT * FROM diagnostics_state WHERE id=1").first();
  try {
    const state=await env.DB.prepare("SELECT * FROM diagnostics_state WHERE id=1").first();
    if(!state || state.status!=="running") return state;
    const checks=JSON.parse(state.checks_json||"[]");
    let index=Number(state.current_index||0);
    const end=Math.min(checks.length,index+DIAG_BATCH_SIZE);
    const batchResults=await Promise.all(checks.slice(index,end).map(check=>runDiagnosisCheck(env,check)));
    for(let offset=0;offset<batchResults.length;offset++) {
      const result=batchResults[offset],checkIndex=index+offset;
      checks[checkIndex]={...checks[checkIndex],...result,status:result.ok?"pass":"issue",checked_at:new Date().toISOString()};
    }
    index=end;
    const updated=new Date().toISOString();
    if(index>=checks.length) {
      const evaluable=checks.filter(x=>x.status==="pass"||x.status==="issue");
      const issues=evaluable.filter(x=>!x.ok);
      const documented=issues.filter(x=>String(x.solution||"").trim()).length;
      const report={run_id:state.run_id,trigger_type:state.trigger_type,started_at:state.started_at,completed_at:updated,checks,total_checks:checks.length,evaluable_checks:evaluable.length,passed:evaluable.length-issues.length,issues:issues.length,health_percent:evaluable.length?Math.round((evaluable.length-issues.length)/evaluable.length*100):0,solution_percent:issues.length?Math.round(documented/issues.length*100):null,verified_resolutions:issues.filter(x=>x.resolved===true).length,limitations:["Browser console errors, private account billing metrics and Cloudflare runtime logs are not available to this scheduled Worker scan.","R2 inventory size is checked separately in the Storage card; it is not the Cloudflare monthly GB-month billing meter."]};
      await env.DB.prepare("UPDATE diagnostics_state SET status='complete',updated_at=?,completed_at=?,current_index=?,checks_json=?,latest_report_json=?,lease_until=NULL WHERE id=1")
        .bind(updated,updated,index,JSON.stringify(checks),JSON.stringify(report)).run();
    } else {
      await env.DB.prepare("UPDATE diagnostics_state SET updated_at=?,current_index=?,checks_json=?,lease_until=NULL WHERE id=1")
        .bind(updated,index,JSON.stringify(checks)).run();
    }
  } catch(e) {
    await env.DB.prepare("UPDATE diagnostics_state SET lease_until=NULL,updated_at=? WHERE id=1").bind(new Date().toISOString()).run();
    throw e;
  }
  return await env.DB.prepare("SELECT * FROM diagnostics_state WHERE id=1").first();
}
async function runScheduledDiagnosis(env, scheduledTime) {
  const date=new Date(scheduledTime);
  const hour=date.getUTCHours();
  if(hour<0||hour>4) return;
  let state=await env.DB.prepare("SELECT * FROM diagnostics_state WHERE id=1").first();
  if(state?.status==="running") { await advanceDiagnosis(env); return; }
  if(hour!==1) return;
  const today=date.toISOString().slice(0,10);
  if(state?.completed_at && state.completed_at.slice(0,10)===today) return;
  await createDiagnosisRun(env,"nightly");
  await advanceDiagnosis(env);
}
async function diagnosisStateResponse(env) {
  const state=await env.DB.prepare("SELECT status,trigger_type,run_id,started_at,updated_at,completed_at,current_index,checks_json,latest_report_json FROM diagnostics_state WHERE id=1").first();
  if(!state) return {status:"not_scanned",active:false,latest_report:null,checks:[],progress:0};
  const checks=JSON.parse(state.checks_json||"[]");
  const latest=state.latest_report_json?JSON.parse(state.latest_report_json):null;
  return {status:state.status,active:state.status==="running",trigger_type:state.trigger_type,run_id:state.run_id,started_at:state.started_at,updated_at:state.updated_at,completed_at:state.completed_at,current_index:Number(state.current_index||0),total_checks:checks.length,checks,progress:checks.length?Math.round(Number(state.current_index||0)/checks.length*100):0,latest_report:latest};
}

async function api(req, env, ctx = null) {
  const u = new URL(req.url);
  const p = u.pathname;
  const method = req.method;

  if (p === "/api/webhooks/resend" && method === "POST") return handleResendWebhook(req, env, ctx);
  if (p === "/api/health") return json({ ok: true, v: 4 });
  if (p === "/api/public" && method === "GET")
    return json(await publicHome(env));

  // Public read-only Remote App Config (zero secrets; safe for web apps & APKs)
  if (p.startsWith("/api/public/app-config/") && (method === "GET" || method === "OPTIONS")) {
    const corsHeaders = {
      "access-control-allow-origin": "*",
      "access-control-allow-methods": "GET, OPTIONS",
      "access-control-allow-headers": "content-type",
      "cache-control": "no-store",
    };
    if (method === "OPTIONS") return new Response(null, { status: 204, headers: corsHeaders });
    await ensureHubTables(env);
    const appId = normalizeHubAppId(decodeURIComponent(p.slice("/api/public/app-config/".length)));
    if (!appId) return json({ error: "Invalid app ID." }, 400, corsHeaders);
    const row = await env.DB.prepare("SELECT * FROM connected_apps WHERE app_id=?").bind(appId).first();
    if (!row) return json({ error: "App not found." }, 404, corsHeaders);
    return json(publicAppConfigRow(row), 200, corsHeaders);
  }

  // Public read-only Granshi Apps directory list (zero secrets)
  if (p === "/api/public/apps" && (method === "GET" || method === "OPTIONS")) {
    const corsHeaders = {
      "access-control-allow-origin": "*",
      "access-control-allow-methods": "GET, OPTIONS",
      "access-control-allow-headers": "content-type",
      "cache-control": "no-store",
    };
    if (method === "OPTIONS") return new Response(null, { status: 204, headers: corsHeaders });
    await ensureHubTables(env);
    const rows = await safeAll(
      env,
      "SELECT * FROM connected_apps WHERE enabled=1 AND is_builtin=0 AND COALESCE(show_in_public,1)=1 ORDER BY COALESCE(sort_order,0) ASC, name ASC"
    );
    return json({ ok: true, apps: rows.map(publicAppConfigRow) }, 200, corsHeaders);
  }

  // Server-to-server Hub Bridge endpoints (authenticated via per-app X-App-Id + X-Hub-Key SHA-256 hash)
  if (p === "/api/hub/events" && method === "POST") {
    const v = await verifyHubBridgeAuth(req, env);
    if (!v.ok) return json({ error: v.error }, v.status);
    const x = await body(req);
    const recentCutoff = new Date(Date.now() - 60 * 1000).toISOString();
    const rc = await env.DB.prepare("SELECT COUNT(*) AS n FROM hub_events WHERE app_id=? AND created_at>?").bind(v.app.app_id, recentCutoff).first().catch(() => ({ n: 0 }));
    if (Number(rc?.n || 0) >= 60) return json({ error: "Rate limit exceeded for this app." }, 429);
    const eventType = HUB_EVENT_TYPES.has(String(x.event_type || "").toLowerCase()) ? String(x.event_type).toLowerCase() : "info";
    const severity = HUB_SEVERITIES.has(String(x.severity || "").toLowerCase()) ? String(x.severity).toLowerCase() : "info";
    const title = String(x.title || "").trim().slice(0, 180);
    const eventBody = String(x.body || "").trim().slice(0, 4000);
    if (!title) return json({ error: "Event title is required." }, 400);
    const senderName = String(x.sender_name || "").trim().slice(0, 120);
    const senderEmail = String(x.sender_email || "").trim().slice(0, 180);
    const metaStr = JSON.stringify(parseSafeJsonObject(x.meta)).slice(0, 4000);
    const now = new Date().toISOString();
    const ins = await env.DB.prepare(
      "INSERT INTO hub_events(app_id,event_type,severity,title,body,sender_name,sender_email,meta_json,status,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)"
    ).bind(v.app.app_id, eventType, severity, title, eventBody, senderName, senderEmail, metaStr, "unread", now).run();
    const nextStatus = v.app.maintenance_mode ? "maintenance" : "live";
    await env.DB.prepare("UPDATE connected_apps SET last_seen_at=?, status=?, last_health_error='', updated_at=? WHERE app_id=?")
      .bind(now, nextStatus, now, v.app.app_id).run().catch(() => {});
    queueAdminPush(ctx, env, {
      title: `[${v.app.name}] ${title}`.slice(0, 110),
      body: (senderName ? `${senderName}: ` : "") + (eventBody || title).slice(0, 100),
      url: "/admin#inbox",
      tag: "granshi-hub-" + v.app.app_id,
    });
    if (severity === "critical") {
      const settings = await getSettings(env).catch(() => ({}));
      const alertTo = String(settings.security_alert_email || settings.contact_email || "").trim();
      if (alertTo && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(alertTo)) {
        const mailPromise = sendEmail(env, {
          to: alertTo,
          subject: `[Granshi Hub · ${v.app.name}] CRITICAL: ${title}`.slice(0, 160),
          html: `<p><strong>App:</strong> ${escapeHtml(v.app.name)} (${escapeHtml(v.app.app_id)})</p><p><strong>Type:</strong> ${escapeHtml(eventType)} · <strong>Severity:</strong> ${escapeHtml(severity)}</p><p><strong>Title:</strong> ${escapeHtml(title)}</p><p>${escapeHtml(eventBody).replace(/\n/g, "<br>")}</p>${senderEmail ? `<p><strong>Sender:</strong> ${escapeHtml(senderName)} &lt;${escapeHtml(senderEmail)}&gt;</p>` : ""}`,
        }).catch(() => {});
        if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(mailPromise);
      }
    }
    return json({ ok: true, id: ins?.meta?.last_row_id || null, config_updated_at: v.app.updated_at || now });
  }

  if ((p === "/api/hub/heartbeat" || p === "/api/hub/release") && method === "POST") {
    const v = await verifyHubBridgeAuth(req, env);
    if (!v.ok) return json({ error: v.error }, v.status);
    const x = await body(req);
    const now = new Date().toISOString();
    const statusIn = String(x.status || "live").toLowerCase();
    const allowedStatus = ["live", "degraded", "down"].includes(statusIn) ? statusIn : "live";
    const nextStatus = v.app.maintenance_mode ? "maintenance" : allowedStatus;
    const isRelease = p === "/api/hub/release";
    const nextVersion = String(x.latest_version ?? x.version ?? "").trim().slice(0, 40) || v.app.latest_version || "";
    const nextMinVersion = String(x.min_version ?? "").trim().slice(0, 40) || v.app.min_version || "";
    const rawIcon = String(x.icon_url ?? "").trim().slice(0, 400);
    const nextIconUrl = rawIcon && sanitizePublicAppConfigUrl(rawIcon) ? rawIcon : (v.app.icon_url || "");
    const rawApk = String(x.apk_url ?? "").trim().slice(0, 400);
    let nextApkUrl = v.app.apk_url || "";
    if (rawApk && sanitizePublicAppConfigUrl(rawApk) && !isSelfDownloadRedirectUrl(rawApk, v.app.app_id, u.origin)) {
      nextApkUrl = rawApk;
    }
    const rawSha = String(x.apk_sha256 ?? x.sha256 ?? "").trim().toLowerCase().replace(/^sha256:/, "");
    const nextSha = /^[a-f0-9]{64}$/.test(rawSha) ? rawSha : (v.app.apk_sha256 || "");
    const nextSize = String(x.apk_size ?? x.size ?? "").trim().slice(0, 40) || v.app.apk_size || "";
    const nextRnEn = String(x.release_notes_en ?? x.release_notes ?? "").trim().slice(0, 1500) || v.app.release_notes_en || "";
    const nextRnNe = String(x.release_notes_ne ?? "").trim().slice(0, 1500) || v.app.release_notes_ne || "";
    const nextPkg = String(x.package_name ?? "").trim().slice(0, 160) || v.app.package_name || "";
    const nextMinAndroid = String(x.min_android ?? "").trim().slice(0, 40) || v.app.min_android || "";
    const nextCategory = String(x.category ?? "").trim().slice(0, 60) || v.app.category || "Utilities";
    const rawPlay = String(x.play_store_url ?? "").trim().slice(0, 400);
    const nextPlay = rawPlay && sanitizePublicAppConfigUrl(rawPlay) ? rawPlay : (v.app.play_store_url || "");
    const nextScreenshots = x.screenshots !== undefined ? JSON.stringify(parseScreenshotsList(x.screenshots)) : (v.app.screenshots_json || "[]");
    const syncedRelease = isRelease || Boolean(x.latest_version || x.version || rawSha || rawIcon || rawApk || x.apk_size || x.size || x.release_notes_en || x.release_notes_ne || x.package_name);
    const nextSyncAt = syncedRelease ? now : (v.app.auto_sync_at || "");
    await env.DB.prepare(
      "UPDATE connected_apps SET last_seen_at=?, status=?, last_health_error='', latest_version=?, min_version=?, icon_url=?, apk_url=?, apk_sha256=?, apk_size=?, release_notes_en=?, release_notes_ne=?, package_name=?, min_android=?, category=?, play_store_url=?, screenshots_json=?, auto_sync_at=?, updated_at=? WHERE app_id=?"
    ).bind(
      now, nextStatus, nextVersion, nextMinVersion, nextIconUrl, nextApkUrl,
      nextSha, nextSize, nextRnEn, nextRnNe, nextPkg, nextMinAndroid,
      nextCategory, nextPlay, nextScreenshots, nextSyncAt, now, v.app.app_id
    ).run();
    const updatedRow = await env.DB.prepare("SELECT * FROM connected_apps WHERE app_id=?").bind(v.app.app_id).first().catch(() => v.app);
    return json({ ok: true, synced: syncedRelease, config: publicAppConfigRow({ ...updatedRow, status: nextStatus }) });
  }
  if (p === "/api/pages" && method === "GET") {
    const limit = Math.max(1, Math.min(48, Number(u.searchParams.get("limit") || 16)));
    const offset = Math.max(0, Math.min(100000, Number(u.searchParams.get("offset") || 0)));
    const dept = String(u.searchParams.get("dept") || "").trim();
    const q = String(u.searchParams.get("q") || "").trim().slice(0, 120);
    const clauses = ["p.published=1"];
    const binds = [];
    if (dept && dept !== "all") {
      clauses.push("CAST(p.department_id AS TEXT)=?");
      binds.push(dept);
    }
    if (q.length >= 2) {
      const pat = "%" + q.toLowerCase() + "%";
      clauses.push("(LOWER(p.title_en) LIKE ? OR LOWER(p.title_ne) LIKE ? OR LOWER(p.description_en) LIKE ? OR LOWER(p.description_ne) LIKE ? OR LOWER(p.thumbnail_title_en) LIKE ? OR LOWER(p.thumbnail_title_ne) LIKE ?)");
      binds.push(pat, pat, pat, pat, pat, pat);
    }
    const pages = await safeAll(
      env,
      `SELECT p.slug,p.title_en,p.title_ne,p.description_en,p.description_ne,p.thumbnail_image,p.thumbnail_title_en,p.thumbnail_title_ne,p.thumbnail_summary_en,p.thumbnail_summary_ne,p.thumbnail_alt,p.thumbnail_focal_x,p.thumbnail_focal_y,p.updated_at,p.department_id,p.is_popular,d.name_en AS dept_en,d.name_ne AS dept_ne,d.slug AS dept_slug FROM pages p LEFT JOIN departments d ON d.id=p.department_id WHERE ${clauses.join(" AND ")} ORDER BY p.updated_at DESC LIMIT ? OFFSET ?`,
      ...binds, limit, offset
    );
    return json({ pages, hasMore: pages.length === limit });
  }

  if (p === "/api/qa/suggest" && method === "GET") {
    const q = String(u.searchParams.get("q") || "").trim().slice(0, 120);
    await ensureQaPopulated(env);
    if (q.length < 2) {
      const top = await safeAll(env, "SELECT question,page_slug,title,url FROM site_qa_index ORDER BY id ASC LIMIT 6");
      return json({ suggestions: top });
    }
    const words = [...new Set(q.toLowerCase().split(/[^\p{L}\p{N}]+/u).filter((w) => w.length > 1))].slice(0, 6);
    if (!words.length) return json({ suggestions: [] });
    const where = words.map(() => "(LOWER(question) LIKE ? OR LOWER(keywords) LIKE ? OR LOWER(title) LIKE ?)").join(" OR ");
    const binds = words.flatMap((w) => { const pat = "%" + w + "%"; return [pat, pat, pat]; });
    const rows = await safeAll(
      env,
      "SELECT DISTINCT question,page_slug,title,url FROM site_qa_index WHERE " + where + " LIMIT 20",
      ...binds
    );
    const scored = rows.map((r) => {
      const hay = (r.question + " " + r.title).toLowerCase();
      let score = hay.includes(q.toLowerCase()) ? 10 : 0;
      for (const w of words) if (hay.includes(w)) score += 3;
      return { ...r, score };
    }).sort((a, b) => b.score - a.score);
    return json({ suggestions: scored.slice(0, 6).map(({ question, page_slug, title, url }) => ({ question, page_slug, title, url })) });
  }

  if (p === "/api/search" && method === "POST") {
    const x = await body(req);
    const query = String(x.query || "").trim().slice(0, 240);
    const lang = x.lang === "ne" ? "ne" : "en";
    if (query.length < 2) return json({ answer: "", results: [], message: "Type at least two characters." }, 400);
    await ensureQaPopulated(env);
    const words = [...new Set(query.toLowerCase().split(/[^\p{L}\p{N}]+/u).filter((w) => w.length > 1))].slice(0, 8);
    if (!words.length) return json({ answer: "", results: [], matched_questions: [], grounded: false });

    const qaWhere = words.map(() => "(LOWER(question) LIKE ? OR LOWER(answer) LIKE ? OR LOWER(keywords) LIKE ? OR LOWER(title) LIKE ?)").join(" OR ");
    const qaBinds = words.flatMap((w) => { const q = "%" + w + "%"; return [q, q, q, q]; });
    const qaRows = await safeAll(
      env,
      "SELECT page_slug,question,answer,keywords,title,url FROM site_qa_index WHERE " + qaWhere + " LIMIT 24",
      ...qaBinds
    );
    const rankedQa = qaRows.map((row) => {
      const ql = row.question.toLowerCase();
      const al = row.answer.toLowerCase();
      let score = ql.includes(query.toLowerCase()) ? 15 : 0;
      for (const w of words) {
        if (ql.includes(w)) score += 4;
        if (row.title.toLowerCase().includes(w)) score += 3;
        if (al.includes(w)) score += 2;
      }
      return { ...row, score };
    }).sort((a, b) => b.score - a.score);

    const where = words.map(() => "(LOWER(i.title) LIKE ? OR LOWER(i.description) LIKE ? OR LOWER(i.body_text) LIKE ?)").join(" OR ");
    const binds = words.flatMap((w) => { const q = "%" + w + "%"; return [q, q, q]; });
    const rows = await safeAll(env,
      "SELECT i.page_slug,i.title,i.description,i.body_text,p.thumbnail_image,p.thumbnail_title_en,p.thumbnail_title_ne,p.thumbnail_summary_en,p.thumbnail_summary_ne,p.department_id,d.name_en AS dept_en,d.name_ne AS dept_ne FROM page_search_index i JOIN pages p ON p.slug=i.page_slug LEFT JOIN departments d ON d.id=p.department_id WHERE p.published=1 AND (" + where + ") ORDER BY p.updated_at DESC LIMIT 8",
      ...binds);
    const results = rows.map((r) => ({
      slug: r.page_slug,
      title: r.thumbnail_title_en || r.title,
      title_ne: r.thumbnail_title_ne || "",
      summary: r.thumbnail_summary_en || r.description || pageExcerpt(r.body_text, query),
      summary_ne: r.thumbnail_summary_ne || "",
      image: r.thumbnail_image || "",
      department: r.dept_en || "",
      excerpt: pageExcerpt(r.body_text, query),
      url: "/" + encodeURIComponent(r.page_slug)
    }));

    const qaAnswer = rankedQa.slice(0, 2).map((item) => item.answer).filter(Boolean).join("\n\n");
    const pageAnswer = results.slice(0, 2).map((r) => r.excerpt || r.summary).filter(Boolean).join(" ");
    const answer = qaAnswer || pageAnswer;
    const grounded = Boolean(answer);
    const disclaimer = lang === "ne"
      ? "नोट: यो उत्तर गोपाल प्रसाद कोइरालाको Granshi वेबसाइटमा प्रकाशित सामग्रीबाट तयार गरिएको सामान्य जानकारी मात्र हो, आधिकारिक वा कानुनी सल्लाह होइन।"
      : "Note: This response is compiled from content published on Gopal Prasad Koirala's Granshi website for general information only—not official or legal advice.";

    return json({
      query,
      answer,
      grounded,
      disclaimer,
      matched_questions: rankedQa.slice(0, 4).map(({ question, answer: ans, page_slug, title, url }) => ({ question, answer: ans, page_slug, title, url })),
      results,
      external_ai_url: "https://www.google.com/search?udm=50&q=" + encodeURIComponent(query),
      external_gemini_url: "https://gemini.google.com/app",
      message: grounded ? "" : (lang === "ne"
        ? "यस विषयमा वेबसाइटमा पर्याप्त प्रकाशित जानकारी भेटिएन। तलको बटन थिची यही प्रश्नसहित बाह्य AI मा सोध्न सक्नुहुन्छ।"
        : "Not enough matching content was found on this site. You can continue with your exact question on an external AI below.")
    });
  }


  // Private feedback on tools & pages (Admin-only; never returned publicly)
  if (p === "/api/comments" && method === "GET") {
    return json({ comments: [] });
  }
  if (p === "/api/comments" && method === "POST") {
    const x = await body(req);
    // honeypot
    if (x.website) return json({ ok: true });
    const slug = slugify(x.page_slug || x.slug || "");
    const name = String(x.name || "")
      .trim()
      .slice(0, 80) || "Visitor";
    const email = String(x.email || "")
      .trim()
      .slice(0, 180);
    const bodyText = String(x.body || x.comment || "")
      .trim()
      .slice(0, 2000);
    if (!slug || !bodyText)
      return json({ error: "Feedback message is required." }, 400);
    if (bodyText.length < 3) return json({ error: "Message too short." }, 400);
    try {
      const targetPage = await env.DB.prepare("SELECT slug FROM pages WHERE slug=? AND published=1").bind(slug).first();
      if (!targetPage) return json({ error: "Published page not found." }, 404);
      const recentCutoff = new Date(Date.now() - 60000).toISOString();
      const recentCount = await env.DB.prepare("SELECT COUNT(*) AS n FROM comments WHERE page_slug=? AND created_at>?").bind(slug, recentCutoff).first();
      if (Number(recentCount?.n || 0) >= 8) return json({ error: "Too many messages submitted recently. Please wait a minute." }, 429);
      const dup = await env.DB.prepare("SELECT id FROM comments WHERE page_slug=? AND name=? AND body=? AND created_at>? LIMIT 1").bind(slug, name, bodyText, recentCutoff).first();
      if (dup) return json({ ok: true, message: "Thank you! Your feedback has been sent privately to Admin." });
      await env.DB.prepare(
        "INSERT INTO comments(page_slug,name,email,body,status,created_at) VALUES(?,?,?,?,?,?)"
      )
        .bind(slug, name, email, bodyText, "pending", new Date().toISOString())
        .run();
      queueAdminPush(ctx, env, {
        title: "New Feedback on /" + slug,
        body: `${name}: ${bodyText.slice(0, 90)}`,
        url: "/admin#comments",
        tag: "granshi-feedback-" + slug
      });
      return json({ ok: true, message: "Thank you! Your feedback has been sent privately to Admin." });
    } catch (e) {
      return json(
        {
          error: "Comments not ready. Create comments table in D1.",
          detail: String(e),
        },
        503
      );
    }
  }

  if (p === "/api/contact" && method === "POST") {
    const x = await body(req);
    const name = String(x.name || "")
      .trim()
      .slice(0, 120);
    const email = String(x.email || "")
      .trim()
      .slice(0, 180);
    const subject = String(x.subject || "")
      .trim()
      .slice(0, 200);
    const msg = String(x.body || x.message || "")
      .trim()
      .slice(0, 5000);
    const departmentId = x.department_id ? Number(x.department_id) : null;
    if (!name || !email || !msg)
      return json({ error: "Name, email and message required." }, 400);
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))
      return json({ error: "Invalid email." }, 400);
    const insertedMsg = await env.DB.prepare(
      "INSERT INTO messages(department_id,name,email,subject,body,status,created_at) VALUES(?,?,?,?,?,?,?)"
    )
      .bind(
        departmentId,
        name,
        email,
        subject || "Contact",
        msg,
        "new",
        new Date().toISOString()
      )
      .run();
    queueAdminPush(ctx, env, {
      title: "New Message on Granshi",
      body: `${name}: ${subject || msg.slice(0, 90)}`,
      url: "/admin#messages",
      tag: "granshi-contact-" + (insertedMsg?.meta?.last_row_id || Date.now())
    });
    // Contact Us submissions belong only to the Messages module.
    // Do not forward them into the real info@ mailbox.
    return json({ ok: true });
  }

  if (p === "/api/setup/status" && method === "GET") {
    const x = await env.DB.prepare("SELECT COUNT(*) AS n FROM admins").first();
    return json({ initialized: (x?.n || 0) > 0 });
  }
  if (p === "/api/setup" && method === "POST") {
    const x = await body(req);
    const count = await env.DB.prepare(
      "SELECT COUNT(*) AS n FROM admins"
    ).first();
    if ((count?.n || 0) > 0)
      return json({ error: "Admin already initialized." }, 409);
    if (!env.SETUP_TOKEN || x.setupToken !== env.SETUP_TOKEN)
      return json({ error: "Invalid setup token." }, 403);
    if (!x.email || !x.password || String(x.password).length < 12)
      return json({ error: "Email + password (12+) required." }, 400);
    const h = await passwordHash(String(x.password));
    await env.DB.prepare(
      "INSERT INTO admins(email,salt,password_hash,created_at) VALUES(?,?,?,?)"
    )
      .bind(
        String(x.email).toLowerCase(),
        h.salt,
        h.hash,
        new Date().toISOString()
      )
      .run();
    return json({ ok: true }, 200, {
      "set-cookie": sessionCookie(
        await sessionToken(env, String(x.email).toLowerCase())
      ),
    });
  }
  if (p === "/api/admin/recover-lock" && method === "POST") {
    const x = await body(req);
    if (!env.SETUP_TOKEN || x.setupToken !== env.SETUP_TOKEN) return json({ error: "Invalid recovery token." }, 403);
    const email = String(x.email || "").trim().toLowerCase();
    const a = await env.DB.prepare("SELECT email,locked_at,recovery_authorized FROM admins WHERE email=?").bind(email).first();
    if (!a || !a.locked_at || Number(a.recovery_authorized) !== 1) return json({ error: "Run the one-time D1 recovery authorization SQL first." }, 409);
    await env.DB.prepare("UPDATE admins SET failed_login_attempts=0,locked_at=NULL,recovery_authorized=0,session_version=session_version+1 WHERE email=?").bind(email).run();
    return json({ ok: true, message: "Admin unlocked. All previous sessions have been revoked." });
  }
  if (p === "/api/auth/login" && method === "POST") {
    const x = await body(req);
    const email = String(x.email || "").trim().toLowerCase();
    const a = await env.DB.prepare("SELECT email,salt,password_hash,failed_login_attempts,locked_at FROM admins WHERE email=?").bind(email).first();
    if (!a) return json({ error: "Incorrect email or password." }, 401);
    if (a.locked_at || Number(a.failed_login_attempts || 0) >= 5)
      return json({ error: "Admin account is locked. Use the secure recovery procedure." }, 423);
    const valid = await verifyPassword(String(x.password || ""), a.salt, a.password_hash);
    if (!valid) {
      const result = await env.DB.prepare("UPDATE admins SET failed_login_attempts=failed_login_attempts+1, locked_at=CASE WHEN failed_login_attempts+1>=5 THEN CURRENT_TIMESTAMP ELSE locked_at END WHERE email=? RETURNING failed_login_attempts,locked_at").bind(email).first();
      const attempts = Number(result?.failed_login_attempts || 1);
      const ip = String(req.headers.get("CF-Connecting-IP") || "Unavailable").slice(0,100);
      const ua = String(req.headers.get("User-Agent") || "Unavailable").slice(0,500);
      const stamp = new Date().toISOString();
      let alertResult = { sent: false, error: "Alert threshold not reached." };
      if (attempts === 4) {
        const cfg = await getSettings(env);
        const alertTo = String(cfg.security_alert_email || cfg.contact_email || a.email || "").trim();
        alertResult = await sendEmail(env, {
          to: alertTo,
          subject: "Granshi Admin security alert: failed login",
          html: "<p>Four failed Admin login attempts detected.</p><p>Time (UTC): "+escapeHtml(stamp)+"</p><p>IP: "+escapeHtml(ip)+"</p><p>Browser/device: "+escapeHtml(ua)+"</p><p>Failed attempts: 4 of 5. Account is not yet locked.</p><p>No password or session token is included.</p>"
        });
      }
      await env.DB.prepare("INSERT INTO admin_security_events(event_type,attempt_count,ip_address,user_agent,email_alert_status,email_alert_error,created_at) VALUES(?,?,?,?,?,?,?)")
        .bind("failed_login",attempts,ip,ua,attempts===4?(alertResult.sent?"sent":"failed"):"not_due",attempts===4?String(alertResult.error||"").slice(0,500):null,stamp).run();
      if (attempts >= 5) return json({ error: "Admin account locked after five failed attempts." }, 423);
      if (attempts === 3) return json({ error: "Incorrect password. Final warning: one more failed attempt will lock the Admin account." }, 401);
      return json({ error: "Incorrect email or password." }, 401);
    }
    if (!String(a.password_hash || "").startsWith("v2:")) {
      const upgraded = await passwordHash(String(x.password || ""));
      await env.DB.prepare("UPDATE admins SET failed_login_attempts=0,salt=?,password_hash=? WHERE email=?").bind(upgraded.salt, upgraded.hash, email).run();
    } else {
      await env.DB.prepare("UPDATE admins SET failed_login_attempts=0 WHERE email=?").bind(email).run();
    }
    return json({ ok: true }, 200, { "set-cookie": sessionCookie(await sessionToken(env, a.email)) });
  }
  if (p === "/api/auth/logout" && method === "POST")
    return json({ ok: true }, 200, { "set-cookie": clearCookie });

  const who = await auth(req, env);
  if (!who) return json({ error: "Please log in." }, 401);
  if (p === "/api/auth/me") return json({ email: who });

  if (p === "/api/admin/messages/attachment" && method === "GET") {
    const key = String(u.searchParams.get("key") || "");
    if (!key.startsWith("inbound/") || key.includes("..")) return json({ error: "Invalid attachment." }, 400);
    if (!env.MEDIA) return json({ error: "Storage unavailable." }, 503);
    const object = await env.MEDIA.get(key);
    if (!object) return json({ error: "Attachment not found." }, 404);
    const headers = new Headers();
    object.writeHttpMetadata(headers);
    headers.set("cache-control", "private, no-store");
    headers.set("content-disposition", "attachment; filename*=UTF-8''" + encodeURIComponent(key.split("/").pop()));
    return new Response(object.body, { headers });
  }


  if (p === "/api/admin/diagnostics/status" && method === "GET") return json(await diagnosisStateResponse(env));
  if (p === "/api/admin/diagnostics/start" && method === "POST") {
    const current=await env.DB.prepare("SELECT status FROM diagnostics_state WHERE id=1").first();
    if(current?.status!=="running") await createDiagnosisRun(env,"manual");
    const state=await advanceDiagnosis(env);
    return json({ok:true,...await diagnosisStateResponse(env)});
  }
  if (p === "/api/admin/diagnostics/continue" && method === "POST") {
    const state=await advanceDiagnosis(env);
    return json({ok:true,...await diagnosisStateResponse(env)});
  }
  if (p === "/api/admin/pending-work" && method === "GET") {
    const items=(await env.DB.prepare("SELECT * FROM pending_work_items ORDER BY status ASC,sort_order ASC,id ASC").all()).results||[];
    return json({items,total:items.length,success:items.filter(x=>x.status==="success").length,remaining:items.filter(x=>x.status!=="success").length});
  }
  if (p === "/api/admin/pending-work" && method === "POST") {
    const x=await body(req),title=String(x.title||"").trim().slice(0,240);
    if(!title) return json({error:"Task title is required."},400);
    await env.DB.prepare("INSERT INTO pending_work_items(title,created_at,sort_order) VALUES(?,?,?)").bind(title,new Date().toISOString(),Date.now()).run();
    return json({ok:true});
  }
  if (p.match(/^\/api\/admin\/pending-work\/\d+\/complete$/) && method === "POST") {
    const id=Number(p.split("/")[4]);
    const r=await env.DB.prepare("UPDATE pending_work_items SET status='success',completed_at=? WHERE id=?").bind(new Date().toISOString(),id).run();
    if(!r.meta?.changes) return json({error:"Task not found."},404);
    return json({ok:true});
  }
  if (p.match(/^\/api\/admin\/pending-work\/\d+$/) && method === "DELETE") {
    const id=Number(p.split("/").pop());
    const r=await env.DB.prepare("DELETE FROM pending_work_items WHERE id=? AND status='success'").bind(id).run();
    if(!r.meta?.changes) return json({error:"Only completed tasks can be deleted."},400);
    return json({ok:true});
  }

  // Admin security audit log & session revocation
  if (p === "/api/admin/security/events" && method === "GET") {
    const events = await safeAll(env, "SELECT id,event_type,attempt_count,ip_address,user_agent,email_alert_status,email_alert_error,created_at FROM admin_security_events ORDER BY created_at DESC, id DESC LIMIT 100");
    const adminInfo = await env.DB.prepare("SELECT email,failed_login_attempts,session_version,created_at FROM admins WHERE email=?").bind(who).first();
    return json({ events, admin: adminInfo });
  }
  if (p === "/api/admin/security/revoke-sessions" && method === "POST") {
    await env.DB.prepare("UPDATE admins SET session_version=session_version+1 WHERE email=?").bind(who).run();
    return json({ ok: true }, 200, { "set-cookie": clearCookie });
  }

  // Cross-device synced email drafts (auto-creates table if migration 0011 has not yet been applied)
  if (p.startsWith("/api/admin/email/drafts")) {
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS email_drafts (id TEXT PRIMARY KEY, recipient TEXT NOT NULL DEFAULT '', subject TEXT NOT NULL DEFAULT '', body TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL)").run();
    if (p === "/api/admin/email/drafts" && method === "GET") {
      const drafts = await safeAll(env, "SELECT id,recipient AS 'to',subject,body,updated_at AS saved_at FROM email_drafts ORDER BY updated_at DESC LIMIT 100");
      return json(drafts);
    }
    if (p === "/api/admin/email/drafts" && method === "POST") {
      const x = await body(req);
      const id = String(x.id || ("draft-" + Date.now())).slice(0, 100);
      const recipient = String(x.to || "").trim().slice(0, 180);
      const subject = String(x.subject || "").trim().slice(0, 200);
      const textBody = String(x.body || "").slice(0, 20000);
      const now = new Date().toISOString();
      await env.DB.prepare("INSERT INTO email_drafts(id,recipient,subject,body,updated_at) VALUES(?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET recipient=excluded.recipient,subject=excluded.subject,body=excluded.body,updated_at=excluded.updated_at")
        .bind(id, recipient, subject, textBody, now).run();
      return json({ ok: true, id, saved_at: now });
    }
    if (p.startsWith("/api/admin/email/drafts/") && method === "DELETE") {
      const id = decodeURIComponent(p.slice("/api/admin/email/drafts/".length));
      await env.DB.prepare("DELETE FROM email_drafts WHERE id=?").bind(id).run();
      return json({ ok: true });
    }
  }

  // Admin: Knowledge Q&A store & external link inspector
  if (p === "/api/admin/qa/stats" && method === "GET") {
    await ensureQaPopulated(env);
    const qCnt = await env.DB.prepare("SELECT COUNT(*) AS n FROM site_qa_index").first();
    const pCnt = await env.DB.prepare("SELECT COUNT(DISTINCT page_slug) AS n FROM site_qa_index WHERE page_slug<>'_site_profile'").first();
    return json({ questions: Number(qCnt?.n || 0), pages: Number(pCnt?.n || 0) });
  }
  if (p === "/api/admin/qa/rebuild" && method === "POST") {
    const result = await rebuildAllQa(env);
    return json({ ok: true, ...result });
  }
  if (p === "/api/admin/links/inspect" && method === "POST") {
    const x = await body(req);
    const rawUrl = String(x.url || "").trim();
    let parsed;
    try { parsed = new URL(rawUrl); } catch { return json({ error: "Enter a valid http:// or https:// URL." }, 400); }
    if (!["http:", "https:"].includes(parsed.protocol) || isDisallowedHost(parsed.hostname)) {
      return json({ error: "Only public http/https website URLs are allowed." }, 400);
    }
    let title = parsed.hostname.replace(/^www\./, "");
    let description = "";
    let ogImage = "";
    try {
      const resp = await fetch(parsed.toString(), {
        headers: { "user-agent": "GranshiBot/1.0 (+https://gopalkoirala.com.np)", accept: "text/html,application/xhtml+xml" },
        redirect: "follow",
        signal: AbortSignal.timeout(6000)
      });
      if (resp.ok && (resp.headers.get("content-type") || "").includes("text/html")) {
        const html = (await resp.text()).slice(0, 400000);
        const tMatch = html.match(/<meta[^>]+(?:property|name)=["'](?:og:title|twitter:title)["'][^>]+content=["']([^"']+)/i)
          || html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
        const dMatch = html.match(/<meta[^>]+(?:property|name)=["'](?:og:description|description|twitter:description)["'][^>]+content=["']([^"']+)/i);
        const iMatch = html.match(/<meta[^>]+(?:property|name)=["'](?:og:image|twitter:image)["'][^>]+content=["']([^"']+)/i);
        if (tMatch?.[1]) title = decodeBasicEntities(tMatch[1]).slice(0, 120);
        if (dMatch?.[1]) description = decodeBasicEntities(dMatch[1]).slice(0, 320);
        if (iMatch?.[1]) {
          try {
            const absImg = new URL(iMatch[1], parsed.origin);
            if (["http:", "https:"].includes(absImg.protocol) && !isDisallowedHost(absImg.hostname)) {
              ogImage = absImg.toString();
            }
          } catch {}
        }
      }
    } catch {}

    let generatedThumb = "";
    const thumbSlug = slugify(x.slug || title || parsed.hostname) || ("app-" + Date.now());
    if (env.MEDIA) {
      const svg = makeLinkThumbnailSvg(title, parsed.hostname);
      const key = `thumbs/${thumbSlug}.svg`;
      await env.MEDIA.put(key, svg, { httpMetadata: { contentType: "image/svg+xml; charset=utf-8" } });
      generatedThumb = `/media/${key}`;
    }
    return json({
      ok: true,
      url: parsed.toString(),
      domain: parsed.hostname,
      title,
      description,
      og_image: ogImage,
      generated_thumb: generatedThumb,
      recommended_thumb: ogImage || generatedThumb
    });
  }

  if (p === "/api/admin/translate" && method === "POST") {
    const x = await body(req);
    const text = String(x.text || "").trim().slice(0, 1500);
    const sl = x.source === "ne" ? "ne" : "en";
    const tl = x.target === "en" ? "en" : "ne";
    if (!text || sl === tl) return json({ translated: text, source: sl, target: tl });
    try {
      const r = await fetch(
        `https://translate.googleapis.com/translate_a/single?client=gtx&sl=${sl}&tl=${tl}&dt=t&q=${encodeURIComponent(text)}`,
        {
          headers: { "user-agent": "Mozilla/5.0 (compatible; GranshiCMS/1.0)" },
          signal: AbortSignal.timeout(4500)
        }
      );
      if (r.ok) {
        const data = await r.json();
        const translated = Array.isArray(data?.[0])
          ? data[0].map((part) => (Array.isArray(part) ? String(part[0] || "") : "")).join("").trim()
          : "";
        if (translated) return json({ ok: true, translated, source: sl, target: tl });
      }
    } catch {}
    return json({ ok: false, error: "Translation service temporarily unavailable.", translated: "" }, 503);
  }

  if (p === "/api/admin/notifications" && method === "GET") {
    const contactRows = await safeAll(
      env,
      "SELECT m.id,m.name,m.email,m.subject,m.body,m.created_at,'contact' AS kind FROM messages m LEFT JOIN admin_message_reads r ON r.message_id=m.id AND r.admin_email=? WHERE r.message_id IS NULL AND (m.reply_text IS NULL OR (m.reply_text NOT LIKE ? AND m.reply_text NOT LIKE ?)) ORDER BY m.created_at DESC LIMIT 10",
      who, '{"inbound":true%', '{"outbound":true%'
    );
    const emailRows = await safeAll(
      env,
      "SELECT m.id,m.name,m.email,m.subject,m.body,m.created_at,'email' AS kind FROM messages m JOIN inbound_email_events e ON e.message_id=m.id LEFT JOIN admin_message_reads r ON r.message_id=m.id AND r.admin_email=? WHERE r.message_id IS NULL AND m.reply_text LIKE ? AND m.subject NOT LIKE '[Granshi]%' ORDER BY m.created_at DESC LIMIT 10",
      who, '{"inbound":true%'
    );
    const contactUnread = await env.DB.prepare(
      "SELECT COUNT(*) AS n FROM messages m LEFT JOIN admin_message_reads r ON r.message_id=m.id AND r.admin_email=? WHERE r.message_id IS NULL AND (m.reply_text IS NULL OR (m.reply_text NOT LIKE ? AND m.reply_text NOT LIKE ?))"
    ).bind(who,'{"inbound":true%','{"outbound":true%').first();
    const emailUnread = await env.DB.prepare(
      "SELECT COUNT(*) AS n FROM messages m JOIN inbound_email_events e ON e.message_id=m.id LEFT JOIN admin_message_reads r ON r.message_id=m.id AND r.admin_email=? WHERE r.message_id IS NULL AND m.reply_text LIKE ? AND m.subject NOT LIKE '[Granshi]%'"
    ).bind(who,'{"inbound":true%').first();
    const merged = [...contactRows, ...emailRows]
      .sort((a, b) => String(b.created_at || "").localeCompare(String(a.created_at || "")))
      .slice(0, 10)
      .map((item) => ({
        id: item.id,
        kind: item.kind,
        sender: item.name || item.email || "Visitor",
        subject: item.subject || "(no subject)",
        preview: String(item.body || "").slice(0, 100),
        created_at: item.created_at
      }));
    const um = Number(contactUnread?.n || 0);
    const ue = Number(emailUnread?.n || 0);
    await ensureHubTables(env);
    const hubUnreadRow = await env.DB.prepare("SELECT COUNT(*) AS n FROM hub_events WHERE status='unread'").first().catch(() => ({ n: 0 }));
    const uh = Number(hubUnreadRow?.n || 0);
    const hubRows = await safeAll(
      env,
      "SELECT id,app_id,event_type,severity,title,body,sender_name,created_at FROM hub_events WHERE status='unread' ORDER BY created_at DESC LIMIT 6"
    );
    const hubMapped = hubRows.map((h) => ({
      id: "hub-" + h.id,
      kind: "hub",
      app_id: h.app_id,
      severity: h.severity,
      sender: `[${h.app_id}] ${h.sender_name || h.event_type}`,
      subject: h.title,
      preview: String(h.body || "").slice(0, 100),
      created_at: h.created_at,
    }));
    const allLatest = [...merged, ...hubMapped]
      .sort((a, b) => String(b.created_at || "").localeCompare(String(a.created_at || "")))
      .slice(0, 10);
    return json({
      unread_messages: um,
      unread_emails: ue,
      unread_hub_events: uh,
      total_unread: um + ue + uh,
      latest_items: allLatest
    });
  }

  if (p === "/api/admin/push/status" && method === "GET") {
    await ensurePushTable(env);
    const cfg = getVapidConfig(env);
    const row = await env.DB.prepare("SELECT COUNT(*) AS n FROM push_subscriptions").first().catch(() => ({ n: 0 }));
    return json({
      configured: cfg.configured,
      publicKey: cfg.publicKey,
      subject: cfg.subject,
      subscriptionCount: Number(row?.n || 0)
    });
  }
  if (p === "/api/admin/push/subscribe" && method === "POST") {
    await ensurePushTable(env);
    const x = await body(req);
    const endpoint = String(x.endpoint || "").trim();
    const p256dh = String(x.keys?.p256dh || "").trim();
    const authKey = String(x.keys?.auth || "").trim();
    if (!isSafePushEndpoint(endpoint)) return json({ error: "Valid HTTPS push endpoint required." }, 400);
    try {
      const pub = unb64(p256dh);
      const authBytes = unb64(authKey);
      if (pub.length !== 65 || pub[0] !== 4 || authBytes.length !== 16) {
        return json({ error: "Invalid browser push encryption keys." }, 400);
      }
    } catch {
      return json({ error: "Malformed push encryption keys." }, 400);
    }
    const now = new Date().toISOString();
    const ua = String(req.headers.get("user-agent") || "").slice(0, 200);
    await env.DB.prepare(
      "INSERT INTO push_subscriptions(admin_email,endpoint,p256dh,auth,user_agent,created_at,updated_at) VALUES(?,?,?,?,?,?,?) ON CONFLICT(endpoint) DO UPDATE SET admin_email=excluded.admin_email,p256dh=excluded.p256dh,auth=excluded.auth,user_agent=excluded.user_agent,updated_at=excluded.updated_at"
    ).bind(who, endpoint, p256dh, authKey, ua, now, now).run();
    return json({ ok: true });
  }
  if (p === "/api/admin/push/unsubscribe" && method === "POST") {
    await ensurePushTable(env);
    const x = await body(req);
    const endpoint = String(x.endpoint || "").trim();
    if (endpoint) {
      await env.DB.prepare("DELETE FROM push_subscriptions WHERE endpoint=?").bind(endpoint).run();
    }
    return json({ ok: true });
  }
  if (p === "/api/admin/push/test" && method === "POST") {
    const cfg = getVapidConfig(env);
    if (!cfg.configured) return json({ error: "VAPID_PUBLIC_KEY and VAPID_PRIVATE_KEY secrets are not configured yet." }, 400);
    const res = await notifyAdminsPush(env, {
      title: "Granshi Background Push Ready ✓",
      body: "Alerts will arrive even when the browser or app is closed.",
      url: "/admin#messages",
      tag: "granshi-push-test"
    });
    return json({ ok: res.sent > 0, ...res });
  }

  if (p === "/api/admin/overview") {
    const pub = await allPublic(env);
    await ensureQaPopulated(env);
    await ensureHubTables(env);
    const qaCnt = await env.DB.prepare("SELECT COUNT(*) AS n FROM site_qa_index").first().catch(() => ({ n: 0 }));
    const contactUnread = await env.DB.prepare(
      "SELECT COUNT(*) AS n FROM messages m LEFT JOIN admin_message_reads r ON r.message_id=m.id AND r.admin_email=? WHERE r.message_id IS NULL AND (m.reply_text IS NULL OR (m.reply_text NOT LIKE ? AND m.reply_text NOT LIKE ?))"
    ).bind(who,'{"inbound":true%','{"outbound":true%').first();
    const emailUnread = await env.DB.prepare(
      "SELECT COUNT(*) AS n FROM messages m JOIN inbound_email_events e ON e.message_id=m.id LEFT JOIN admin_message_reads r ON r.message_id=m.id AND r.admin_email=? WHERE r.message_id IS NULL AND m.reply_text LIKE ? AND m.subject NOT LIKE '[Granshi]%'"
    ).bind(who,'{"inbound":true%').first();
    const appRows = await safeAll(env, "SELECT * FROM connected_apps ORDER BY is_builtin DESC, name ASC");
    const hubUnreadRow = await env.DB.prepare("SELECT COUNT(*) AS n FROM hub_events WHERE status='unread'").first().catch(() => ({ n: 0 }));
    const unreadByAppRows = await safeAll(env, "SELECT app_id, COUNT(*) AS n FROM hub_events WHERE status='unread' GROUP BY app_id");
    const unreadMap = {};
    for (const r of unreadByAppRows) unreadMap[r.app_id] = Number(r.n || 0);
    const pendingCommentsRow = await env.DB.prepare("SELECT COUNT(*) AS n FROM comments WHERE status='pending'").first().catch(() => ({ n: 0 }));
    return json({
      email: who,
      new_messages: contactUnread?.n || 0,
      unread_emails: emailUnread?.n || 0,
      unread_hub_events: Number(hubUnreadRow?.n || 0),
      pending_comments: Number(pendingCommentsRow?.n || 0),
      qa_count: Number(qaCnt?.n || 0),
      apps: appRows.map((r) => adminAppRow(r, unreadMap)),
      ...pub
    });
  }

  // ---- Granshi Central Admin: Connected Apps Hub & Unified Event Stream ----
  if (p === "/api/admin/apps" && method === "GET") {
    await ensureHubTables(env);
    const appRows = await safeAll(env, "SELECT * FROM connected_apps ORDER BY is_builtin DESC, name ASC");
    const unreadByAppRows = await safeAll(env, "SELECT app_id, COUNT(*) AS n FROM hub_events WHERE status='unread' GROUP BY app_id");
    const unreadMap = {};
    for (const r of unreadByAppRows) unreadMap[r.app_id] = Number(r.n || 0);
    const pageCnt = await env.DB.prepare("SELECT COUNT(*) AS n FROM pages WHERE published=1").first().catch(() => ({ n: 0 }));
    const deptCnt = await env.DB.prepare("SELECT COUNT(*) AS n FROM departments WHERE visible=1").first().catch(() => ({ n: 0 }));
    const cmtCnt = await env.DB.prepare("SELECT COUNT(*) AS n FROM comments WHERE status='pending'").first().catch(() => ({ n: 0 }));
    const availablePages = await safeAll(env, "SELECT slug,title_en,title_ne FROM pages WHERE published=1 ORDER BY updated_at DESC LIMIT 200");
    return json({
      apps: appRows.map((r) => adminAppRow(r, unreadMap)),
      bridge_secret_configured: Boolean(String(env.GRANSHI_BRIDGE_SECRET || "").trim()),
      granshi_stats: {
        published_pages: Number(pageCnt?.n || 0),
        departments: Number(deptCnt?.n || 0),
        pending_comments: Number(cmtCnt?.n || 0),
      },
      available_pages: availablePages,
    });
  }

  if (p === "/api/admin/apps" && method === "POST") {
    await ensureHubTables(env);
    const x = await body(req);
    const appId = normalizeHubAppId(x.app_id || x.name || "");
    const name = String(x.name || "").trim().slice(0, 80);
    if (!appId || !name) return json({ error: "App ID and Name are required." }, 400);
    const appType = HUB_APP_TYPES.has(String(x.app_type || "").toLowerCase()) ? String(x.app_type).toLowerCase() : "web";
    const pageSlug = slugify(x.page_slug || "").slice(0, 120);
    const baseUrl = String(x.base_url || "").trim().slice(0, 300);
    const healthUrl = String(x.health_url || "").trim().slice(0, 300);
    const adminApiUrl = String(x.admin_api_url || "").trim().slice(0, 300);
    const notes = String(x.notes || "").trim().slice(0, 600);
    const enabled = x.enabled === false || x.enabled === 0 ? 0 : 1;
    const descriptionEn = String(x.description_en ?? "").trim().slice(0, 600);
    const descriptionNe = String(x.description_ne ?? "").trim().slice(0, 600);
    const iconUrl = String(x.icon_url ?? "").trim().slice(0, 400);
    const showInPublic = x.show_in_public === false || x.show_in_public === 0 || x.show_in_public === "0" ? 0 : 1;
    const sortOrder = Number.isFinite(Number(x.sort_order)) ? Math.round(Number(x.sort_order)) : 0;
    const apkUrl = String(x.apk_url ?? "").trim().slice(0, 400);
    const latestVersion = String(x.latest_version ?? "").trim().slice(0, 40);
    if (apkUrl && !sanitizePublicAppConfigUrl(apkUrl)) return json({ error: "APK / Download URL must be a valid https://, http://, or /path URL." }, 400);
    if (apkUrl && isSelfDownloadRedirectUrl(apkUrl, appId, u.origin)) {
      return json({ error: `Do not paste /download/${appId} here (it causes a redirect loop). Paste the real .apk source URL (e.g. GitHub Release or R2 .apk link).` }, 400);
    }
    if (iconUrl && !sanitizePublicAppConfigUrl(iconUrl)) return json({ error: "Icon URL must be a valid https://, http://, or /path URL." }, 400);
    if (!isSafeExternalHttpsUrl(baseUrl, true)) return json({ error: "Base URL must be a valid public https:// URL." }, 400);
    if (!isSafeExternalHttpsUrl(healthUrl, true)) return json({ error: "Health URL must be a valid public https:// URL." }, 400);
    if (!isSafeExternalHttpsUrl(adminApiUrl, true)) return json({ error: "Admin Bridge URL must be a valid public https:// URL." }, 400);
    const now = new Date().toISOString();
    const existing = await env.DB.prepare("SELECT * FROM connected_apps WHERE app_id=?").bind(appId).first();
    const createOnly = x.create_only === true || x.create_only === 1 || x.create_only === "1";
    const reservedAppIds = new Set(["apps", "admin", "api", "download", "legal", "media", "sitemap", "robots", "games"]);
    if (!existing && reservedAppIds.has(appId)) {
      return json({ error: `App ID "${appId}" is reserved by the website. Choose another ID (e.g. ${appId}-app).` }, 400);
    }
    if (existing && createOnly) {
      return json({ error: `App ID "${appId}" already exists (${existing.name}). Pick a different ID or open the existing app to edit it.` }, 409);
    }
    if (existing) {
      await env.DB.prepare(
        "UPDATE connected_apps SET name=?, app_type=?, page_slug=?, base_url=?, health_url=?, admin_api_url=?, notes=?, description_en=?, description_ne=?, icon_url=?, show_in_public=?, sort_order=?, apk_url=?, latest_version=?, enabled=?, updated_at=? WHERE app_id=?"
      ).bind(
        name,
        existing.is_builtin ? "website" : appType,
        pageSlug,
        baseUrl,
        healthUrl,
        adminApiUrl,
        notes,
        x.description_en !== undefined ? descriptionEn : (existing.description_en || ""),
        x.description_ne !== undefined ? descriptionNe : (existing.description_ne || ""),
        x.icon_url !== undefined ? iconUrl : (existing.icon_url || ""),
        x.show_in_public !== undefined ? showInPublic : (existing.show_in_public === undefined ? 1 : Number(existing.show_in_public)),
        x.sort_order !== undefined ? sortOrder : Number(existing.sort_order || 0),
        x.apk_url !== undefined ? apkUrl : (existing.apk_url || ""),
        x.latest_version !== undefined ? latestVersion : (existing.latest_version || ""),
        existing.is_builtin ? 1 : enabled,
        now,
        appId
      ).run();
      await logHubAudit(env, who, appId, "update_app", `Updated app profile: ${name}`);
      const updated = await env.DB.prepare("SELECT * FROM connected_apps WHERE app_id=?").bind(appId).first();
      return json({ ok: true, created: false, app: adminAppRow(updated) });
    }
    const { secret, prefix } = generateHubSecret();
    const secretHash = await sha256HexStr(secret);
    await env.DB.prepare(
      "INSERT INTO connected_apps(app_id,name,app_type,page_slug,base_url,health_url,admin_api_url,secret_prefix,secret_hash,enabled,is_builtin,status,notes,description_en,description_ne,icon_url,show_in_public,sort_order,apk_url,latest_version,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,0,'pending',?,?,?,?,?,?,?,?,?,?)"
    ).bind(appId, name, appType, pageSlug, baseUrl, healthUrl, adminApiUrl, prefix, secretHash, enabled, notes, descriptionEn, descriptionNe, iconUrl, showInPublic, sortOrder, apkUrl, latestVersion, now, now).run();
    await logHubAudit(env, who, appId, "create_app", `Connected new app: ${name} (${appType})`);
    const created = await env.DB.prepare("SELECT * FROM connected_apps WHERE app_id=?").bind(appId).first();
    return json({ ok: true, created: true, app: adminAppRow(created), secret_once: secret });
  }

  if (p === "/api/admin/apps/broadcast-notice" && method === "POST") {
    await ensureHubTables(env);
    const x = await body(req);
    const clear = x.clear === true || x.clear === 1 || x.clear === "1";
    const noticeEn = clear ? "" : String(x.notice_en || "").trim().slice(0, 600);
    const noticeNe = clear ? "" : String(x.notice_ne || "").trim().slice(0, 600);
    const noticeHtml = clear ? "" : sanitizeBannerHtml(x.notice_html || "");
    const noticeLevel = HUB_NOTICE_LEVELS.has(String(x.notice_level || "")) ? String(x.notice_level) : "info";
    if (!clear && !noticeEn && !noticeNe && !noticeHtml) {
      return json({ error: "Enter a notice message or Custom HTML banner, or choose Clear." }, 400);
    }
    const targetAll = x.target === "all" || !Array.isArray(x.app_ids) || !x.app_ids.length;
    const now = new Date().toISOString();
    let updatedCount = 0;
    if (targetAll) {
      const r = await env.DB.prepare(
        "UPDATE connected_apps SET notice_en=?, notice_ne=?, notice_html=?, notice_level=?, updated_at=? WHERE enabled=1"
      ).bind(noticeEn, noticeNe, noticeHtml, noticeLevel, now).run();
      updatedCount = Number(r?.meta?.changes || 0);
    } else {
      const ids = [...new Set(x.app_ids.map(normalizeHubAppId).filter(Boolean))].slice(0, 100);
      for (const id of ids) {
        const r = await env.DB.prepare(
          "UPDATE connected_apps SET notice_en=?, notice_ne=?, notice_html=?, notice_level=?, updated_at=? WHERE app_id=?"
        ).bind(noticeEn, noticeNe, noticeHtml, noticeLevel, now, id).run();
        updatedCount += Number(r?.meta?.changes || 0);
      }
    }
    await logHubAudit(env, who, "all", clear ? "clear_notice" : "broadcast_notice", `${clear ? "Cleared" : "Broadcasted"} ${noticeLevel} notice across ${updatedCount} app(s)`);
    let syncRows = [];
    if (targetAll) {
      syncRows = await safeAll(env, "SELECT * FROM connected_apps WHERE enabled=1 AND is_builtin=0 AND admin_api_url!=''");
    } else {
      const ids = [...new Set(x.app_ids.map(normalizeHubAppId).filter(Boolean))].slice(0, 100);
      if (ids.length) {
        const qMarks = ids.map(() => "?").join(",");
        syncRows = await safeAll(env, `SELECT * FROM connected_apps WHERE app_id IN (${qMarks}) AND enabled=1 AND is_builtin=0 AND admin_api_url!=''`, ...ids);
      }
    }
    notifyAppsConfigSync(env, ctx, syncRows);
    return json({ ok: true, updated: updatedCount, cleared: clear });
  }

  const rotateMatch = p.match(/^\/api\/admin\/apps\/([a-z0-9-]+)\/rotate-secret$/);
  if (rotateMatch && method === "POST") {
    await ensureHubTables(env);
    const appId = normalizeHubAppId(rotateMatch[1]);
    const existing = await env.DB.prepare("SELECT * FROM connected_apps WHERE app_id=?").bind(appId).first();
    if (!existing) return json({ error: "App not found." }, 404);
    if (existing.is_builtin) return json({ error: "Built-in Granshi app does not use an external bridge secret." }, 400);
    const { secret, prefix } = generateHubSecret();
    const secretHash = await sha256HexStr(secret);
    const now = new Date().toISOString();
    await env.DB.prepare("UPDATE connected_apps SET secret_prefix=?, secret_hash=?, updated_at=? WHERE app_id=?")
      .bind(prefix, secretHash, now, appId).run();
    await logHubAudit(env, who, appId, "rotate_secret", `Rotated Hub secret for ${existing.name}`);
    return json({ ok: true, secret_prefix: prefix, secret_once: secret });
  }

  const cfgMatch = p.match(/^\/api\/admin\/apps\/([a-z0-9-]+)\/config$/);
  if (cfgMatch && method === "POST") {
    await ensureHubTables(env);
    const appId = normalizeHubAppId(cfgMatch[1]);
    const existing = await env.DB.prepare("SELECT * FROM connected_apps WHERE app_id=?").bind(appId).first();
    if (!existing) return json({ error: "App not found." }, 404);
    const x = await body(req);
    const apkUrl = String(x.apk_url ?? existing.apk_url).trim().slice(0, 400);
    if (apkUrl && !sanitizePublicAppConfigUrl(apkUrl)) {
      return json({ error: "APK / Download URL must be a valid https://, http://, or /path URL." }, 400);
    }
    if (apkUrl && isSelfDownloadRedirectUrl(apkUrl, appId, u.origin)) {
      return json({ error: `Do not paste /download/${appId} here (it causes a redirect loop). Paste the real .apk source URL (e.g. GitHub Release or R2 .apk link).` }, 400);
    }
    const noticeEn = String(x.notice_en ?? existing.notice_en).trim().slice(0, 600);
    const noticeNe = String(x.notice_ne ?? existing.notice_ne).trim().slice(0, 600);
    const noticeHtml = x.notice_html !== undefined
      ? sanitizeBannerHtml(x.notice_html)
      : sanitizeBannerHtml(existing.notice_html || "");
    const noticeLevel = HUB_NOTICE_LEVELS.has(String(x.notice_level || "")) ? String(x.notice_level) : (existing.notice_level || "info");
    const hasMaintParam = x.maintenance_mode !== undefined;
    const maintenanceMode = hasMaintParam
      ? (x.maintenance_mode === true || x.maintenance_mode === 1 || x.maintenance_mode === "1" ? 1 : 0)
      : (existing.maintenance_mode ? 1 : 0);
    // Turning Maintenance OFF automatically clears maintenance messages while leaving general Broadcast Notice intact.
    const maintenanceMsgEn = (hasMaintParam && maintenanceMode === 0)
      ? ""
      : String(x.maintenance_msg_en ?? existing.maintenance_msg_en).trim().slice(0, 500);
    const maintenanceMsgNe = (hasMaintParam && maintenanceMode === 0)
      ? ""
      : String(x.maintenance_msg_ne ?? existing.maintenance_msg_ne).trim().slice(0, 500);
    let configJsonStr = existing.config_json || "{}";
    if (x.config_json !== undefined) {
      try {
        const parsed = typeof x.config_json === "string" ? JSON.parse(x.config_json || "{}") : x.config_json;
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          return json({ error: "Custom config JSON must be a valid JSON object ({})." }, 400);
        }
        configJsonStr = JSON.stringify(parsed).slice(0, 8000);
      } catch {
        return json({ error: "Invalid JSON syntax in custom config." }, 400);
      }
    }
    const descriptionEn = String(x.description_en ?? existing.description_en ?? "").trim().slice(0, 1600);
    const descriptionNe = String(x.description_ne ?? existing.description_ne ?? "").trim().slice(0, 1600);
    const showInPublic = x.show_in_public !== undefined
      ? (x.show_in_public === true || x.show_in_public === 1 || x.show_in_public === "1" ? 1 : 0)
      : (existing.show_in_public === undefined ? 1 : Number(existing.show_in_public));
    const sortOrder = x.sort_order !== undefined && Number.isFinite(Number(x.sort_order))
      ? Math.round(Number(x.sort_order))
      : Number(existing.sort_order || 0);
    const playStoreUrl = String(x.play_store_url ?? existing.play_store_url ?? "").trim().slice(0, 400);
    if (playStoreUrl && !sanitizePublicAppConfigUrl(playStoreUrl)) {
      return json({ error: "Play Store URL must be a valid https:// URL." }, 400);
    }
    const privacyUrl = String(x.privacy_url ?? existing.privacy_url ?? "").trim().slice(0, 400);
    if (privacyUrl && !sanitizePublicAppConfigUrl(privacyUrl)) {
      return json({ error: "Privacy Policy URL must be a valid https:// or /path URL." }, 400);
    }
    const category = String(x.category ?? existing.category ?? "Utilities").trim().slice(0, 60) || "Utilities";
    const minAndroid = String(x.min_android ?? existing.min_android ?? "").trim().slice(0, 40);
    const contentRating = String(x.content_rating ?? existing.content_rating ?? "Everyone").trim().slice(0, 40) || "Everyone";
    const supportEmail = String(x.support_email ?? existing.support_email ?? "").trim().slice(0, 160);
    if (supportEmail && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(supportEmail)) {
      return json({ error: "Support email must be a valid email address." }, 400);
    }
    const featuresEn = String(x.features_en ?? existing.features_en ?? "").trim().slice(0, 2000);
    const featuresNe = String(x.features_ne ?? existing.features_ne ?? "").trim().slice(0, 2000);
    const dataSafetyEn = String(x.data_safety_en ?? existing.data_safety_en ?? "").trim().slice(0, 2500);
    const dataSafetyNe = String(x.data_safety_ne ?? existing.data_safety_ne ?? "").trim().slice(0, 2500);
    const permissionsEn = String(x.permissions_summary_en ?? existing.permissions_summary_en ?? "").trim().slice(0, 1500);
    const permissionsNe = String(x.permissions_summary_ne ?? existing.permissions_summary_ne ?? "").trim().slice(0, 1500);
    const screenshotsJson = x.screenshots !== undefined
      ? JSON.stringify(parseScreenshotsList(x.screenshots))
      : (existing.screenshots_json || "[]");
    const nextStatus = maintenanceMode ? "maintenance" : (existing.status === "maintenance" ? "live" : existing.status);
    const now = new Date().toISOString();
    await env.DB.prepare(
      "UPDATE connected_apps SET apk_url=?, description_en=?, description_ne=?, show_in_public=?, sort_order=?, play_store_url=?, privacy_url=?, category=?, min_android=?, content_rating=?, support_email=?, features_en=?, features_ne=?, data_safety_en=?, data_safety_ne=?, permissions_summary_en=?, permissions_summary_ne=?, screenshots_json=?, notice_en=?, notice_ne=?, notice_html=?, notice_level=?, maintenance_mode=?, maintenance_msg_en=?, maintenance_msg_ne=?, config_json=?, status=?, updated_at=? WHERE app_id=?"
    ).bind(
      apkUrl, descriptionEn, descriptionNe, showInPublic, sortOrder,
      playStoreUrl, privacyUrl, category, minAndroid, contentRating, supportEmail,
      featuresEn, featuresNe, dataSafetyEn, dataSafetyNe, permissionsEn, permissionsNe, screenshotsJson,
      noticeEn, noticeNe, noticeHtml, noticeLevel, maintenanceMode, maintenanceMsgEn, maintenanceMsgNe,
      configJsonStr, nextStatus, now, appId
    ).run();
    await logHubAudit(env, who, appId, "update_config", `Updated store/SEO/controls (public=${showInPublic ? "ON" : "OFF"}, maintenance=${maintenanceMode ? "ON" : "OFF"})`);
    const updated = await env.DB.prepare("SELECT * FROM connected_apps WHERE app_id=?").bind(appId).first();
    notifyAppsConfigSync(env, ctx, [updated]);
    return json({ ok: true, app: adminAppRow(updated), public_config: publicAppConfigRow(updated) });
  }

  if (p === "/api/admin/hero-slides" && method === "GET") {
    await ensureHubTables(env);
    const slides = await safeAll(env, "SELECT * FROM hero_slides ORDER BY COALESCE(sort_order,0) ASC, id ASC");
    const pages = await safeAll(
      env,
      "SELECT slug, title_en, title_ne, description_en, description_ne, thumbnail_image FROM pages WHERE published=1 ORDER BY updated_at DESC LIMIT 200"
    );
    return json({ slides, pages });
  }

  if (p === "/api/admin/hero-slides" && method === "POST") {
    await ensureHubTables(env);
    const x = await body(req);
    const slideId = x.id ? Number(x.id) : 0;
    const slideType = x.slide_type === "page" ? "page" : (x.slide_type === "html" ? "html" : "broadcast");
    const pageSlug = slideType === "page" ? slugify(x.page_slug || "").slice(0, 140) : "";
    if (slideType === "page") {
      if (!pageSlug) return json({ error: "Select a published page to pin." }, 400);
      const pg = await env.DB.prepare("SELECT slug FROM pages WHERE slug=? AND published=1").bind(pageSlug).first();
      if (!pg) return json({ error: "Pinned page must be published." }, 400);
    }
    const titleEn = String(x.title_en || "").trim().slice(0, 160);
    const titleNe = String(x.title_ne || "").trim().slice(0, 160);
    const subtitleEn = String(x.subtitle_en || "").trim().slice(0, 320);
    const subtitleNe = String(x.subtitle_ne || "").trim().slice(0, 320);
    const imageUrl = String(x.image_url || "").trim().slice(0, 400);
    if (imageUrl && !sanitizePublicAppConfigUrl(imageUrl)) {
      return json({ error: "Image URL must be https:// or a root-relative /path." }, 400);
    }
    const customHtml = slideType === "html" || x.custom_html ? sanitizeBannerHtml(x.custom_html || "") : "";
    if (slideType === "broadcast" && !titleEn && !titleNe && !imageUrl && !customHtml) {
      return json({ error: "Provide a headline, image, or custom HTML for this slide." }, 400);
    }
    if (slideType === "html" && !customHtml) {
      return json({ error: "Provide custom HTML content for an HTML slide." }, 400);
    }
    const targetUrl = slideType === "page" ? "/" + encodeURIComponent(pageSlug) : String(x.target_url || "").trim().slice(0, 400);
    if (targetUrl && !sanitizePublicAppConfigUrl(targetUrl)) {
      return json({ error: "Target URL must be a valid https:// or /path URL." }, 400);
    }
    const ctaEn = String(x.cta_en || "").trim().slice(0, 48);
    const ctaNe = String(x.cta_ne || "").trim().slice(0, 48);
    const theme = ["navy", "gold", "emerald", "crimson"].includes(String(x.theme || "")) ? String(x.theme) : "navy";
    const durationSec = Math.max(3, Math.min(20, Math.round(Number(x.duration_sec || 6))));
    const enabled = x.enabled === false || x.enabled === 0 || x.enabled === "0" ? 0 : 1;
    const sortOrder = Number.isFinite(Number(x.sort_order)) ? Math.round(Number(x.sort_order)) : 0;
    const now = new Date().toISOString();
    if (slideId > 0) {
      await env.DB.prepare(
        "UPDATE hero_slides SET slide_type=?, page_slug=?, title_en=?, title_ne=?, subtitle_en=?, subtitle_ne=?, image_url=?, custom_html=?, target_url=?, cta_en=?, cta_ne=?, theme=?, duration_sec=?, enabled=?, sort_order=?, updated_at=? WHERE id=?"
      ).bind(slideType, pageSlug, titleEn, titleNe, subtitleEn, subtitleNe, imageUrl, customHtml, targetUrl, ctaEn, ctaNe, theme, durationSec, enabled, sortOrder, now, slideId).run();
      const updatedSlide = await env.DB.prepare("SELECT * FROM hero_slides WHERE id=?").bind(slideId).first();
      return json({ ok: true, slide: updatedSlide });
    }
    const ins = await env.DB.prepare(
      "INSERT INTO hero_slides(slide_type,page_slug,title_en,title_ne,subtitle_en,subtitle_ne,image_url,custom_html,target_url,cta_en,cta_ne,theme,duration_sec,enabled,sort_order,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
    ).bind(slideType, pageSlug, titleEn, titleNe, subtitleEn, subtitleNe, imageUrl, customHtml, targetUrl, ctaEn, ctaNe, theme, durationSec, enabled, sortOrder, now, now).run();
    const newId = Number(ins?.meta?.last_row_id || 0);
    const createdSlide = await env.DB.prepare("SELECT * FROM hero_slides WHERE id=?").bind(newId).first();
    return json({ ok: true, slide: createdSlide });
  }

  const heroDelMatch = p.match(/^\/api\/admin\/hero-slides\/(\d+)\/delete$/);
  if (heroDelMatch && method === "POST") {
    await ensureHubTables(env);
    await env.DB.prepare("DELETE FROM hero_slides WHERE id=?").bind(Number(heroDelMatch[1])).run();
    return json({ ok: true });
  }

  if (p === "/api/admin/hero-slides/reorder" && method === "POST") {
    await ensureHubTables(env);
    const x = await body(req);
    const ids = Array.isArray(x.ids) ? x.ids.map((n) => Number(n)).filter((n) => n > 0) : [];
    for (let i = 0; i < ids.length; i++) {
      await env.DB.prepare("UPDATE hero_slides SET sort_order=?, updated_at=? WHERE id=?").bind(i, new Date().toISOString(), ids[i]).run();
    }
    return json({ ok: true });
  }

  const pingMatch = p.match(/^\/api\/admin\/apps\/([a-z0-9-]+)\/ping$/);
  if (pingMatch && method === "POST") {
    await ensureHubTables(env);
    const appId = normalizeHubAppId(pingMatch[1]);
    const existing = await env.DB.prepare("SELECT * FROM connected_apps WHERE app_id=?").bind(appId).first();
    if (!existing) return json({ error: "App not found." }, 404);
    const now = new Date().toISOString();
    if (existing.is_builtin) {
      await env.DB.prepare("UPDATE connected_apps SET status=?, last_seen_at=?, last_health_ms=1, last_health_error='', updated_at=? WHERE app_id=?")
        .bind(existing.maintenance_mode ? "maintenance" : "live", now, now, appId).run();
      return json({ ok: true, status: existing.maintenance_mode ? "maintenance" : "live", ms: 1, http_status: 200 });
    }
    const targetUrl = String(existing.health_url || existing.base_url || "").trim();
    const bridgeBase = normalizeBridgeBaseUrl(existing.admin_api_url || "");
    const apkUrl = String(existing.apk_url || "").trim();

    if (targetUrl && isSafeExternalHttpsUrl(targetUrl, false)) {
      const started = Date.now();
      try {
        const resp = await fetch(targetUrl, {
          method: "GET",
          redirect: "manual",
          headers: { "user-agent": "Granshi-Central-HealthCheck/1.0" },
          signal: AbortSignal.timeout(5000),
        });
        const ms = Date.now() - started;
        const ok = resp.status >= 200 && resp.status < 400;
        const nextStatus = existing.maintenance_mode ? "maintenance" : (ok ? "live" : "degraded");
        const errText = ok ? "" : `HTTP ${resp.status}`;
        await env.DB.prepare("UPDATE connected_apps SET status=?, last_seen_at=?, last_health_ms=?, last_health_error=?, updated_at=? WHERE app_id=?")
          .bind(nextStatus, now, ms, errText, now, appId).run();
        await logHubAudit(env, who, appId, "ping_health", `Health check: ${nextStatus} (HTTP ${resp.status}, ${ms}ms)`);
        return json({ ok, status: nextStatus, http_status: resp.status, ms });
      } catch (e) {
        const ms = Date.now() - started;
        const errMsg = String(e?.message || e).slice(0, 200);
        await env.DB.prepare("UPDATE connected_apps SET status='down', last_health_ms=?, last_health_error=?, updated_at=? WHERE app_id=?")
          .bind(ms, errMsg, now, appId).run();
        return json({ ok: false, status: "down", ms, error: errMsg });
      }
    }

    if (bridgeBase && isSafeExternalHttpsUrl(bridgeBase, false) && String(env.GRANSHI_BRIDGE_SECRET || "").trim()) {
      const started = Date.now();
      const bRes = await signAndCallAdminBridge(env, existing, "GET", "/summary");
      const ms = Date.now() - started;
      const nextStatus = existing.maintenance_mode ? "maintenance" : (bRes.ok ? "live" : "down");
      const errText = bRes.ok ? "" : String(bRes.error || `HTTP ${bRes.status || 502}`).slice(0, 200);
      await env.DB.prepare("UPDATE connected_apps SET status=?, last_seen_at=?, last_health_ms=?, last_health_error=?, updated_at=? WHERE app_id=?")
        .bind(nextStatus, bRes.ok ? now : (existing.last_seen_at || ""), ms, errText, now, appId).run();
      await logHubAudit(env, who, appId, "ping_health", `Bridge health check: ${nextStatus} (${ms}ms)`);
      return json({ ok: bRes.ok, via: "bridge", status: nextStatus, http_status: bRes.status || (bRes.ok ? 200 : 502), ms, ...(bRes.ok ? {} : { error: errText }) });
    }

    if (apkUrl && isSafeExternalHttpsUrl(apkUrl, false)) {
      const started = Date.now();
      try {
        let resp = await fetch(apkUrl, {
          method: "HEAD",
          redirect: "follow",
          headers: { "user-agent": "Granshi-Central-HealthCheck/1.0" },
          signal: AbortSignal.timeout(5000),
        });
        if (resp.status === 405 || resp.status === 501) {
          resp = await fetch(apkUrl, {
            method: "GET",
            redirect: "follow",
            headers: { "user-agent": "Granshi-Central-HealthCheck/1.0", range: "bytes=0-0" },
            signal: AbortSignal.timeout(5000),
          });
        }
        const ms = Date.now() - started;
        const ok = resp.status >= 200 && resp.status < 400;
        const nextStatus = existing.maintenance_mode ? "maintenance" : (ok ? "live" : "degraded");
        const errText = ok ? "" : `APK HTTP ${resp.status}`;
        await env.DB.prepare("UPDATE connected_apps SET status=?, last_seen_at=?, last_health_ms=?, last_health_error=?, updated_at=? WHERE app_id=?")
          .bind(nextStatus, ok ? now : (existing.last_seen_at || ""), ms, errText, now, appId).run();
        await logHubAudit(env, who, appId, "ping_health", `APK check: ${nextStatus} (HTTP ${resp.status}, ${ms}ms)`);
        return json({ ok, via: "apk_url", status: nextStatus, http_status: resp.status, ms, ...(ok ? {} : { error: errText }) });
      } catch (e) {
        const ms = Date.now() - started;
        const errMsg = String(e?.message || e).slice(0, 200);
        await env.DB.prepare("UPDATE connected_apps SET status='down', last_health_ms=?, last_health_error=?, updated_at=? WHERE app_id=?")
          .bind(ms, errMsg, now, appId).run();
        return json({ ok: false, via: "apk_url", status: "down", ms, error: errMsg });
      }
    }

    if (existing.last_seen_at) {
      const ageMs = Date.now() - Date.parse(existing.last_seen_at);
      const fresh = Number.isFinite(ageMs) && ageMs <= 7 * 24 * 60 * 60 * 1000;
      const nextStatus = existing.maintenance_mode ? "maintenance" : (fresh ? "live" : "degraded");
      const errText = fresh ? "" : "No heartbeat in last 7 days";
      await env.DB.prepare("UPDATE connected_apps SET status=?, last_health_error=?, updated_at=? WHERE app_id=?")
        .bind(nextStatus, errText, now, appId).run();
      return json({ ok: fresh, via: "heartbeat", status: nextStatus, ms: 0, ...(fresh ? {} : { error: errText }) });
    }

    return json({ error: "Set a valid Health URL, Base URL, Admin Bridge URL, or APK URL first." }, 400);
  }

  const delAppMatch = p.match(/^\/api\/admin\/apps\/([a-z0-9-]+)$/);
  if (delAppMatch && method === "DELETE") {
    await ensureHubTables(env);
    const appId = normalizeHubAppId(delAppMatch[1]);
    const existing = await env.DB.prepare("SELECT * FROM connected_apps WHERE app_id=?").bind(appId).first();
    if (!existing) return json({ error: "App not found." }, 404);
    if (existing.is_builtin) return json({ error: "Cannot delete built-in Granshi website." }, 400);
    await env.DB.prepare("DELETE FROM hub_events WHERE app_id=?").bind(appId).run();
    await env.DB.prepare("DELETE FROM connected_apps WHERE app_id=?").bind(appId).run();
    await logHubAudit(env, who, appId, "delete_app", `Removed connected app: ${existing.name}`);
    return json({ ok: true });
  }

  // ---- Signed two-way Admin Bridge proxy (Granshi Central -> Connected App) ----
  const bridgeTestMatch = p.match(/^\/api\/admin\/apps\/([a-z0-9-]+)\/bridge\/test$/);
  if (bridgeTestMatch && method === "POST") {
    await ensureHubTables(env);
    const appId = normalizeHubAppId(bridgeTestMatch[1]);
    const app = await env.DB.prepare("SELECT * FROM connected_apps WHERE app_id=? AND is_builtin=0").bind(appId).first();
    if (!app) return json({ error: "App not found." }, 404);
    const baseClean = normalizeBridgeBaseUrl(app.admin_api_url || "");
    if (!baseClean || !isSafeExternalHttpsUrl(baseClean, false)) {
      return json({ ok: false, code: "missing_url", error: "Set a valid public https:// Admin Bridge URL (e.g. https://your-app.workers.dev/api/hub/admin) first." });
    }
    if (!String(env.GRANSHI_BRIDGE_SECRET || "").trim()) {
      return json({ ok: false, code: "missing_secret", target_url: baseClean + "/summary", error: "GRANSHI_BRIDGE_SECRET is not set on Granshi Worker yet." });
    }
    const targetUrl = baseClean + "/summary";
    const started = Date.now();
    const res = await signAndCallAdminBridge(env, app, "GET", "/summary");
    const ms = Date.now() - started;
    if (res.ok) {
      const nextStatus = await markAppBridgeLive(env, app, ms);
      return json({ ok: true, code: "connected", http_status: res.status, ms, app_status: nextStatus, target_url: targetUrl, message: `Connected (HTTP ${res.status}, ${ms}ms).` });
    }
    let code = res.code || "bridge_error";
    let hint = res.error || "Could not verify Admin Bridge.";
    if (res.status === 404) {
      code = "endpoint_not_found";
      hint = `HTTP 404 at ${targetUrl} — this app does not have the /api/hub/admin/summary connector yet. Paste the connector handler into that app's repo and deploy it.`;
    } else if (res.status === 401 || res.status === 403) {
      code = "secret_mismatch";
      hint = `HTTP ${res.status} at ${targetUrl} — HMAC signature rejected. Confirm GRANSHI_BRIDGE_SECRET matches identically on both Workers.`;
    }
    return json({ ok: false, code, http_status: res.status || 0, ms, target_url: targetUrl, error: hint });
  }

  const bridgeSummaryMatch = p.match(/^\/api\/admin\/apps\/([a-z0-9-]+)\/bridge\/summary$/);
  if (bridgeSummaryMatch && method === "GET") {
    await ensureHubTables(env);
    const appId = normalizeHubAppId(bridgeSummaryMatch[1]);
    const app = await env.DB.prepare("SELECT * FROM connected_apps WHERE app_id=? AND is_builtin=0").bind(appId).first();
    if (!app) return json({ error: "App not found." }, 404);
    const started = Date.now();
    const res = await signAndCallAdminBridge(env, app, "GET", "/summary");
    const ms = Date.now() - started;
    if (!res.ok) return json({ ok: false, error: res.error }, res.status || 502);
    const nextStatus = await markAppBridgeLive(env, app, ms);
    return json({ ok: true, app_status: nextStatus, summary: res.data });
  }

  const bridgeItemsMatch = p.match(/^\/api\/admin\/apps\/([a-z0-9-]+)\/bridge\/items$/);
  if (bridgeItemsMatch && method === "GET") {
    await ensureHubTables(env);
    const appId = normalizeHubAppId(bridgeItemsMatch[1]);
    const app = await env.DB.prepare("SELECT * FROM connected_apps WHERE app_id=? AND is_builtin=0").bind(appId).first();
    if (!app) return json({ error: "App not found." }, 404);
    const fwd = new URLSearchParams();
    for (const k of ["section", "q", "type", "status", "cursor", "limit"]) {
      const val = u.searchParams.get(k);
      if (val !== null && val !== "") fwd.set(k, val.slice(0, 120));
    }
    const qs = fwd.toString() ? "?" + fwd.toString() : "";
    const started = Date.now();
    const res = await signAndCallAdminBridge(env, app, "GET", "/items", qs);
    const ms = Date.now() - started;
    if (!res.ok) return json({ ok: false, error: res.error }, res.status || 502);
    const nextStatus = await markAppBridgeLive(env, app, ms);
    return json({ ok: true, app_status: nextStatus, ...(res.data && typeof res.data === "object" ? res.data : { items: [] }) });
  }

  const bridgeActionMatch = p.match(/^\/api\/admin\/apps\/([a-z0-9-]+)\/bridge\/action$/);
  if (bridgeActionMatch && method === "POST") {
    await ensureHubTables(env);
    const appId = normalizeHubAppId(bridgeActionMatch[1]);
    const app = await env.DB.prepare("SELECT * FROM connected_apps WHERE app_id=? AND is_builtin=0").bind(appId).first();
    if (!app) return json({ error: "App not found." }, 404);
    const x = await body(req);
    const action = String(x.action || "").trim().slice(0, 80);
    if (!action) return json({ error: "Action name is required." }, 400);
    const payload = {
      action,
      id: x.id !== undefined ? x.id : null,
      payload: x.payload && typeof x.payload === "object" && !Array.isArray(x.payload) ? x.payload : {},
    };
    const started = Date.now();
    const res = await signAndCallAdminBridge(env, app, "POST", "/action", "", payload);
    const ms = Date.now() - started;
    await logHubAudit(
      env,
      who,
      appId,
      "bridge_action",
      `${action}${payload.id !== null ? ` #${String(payload.id).slice(0, 40)}` : ""} (${res.ok ? "ok" : "failed"})`
    );
    if (!res.ok) return json({ ok: false, error: res.error }, res.status || 502);
    const nextStatus = await markAppBridgeLive(env, app, ms);
    return json({ ok: true, app_status: nextStatus, result: res.data });
  }

  if (p === "/api/admin/hub/events" && method === "GET") {
    await ensureHubTables(env);
    const filterApp = normalizeHubAppId(u.searchParams.get("app_id") || "");
    const filterStatus = String(u.searchParams.get("status") || "").toLowerCase();
    const filterSeverity = String(u.searchParams.get("severity") || "").toLowerCase();
    const clauses = [];
    const binds = [];
    if (filterApp) { clauses.push("e.app_id=?"); binds.push(filterApp); }
    if (HUB_EVENT_STATUSES.has(filterStatus)) { clauses.push("e.status=?"); binds.push(filterStatus); }
    if (HUB_SEVERITIES.has(filterSeverity)) { clauses.push("e.severity=?"); binds.push(filterSeverity); }
    const where = clauses.length ? "WHERE " + clauses.join(" AND ") : "";
    const rows = await safeAll(
      env,
      `SELECT e.*, a.name AS app_name FROM hub_events e LEFT JOIN connected_apps a ON a.app_id=e.app_id ${where} ORDER BY e.created_at DESC, e.id DESC LIMIT 120`,
      ...binds
    );
    return json({ events: rows });
  }

  const evStatusMatch = p.match(/^\/api\/admin\/hub\/events\/(\d+)\/status$/);
  if (evStatusMatch && method === "POST") {
    await ensureHubTables(env);
    const id = Number(evStatusMatch[1]);
    const x = await body(req);
    const nextStatus = HUB_EVENT_STATUSES.has(String(x.status || "")) ? String(x.status) : "read";
    const r = await env.DB.prepare("UPDATE hub_events SET status=? WHERE id=?").bind(nextStatus, id).run();
    if (!r?.meta?.changes) return json({ error: "Event not found." }, 404);
    return json({ ok: true, status: nextStatus });
  }

  if (p === "/api/admin/hub/events/mark-all-read" && method === "POST") {
    await ensureHubTables(env);
    const x = await body(req);
    const filterApp = normalizeHubAppId(x.app_id || "");
    if (filterApp) {
      await env.DB.prepare("UPDATE hub_events SET status='read' WHERE app_id=? AND status='unread'").bind(filterApp).run();
    } else {
      await env.DB.prepare("UPDATE hub_events SET status='read' WHERE status='unread'").run();
    }
    return json({ ok: true });
  }

  const evReplyMatch = p.match(/^\/api\/admin\/hub\/events\/(\d+)\/reply$/);
  if (evReplyMatch && method === "POST") {
    await ensureHubTables(env);
    const id = Number(evReplyMatch[1]);
    const ev = await env.DB.prepare("SELECT e.*, a.name AS app_name FROM hub_events e LEFT JOIN connected_apps a ON a.app_id=e.app_id WHERE e.id=?").bind(id).first();
    if (!ev) return json({ error: "Event not found." }, 404);
    const x = await body(req);
    const to = String(x.to || ev.sender_email || "").trim();
    const subject = String(x.subject || `Re: [${ev.app_name || ev.app_id}] ${ev.title}`).trim().slice(0, 180);
    const textBody = String(x.body || "").trim().slice(0, 6000);
    if (!to || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(to)) return json({ error: "Valid recipient email required." }, 400);
    if (!textBody) return json({ error: "Reply message is required." }, 400);
    const sent = await sendEmail(env, {
      to,
      subject,
      html: `<p>${escapeHtml(textBody).replace(/\n/g, "<br>")}</p>`,
    });
    if (!sent.sent) return json({ error: sent.error || "Email failed to send." }, 502);
    await env.DB.prepare("UPDATE hub_events SET status='resolved' WHERE id=?").bind(id).run();
    await env.DB.prepare("INSERT INTO messages(department_id,name,email,subject,body,status,created_at,reply_text,replied_at) VALUES(NULL,?,?,?,?,?,?,?,?)")
      .bind("Granshi Central", to, subject, textBody, "sent", new Date().toISOString(), JSON.stringify({ outbound: true, hub_event_id: id, app_id: ev.app_id }), new Date().toISOString()).run().catch(() => {});
    await logHubAudit(env, who, ev.app_id, "reply_event", `Replied by email to ${to} (event #${id})`);
    return json({ ok: true });
  }

  const evDelMatch = p.match(/^\/api\/admin\/hub\/events\/(\d+)$/);
  if (evDelMatch && method === "DELETE") {
    await ensureHubTables(env);
    const id = Number(evDelMatch[1]);
    await env.DB.prepare("DELETE FROM hub_events WHERE id=?").bind(id).run();
    return json({ ok: true });
  }

  if (p === "/api/admin/hub/audit" && method === "GET") {
    await ensureHubTables(env);
    const logs = await safeAll(env, "SELECT * FROM hub_audit_logs ORDER BY created_at DESC, id DESC LIMIT 100");
    return json({ logs });
  }

  // Unified Inbox stream across all Granshi properties (contact messages + feedback + app alerts)
  if (p === "/api/admin/inbox/all" && method === "GET") {
    await ensureHubTables(env);
    const filterApp = normalizeHubAppId(u.searchParams.get("app_id") || "");
    const filterStatus = String(u.searchParams.get("status") || "").trim().toLowerCase();
    const filterSource = String(u.searchParams.get("source") || "").trim().toLowerCase();
    const items = [];

    if (!filterSource || filterSource === "alert" || filterSource === "error" || filterSource === "feedback") {
      const evSql = filterApp
        ? "SELECT e.*, a.name AS app_name FROM hub_events e LEFT JOIN connected_apps a ON a.app_id=e.app_id WHERE e.app_id=? ORDER BY e.created_at DESC, e.id DESC LIMIT 100"
        : "SELECT e.*, a.name AS app_name FROM hub_events e LEFT JOIN connected_apps a ON a.app_id=e.app_id ORDER BY e.created_at DESC, e.id DESC LIMIT 100";
      const evRows = filterApp ? await safeAll(env, evSql, filterApp) : await safeAll(env, evSql);
      for (const e of evRows) {
        const evType = String(e.event_type || "info").toLowerCase();
        const evSev = String(e.severity || "info").toLowerCase();
        const isErrEvent = evType === "error" || evType === "crash" || evType === "bug" || evSev === "critical";
        const isFbEvent = evType === "feedback" || evType === "suggestion" || evType === "review";
        if (filterSource === "error" && !isErrEvent) continue;
        if (filterSource === "feedback" && !isFbEvent) continue;
        const isUnread = e.status === "unread";
        if (filterStatus === "unread" && !isUnread) continue;
        if (filterStatus === "resolved" && e.status !== "resolved") continue;
        items.push({
          uid: "alert:" + e.id,
          id: e.id,
          source: "alert",
          app_id: e.app_id,
          app_name: e.app_name || e.app_id,
          title: e.title || "(no title)",
          body: e.body || "",
          sender_name: e.sender_name || "",
          sender_email: e.sender_email || "",
          severity: evSev,
          event_type: evType,
          status: e.status || "unread",
          is_read: !isUnread,
          reply_text: "",
          created_at: e.created_at || "",
        });
      }
    }

    if ((!filterApp || filterApp === "granshi") && (!filterSource || filterSource === "contact")) {
      const msgRows = await safeAll(
        env,
        "SELECT m.*, CASE WHEN r.message_id IS NULL THEN 0 ELSE 1 END AS is_read FROM messages m LEFT JOIN admin_message_reads r ON r.message_id=m.id AND r.admin_email=? WHERE (m.reply_text IS NULL OR (m.reply_text NOT LIKE ? AND m.reply_text NOT LIKE ?)) ORDER BY m.created_at DESC LIMIT 100",
        who,
        '{"inbound":true%',
        '{"outbound":true%'
      );
      for (const m of msgRows) {
        const isUnread = !Number(m.is_read);
        const st = m.status === "replied" ? "resolved" : (isUnread ? "unread" : "read");
        if (filterStatus === "unread" && !isUnread) continue;
        if (filterStatus === "resolved" && st !== "resolved") continue;
        items.push({
          uid: "contact:" + m.id,
          id: m.id,
          source: "contact",
          app_id: "granshi",
          app_name: "Granshi Website",
          title: m.subject || "(no subject)",
          body: m.body || "",
          sender_name: m.name || "",
          sender_email: m.email || "",
          severity: "info",
          event_type: "contact",
          status: st,
          is_read: !isUnread,
          reply_text: m.reply_text || "",
          created_at: m.created_at || "",
        });
      }
    }

    if ((!filterApp || filterApp === "granshi") && (!filterSource || filterSource === "feedback")) {
      const cmtRows = await safeAll(env, "SELECT * FROM comments ORDER BY created_at DESC LIMIT 100");
      for (const c of cmtRows) {
        const st = c.status === "resolved" ? "resolved" : (c.status === "pending" ? "unread" : "read");
        const isUnread = st === "unread";
        if (filterStatus === "unread" && !isUnread) continue;
        if (filterStatus === "resolved" && st !== "resolved") continue;
        items.push({
          uid: "feedback:" + c.id,
          id: c.id,
          source: "feedback",
          app_id: "granshi",
          app_name: "Granshi Website",
          title: c.page_slug ? "/" + c.page_slug : "Page feedback",
          body: c.body || "",
          sender_name: c.name || "Visitor",
          sender_email: c.email || "",
          severity: "info",
          event_type: "feedback",
          status: st,
          is_read: !isUnread,
          reply_text: "",
          created_at: c.created_at || "",
        });
      }
    }

    items.sort((a, b) => String(b.created_at || "").localeCompare(String(a.created_at || "")));
    const appRows = await safeAll(env, "SELECT app_id, name, is_builtin FROM connected_apps ORDER BY is_builtin DESC, name ASC");
    const unreadAlerts = await env.DB.prepare("SELECT COUNT(*) AS n FROM hub_events WHERE status='unread'").first().catch(() => ({ n: 0 }));
    const unreadFeedback = await env.DB.prepare("SELECT COUNT(*) AS n FROM comments WHERE status='pending'").first().catch(() => ({ n: 0 }));
    const unreadContacts = await env.DB.prepare(
      "SELECT COUNT(*) AS n FROM messages m LEFT JOIN admin_message_reads r ON r.message_id=m.id AND r.admin_email=? WHERE (m.reply_text IS NULL OR (m.reply_text NOT LIKE ? AND m.reply_text NOT LIKE ?)) AND r.message_id IS NULL"
    ).bind(who, '{"inbound":true%', '{"outbound":true%').first().catch(() => ({ n: 0 }));
    return json({
      items: items.slice(0, 150),
      apps: appRows,
      unread_total: Number(unreadAlerts?.n || 0) + Number(unreadContacts?.n || 0) + Number(unreadFeedback?.n || 0),
      unread_alerts: Number(unreadAlerts?.n || 0),
      unread_contacts: Number(unreadContacts?.n || 0),
      unread_feedback: Number(unreadFeedback?.n || 0),
    });
  }

  // Mark either a Contact Us message or an inbound mailbox email as read for this admin.
  if (p.match(/^\/api\/admin\/read\/\d+$/) && method === "POST") {
    const id = Number(p.split("/").pop());
    const row = await env.DB.prepare("SELECT id FROM messages WHERE id=?").bind(id).first();
    if (!row) return json({ error: "Message not found." }, 404);
    await env.DB.prepare("INSERT INTO admin_message_reads(admin_email,message_id,read_at) VALUES(?,?,?) ON CONFLICT(admin_email,message_id) DO NOTHING")
      .bind(who,id,new Date().toISOString()).run();
    return json({ ok: true, read: true });
  }

  // R2 inventory is a point-in-time object listing, not Cloudflare's billable GB-month metric.
  if (p === "/api/admin/storage" && method === "GET") {
    if (!env.MEDIA) return json({ error: "R2 binding MEDIA is not available." }, 503);
    let cursor, bytes=0, objects=0, pages=0, truncated=false;
    do {
      const batch = await env.MEDIA.list({ limit: 1000, ...(cursor ? { cursor } : {}) });
      for (const object of (batch.objects || [])) { bytes += Number(object.size || 0); objects++; }
      pages++;
      truncated = !!batch.truncated;
      cursor = batch.truncated ? batch.cursor : undefined;
      if (pages >= 100 && truncated) break;
    } while (truncated);
    const freeBytes = 10 * 1000 * 1000 * 1000;
    return json({ ok:true, bytes, objects, pages_scanned:pages, complete:!truncated,
      free_tier_bytes:freeBytes, percent_of_free_tier:Math.round(bytes/freeBytes*10000)/100,
      note:"Observed current object sizes. Cloudflare bills storage by monthly GB-month average; this is not the invoice usage meter." });
  }

  if (p === "/api/admin/diagnostics" && method === "GET") {
    const checks=[];
    try { await env.DB.prepare("SELECT 1 AS ok").first(); checks.push({id:"d1",label:"D1 database connection",ok:true,detail:"SELECT 1 succeeded"}); }
    catch(e) { checks.push({id:"d1",label:"D1 database connection",ok:false,detail:String(e).slice(0,300),fix:"Check the Worker D1 binding named DB and database availability."}); }
    for (const [table,sql] of [
      ["pages","SELECT COUNT(*) AS n FROM pages"],
      ["departments","SELECT COUNT(*) AS n FROM departments"],
      ["messages","SELECT COUNT(*) AS n FROM messages"],
      ["admin_message_reads","SELECT COUNT(*) AS n FROM admin_message_reads"],
      ["inbound_email_events","SELECT COUNT(*) AS n FROM inbound_email_events"]
    ]) {
      try { const result=await env.DB.prepare(sql).first(); checks.push({id:"table_"+table,label:"Database table: "+table,ok:true,detail:"Accessible · "+Number(result?.n||0)+" rows"}); }
      catch(e) { checks.push({id:"table_"+table,label:"Database table: "+table,ok:false,detail:String(e).slice(0,250),fix:"Apply the pending D1 migration or verify the schema."}); }
    }
    try { if(!env.MEDIA) throw new Error("MEDIA binding missing"); await env.MEDIA.list({limit:1}); checks.push({id:"r2",label:"R2 storage connection",ok:true,detail:"Bucket listing succeeded"}); }
    catch(e) { checks.push({id:"r2",label:"R2 storage connection",ok:false,detail:String(e).slice(0,250),fix:"Check the Worker R2 binding named MEDIA and bucket granshi-media."}); }
    checks.push({id:"email",label:"Resend configuration",ok:!!env.RESEND_API_KEY,detail:env.RESEND_API_KEY?"RESEND_API_KEY is configured":"RESEND_API_KEY is not configured",fix:"If email features are needed, configure the Resend API key as a Worker secret."});
    checks.push({id:"webhook",label:"Resend webhook verification",ok:!!env.RESEND_WEBHOOK_SECRET,detail:env.RESEND_WEBHOOK_SECRET?"Webhook secret is configured":"Webhook secret is not configured",fix:"Configure RESEND_WEBHOOK_SECRET and verify the endpoint in Resend."});
    return json({ok:checks.every(x=>x.ok),checks,checked_at:new Date().toISOString(),
      limitations:["This check cannot read Cloudflare dashboard billing metrics or Worker runtime logs.","Public pages and browser-side errors are checked separately by the Admin browser."]});
  }

  // Departments
  if (p === "/api/admin/departments" && method === "GET") {
    return json(
      (
        await env.DB.prepare(
          "SELECT * FROM departments ORDER BY sort_order"
        ).all()
      ).results || []
    );
  }
  if (p === "/api/admin/departments" && method === "POST") {
    const x = await body(req);
    const slug = slugify(x.slug || x.name_en);
    if (!String(x.name_en || "").trim()) return json({ error: "Department name (EN) is required." }, 400);
    if (x.id) {
      const existing = await env.DB.prepare("SELECT slug, image FROM departments WHERE id=?").bind(x.id).first().catch(() => null);
      const nextImage = String(x.image ?? existing?.image ?? "").trim();
      if (existing?.image && !nextImage && env.MEDIA) {
        const oldKey = extractMediaKeyFromUrl(existing.image);
        if (oldKey) { try { await env.MEDIA.delete(oldKey); } catch {} }
      }
      await env.DB.prepare(
        "UPDATE departments SET name_en=?,name_ne=?,description_en=?,description_ne=?,url=?,icon=?,email=?,image=?,slug=?,visible=?,sort_order=? WHERE id=?"
      )
        .bind(
          x.name_en,
          x.name_ne || "",
          x.description_en || "",
          x.description_ne || "",
          x.url || `/${slug}`,
          x.icon || "✦",
          x.email || "",
          nextImage,
          slug,
          x.visible ? 1 : 0,
          Number(x.sort_order || 0),
          x.id
        )
        .run();
      await clearAutoRedirect(env, `/${slug}`);
      await clearAutoRedirect(env, `/dept/${slug}`);
      const oldDeptSlug = String(existing?.slug || "").trim();
      if (oldDeptSlug && oldDeptSlug.toLowerCase() !== slug.toLowerCase()) {
        const nextDeptTarget = slug.toLowerCase() === "games" ? "/games/" : `/${slug}`;
        await recordAutoRedirect(env, `/${oldDeptSlug}`, nextDeptTarget, "dept_rename");
        await recordAutoRedirect(env, `/dept/${oldDeptSlug}`, nextDeptTarget, "dept_rename");
      }
      return json({ ok: true, id: Number(x.id), slug });
    } else {
      const res = await env.DB.prepare(
        "INSERT INTO departments(name_en,name_ne,description_en,description_ne,url,icon,email,image,slug,visible,sort_order) VALUES(?,?,?,?,?,?,?,?,?,?,?)"
      )
        .bind(
          x.name_en,
          x.name_ne || "",
          x.description_en || "",
          x.description_ne || "",
          x.url || `/${slug}`,
          x.icon || "✦",
          x.email || "",
          "",
          slug,
          x.visible === false ? 0 : 1,
          Number(x.sort_order || 0)
        )
        .run();
      await clearAutoRedirect(env, `/${slug}`);
      await clearAutoRedirect(env, `/dept/${slug}`);
      return json({ ok: true, id: Number(res.meta?.last_row_id || 0), slug });
    }
  }
  if (p.startsWith("/api/admin/departments/") && method === "DELETE") {
    const deptId = Number(p.split("/").pop());
    if (!deptId) return json({ error: "Invalid department id" }, 400);
    const dept = await env.DB.prepare("SELECT id, image, slug FROM departments WHERE id=?").bind(deptId).first().catch(() => null);
    let deletedObjects = 0;
    if (dept?.image && env.MEDIA) {
      const imgKey = extractMediaKeyFromUrl(dept.image);
      if (imgKey) { try { await env.MEDIA.delete(imgKey); deletedObjects++; } catch {} }
    }
    const deptPages = await safeAll(env, "SELECT slug FROM pages WHERE department_id=?", deptId);
    for (const pg of deptPages) {
      if (pg?.slug) {
        deletedObjects += await deletePageCascade(env, pg.slug);
        await purgeAutoRedirectsTo(env, `/${pg.slug}`);
      }
    }
    const deptMedia = await safeAll(env, "SELECT key FROM media WHERE department_id=?", deptId);
    if (env.MEDIA) {
      for (const row of deptMedia) {
        if (row?.key) { try { await env.MEDIA.delete(row.key); deletedObjects++; } catch {} }
      }
    }
    await env.DB.prepare("DELETE FROM media WHERE department_id=?").bind(deptId).run().catch(() => {});
    await env.DB.prepare("DELETE FROM categories WHERE department_id=?").bind(deptId).run().catch(() => {});
    await env.DB.prepare("DELETE FROM departments WHERE id=?").bind(deptId).run();
    if (dept?.slug) {
      await purgeAutoRedirectsTo(env, `/${dept.slug}`);
      await purgeAutoRedirectsTo(env, `/dept/${dept.slug}`);
      await recordAutoRedirect(env, `/${dept.slug}`, "/", "dept_deleted");
      await recordAutoRedirect(env, `/dept/${dept.slug}`, "/", "dept_deleted");
    }
    return json({ ok: true, deletedPages: deptPages.length, deletedMedia: deptMedia.length, deletedObjects });
  }
  // Department detail bundle (pages + categories + media)
  if (p.match(/^\/api\/admin\/departments\/\d+\/bundle$/) && method === "GET") {
    const id = Number(p.split("/")[4]);
    const dept = await env.DB.prepare("SELECT * FROM departments WHERE id=?")
      .bind(id)
      .first();
    if (!dept) return json({ error: "Not found" }, 404);
    let pages = await safeAll(
      env,
      "SELECT * FROM pages WHERE department_id=? ORDER BY sort_order,updated_at DESC",
      id
    );
    // fallback: all pages if column missing (so UI still opens)
    if (!pages.length) {
      try {
        await env.DB.prepare("SELECT department_id FROM pages LIMIT 1").first();
      } catch {
        pages = await safeAll(
          env,
          "SELECT * FROM pages ORDER BY updated_at DESC LIMIT 50"
        );
      }
    }
    const cats = await safeAll(
      env,
      "SELECT * FROM categories WHERE department_id=? ORDER BY sort_order",
      id
    );
    const media = await safeAll(
      env,
      "SELECT * FROM media WHERE department_id=? OR (department_id IS NULL AND page_slug IN (SELECT slug FROM pages WHERE department_id=?)) ORDER BY created_at DESC LIMIT 250",
      id,
      id
    );
    return json({ department: dept, pages, categories: cats, media });
  }

  // Pages
  if (p === "/api/admin/pages" && method === "GET") {
    const dept = u.searchParams.get("department_id");
    if (dept) {
      return json(
        (
          await env.DB.prepare(
            "SELECT * FROM pages WHERE department_id=? ORDER BY sort_order,updated_at DESC"
          )
            .bind(Number(dept))
            .all()
        ).results || []
      );
    }
    return json(
      (
        await env.DB.prepare(
          `SELECT p.*, d.name_en AS dept_name FROM pages p LEFT JOIN departments d ON d.id=p.department_id ORDER BY p.updated_at DESC`
        ).all()
      ).results || []
    );
  }
  if (p === "/api/admin/pages" && method === "POST") {
    const x = await body(req);
    const slug = slugify(x.slug || x.title_en);
    if (!slug || !x.title_en)
      return json({ error: "Title and slug required." }, 400);
    const sourceType = x.source_type === "zip" ? "zip" : x.source_type === "link" ? "link" : "blocks";
    const entryFile = String(x.entry_file || "index.html").replace(/^\/+/, "");
    let externalUrl = "";
    if (sourceType === "link") {
      const rawUrl = String(x.external_url || "").trim();
      let parsedUrl;
      try { parsedUrl = new URL(rawUrl); } catch { return json({ error: "Valid https:// external app URL required." }, 400); }
      if (!["http:", "https:"].includes(parsedUrl.protocol) || isDisallowedHost(parsedUrl.hostname)) {
        return json({ error: "Only public http/https URLs are allowed." }, 400);
      }
      externalUrl = parsedUrl.toString();
    }
    const contentStr =
      typeof x.content === "string"
        ? x.content
        : JSON.stringify(x.content || (sourceType === "link" ? { url: externalUrl } : []));
    const updatedAt = new Date().toISOString();
    let thumbnailImage = String(x.thumbnail_image || "").trim().slice(0, 1000);
    if (!thumbnailImage && sourceType === "blocks") {
      try { const blocks=JSON.parse(contentStr); const first=blocks.find(b=>b&&((b.type==="image"&&b.url)||(b.type==="hero"&&b.image))); if(first) thumbnailImage=String(first.url||first.image||"").slice(0,1000); } catch {}
    }
    if (!thumbnailImage && sourceType === "zip") {
      const media = await env.DB.prepare("SELECT url FROM media WHERE page_slug=? AND content_type LIKE 'image/%' ORDER BY created_at LIMIT 1").bind(slug).first();
      if (media) thumbnailImage = media.url;
    }
    if (!thumbnailImage && sourceType === "link" && env.MEDIA) {
      let hostLabel = "app";
      try { hostLabel = new URL(externalUrl).hostname; } catch {}
      const svg = makeLinkThumbnailSvg(x.title_en, hostLabel);
      const key = `thumbs/${slug}.svg`;
      await env.MEDIA.put(key, svg, { httpMetadata: { contentType: "image/svg+xml; charset=utf-8" } });
      thumbnailImage = `/media/${key}`;
    }
    let searchText = sourceType === "link"
      ? [x.title_en, x.title_ne, x.description_en, x.description_ne, x.thumbnail_summary_en, x.thumbnail_summary_ne, externalUrl].filter(Boolean).join(" ")
      : searchablePageText(contentStr);
    let rawHtml = "";
    if (sourceType === "zip" && env.MEDIA) {
      const entryObject = await env.MEDIA.get(`pages/${slug}/${entryFile}`);
      if (entryObject) {
        rawHtml = await entryObject.text();
        searchText = htmlToSearchText(rawHtml);
        const extractedCover = zipCoverFromHtml(rawHtml, slug);
        if (!x.thumbnail_image && extractedCover) thumbnailImage = extractedCover;
      }
    }
    const templateValue = sourceType === "zip" ? `zip:${entryFile}` : sourceType === "link" ? `link:${externalUrl}` : (x.template || "default");
    await env.DB.prepare(
      `INSERT INTO pages(slug,title_en,title_ne,description_en,description_ne,content,template,department_id,category_id,is_popular,published,sort_order,updated_at,thumbnail_image,thumbnail_title_en,thumbnail_title_ne,thumbnail_summary_en,thumbnail_summary_ne,thumbnail_alt,thumbnail_focal_x,thumbnail_focal_y)
       VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
       ON CONFLICT(slug) DO UPDATE SET title_en=excluded.title_en,title_ne=excluded.title_ne,description_en=excluded.description_en,description_ne=excluded.description_ne,content=excluded.content,template=excluded.template,department_id=excluded.department_id,category_id=excluded.category_id,is_popular=excluded.is_popular,published=excluded.published,sort_order=excluded.sort_order,updated_at=excluded.updated_at,thumbnail_image=excluded.thumbnail_image,thumbnail_title_en=excluded.thumbnail_title_en,thumbnail_title_ne=excluded.thumbnail_title_ne,thumbnail_summary_en=excluded.thumbnail_summary_en,thumbnail_summary_ne=excluded.thumbnail_summary_ne,thumbnail_alt=excluded.thumbnail_alt,thumbnail_focal_x=excluded.thumbnail_focal_x,thumbnail_focal_y=excluded.thumbnail_focal_y`
    ).bind(slug,x.title_en,x.title_ne||"",x.description_en||"",x.description_ne||"",contentStr,templateValue,x.department_id||null,x.category_id||null,x.is_popular?1:0,x.published?1:0,Number(x.sort_order||0),updatedAt,thumbnailImage,String(x.thumbnail_title_en||"").slice(0,180),String(x.thumbnail_title_ne||"").slice(0,180),String(x.thumbnail_summary_en||x.description_en||searchText.slice(0,260)).slice(0,400),String(x.thumbnail_summary_ne||x.description_ne||searchText.slice(0,260)).slice(0,400),String(x.thumbnail_alt||"").slice(0,250),Math.max(0,Math.min(100,Number(x.thumbnail_focal_x??50))),Math.max(0,Math.min(100,Number(x.thumbnail_focal_y??50)))).run();
    if (x.published) {
      await env.DB.prepare("INSERT INTO page_search_index(page_slug,title,description,body_text,department_id,updated_at) VALUES(?,?,?,?,?,?) ON CONFLICT(page_slug) DO UPDATE SET title=excluded.title,description=excluded.description,body_text=excluded.body_text,department_id=excluded.department_id,updated_at=excluded.updated_at")
        .bind(slug,[x.title_en,x.title_ne].join(" "),[x.description_en,x.description_ne].join(" "),searchText,x.department_id||null,updatedAt).run();
    } else {
      await env.DB.prepare("DELETE FROM page_search_index WHERE page_slug=?").bind(slug).run();
    }
    await syncPageQa(env, {
      slug,
      title_en: x.title_en,
      title_ne: x.title_ne || "",
      description_en: x.description_en || "",
      description_ne: x.description_ne || "",
      thumbnail_summary_en: x.thumbnail_summary_en || "",
      thumbnail_summary_ne: x.thumbnail_summary_ne || "",
      template: templateValue,
      content: contentStr,
      published: !!x.published
    }, searchText, rawHtml);
    await clearAutoRedirect(env, `/${slug}`);
    const oldPageSlug = x.old_slug ? slugify(x.old_slug) : "";
    if (oldPageSlug && oldPageSlug.toLowerCase() !== slug.toLowerCase()) {
      await recordAutoRedirect(env, `/${oldPageSlug}`, `/${slug}`, "page_rename");
    }
    return json({
      ok: true,
      slug,
      source_type: sourceType,
      entry_file: entryFile,
      thumbnail_image: thumbnailImage,
      preview: `/_preview/${slug}`,
    });
  }
  // Upload ZIP asset or gallery add/replace → R2 + media table
  if (p === "/api/admin/pages/asset" && method === "POST") {
    if (!env.MEDIA) return json({ error: "R2 not configured." }, 503);
    const slug = slugify(req.headers.get("x-page-slug") || "");
    let rel = decodeURIComponent(req.headers.get("x-rel-path") || "index.html")
      .replace(/\\/g, "/")
      .replace(/^\/+/, "");
    if (!slug || !rel || rel.includes(".."))
      return json({ error: "slug and relative path required." }, 400);
    const file = await req.arrayBuffer();
    if (file.byteLength > 25 * 1024 * 1024)
      return json({ error: "File max 25 MB." }, 413);
    const type = req.headers.get("content-type") || "application/octet-stream";
    const departmentId = req.headers.get("x-department-id")
      ? Number(req.headers.get("x-department-id"))
      : null;
    const key = `pages/${slug}/${rel}`;
    await env.MEDIA.put(key, file, { httpMetadata: { contentType: type } });
    const url = `/_p/${slug}/${rel}`;
    const name = rel.split("/").pop() || rel;
    await env.DB.prepare("DELETE FROM media WHERE key=?").bind(key).run();
    await env.DB.prepare(
      "INSERT INTO media(key,name,url,content_type,size,department_id,page_slug,created_at) VALUES(?,?,?,?,?,?,?,?)"
    )
      .bind(
        key,
        name,
        url,
        type,
        file.byteLength,
        departmentId,
        slug,
        new Date().toISOString()
      )
      .run();
    return json({
      ok: true,
      key,
      url,
      name,
      page_slug: slug,
      department_id: departmentId,
    });
  }
  if (p.startsWith("/api/admin/pages/") && method === "DELETE") {
    const slug = decodeURIComponent(p.slice("/api/admin/pages/".length));
    const deletedObjects = await deletePageCascade(env, slug);
    await purgeAutoRedirectsTo(env, `/${slug}`);
    return json({ ok: true, deletedObjects });
  }

  // Categories (department-scoped)
  if (p === "/api/admin/categories" && method === "GET") {
    const dept = u.searchParams.get("department_id");
    if (dept)
      return json(
        (
          await env.DB.prepare(
            "SELECT * FROM categories WHERE department_id=? ORDER BY sort_order"
          )
            .bind(Number(dept))
            .all()
        ).results || []
      );
    return json(
      (
        await env.DB.prepare(
          "SELECT * FROM categories ORDER BY sort_order"
        ).all()
      ).results || []
    );
  }
  if (p === "/api/admin/categories" && method === "POST") {
    const x = await body(req);
    const slug = slugify(x.slug || x.name_en);
    if (!x.name_en || !x.department_id)
      return json({ error: "Name and department required." }, 400);
    if (x.id) {
      await env.DB.prepare(
        "UPDATE categories SET name_en=?,name_ne=?,slug=?,description_en=?,description_ne=?,image=?,department_id=?,visible=?,sort_order=? WHERE id=?"
      )
        .bind(
          x.name_en,
          x.name_ne || "",
          slug,
          x.description_en || "",
          x.description_ne || "",
          x.image || "",
          x.department_id,
          x.visible ? 1 : 0,
          Number(x.sort_order || 0),
          x.id
        )
        .run();
    } else {
      await env.DB.prepare(
        "INSERT INTO categories(name_en,name_ne,slug,description_en,description_ne,image,department_id,visible,sort_order) VALUES(?,?,?,?,?,?,?,?,?)"
      )
        .bind(
          x.name_en,
          x.name_ne || "",
          slug,
          x.description_en || "",
          x.description_ne || "",
          x.image || "",
          x.department_id,
          1,
          Number(x.sort_order || 0)
        )
        .run();
    }
    return json({ ok: true });
  }
  if (p.startsWith("/api/admin/categories/") && method === "DELETE") {
    await env.DB.prepare("DELETE FROM categories WHERE id=?")
      .bind(p.split("/").pop())
      .run();
    return json({ ok: true });
  }

  // Menus / Settings
  if (p === "/api/admin/menus" && method === "GET")
    return json(
      (await env.DB.prepare("SELECT * FROM menus ORDER BY sort_order").all())
        .results || []
    );
  if (p === "/api/admin/menus" && method === "POST") {
    const x = await body(req);
    if (x.id)
      await env.DB.prepare(
        "UPDATE menus SET label_en=?,label_ne=?,url=?,visible=?,sort_order=? WHERE id=?"
      )
        .bind(
          x.label_en,
          x.label_ne || "",
          x.url || "#",
          x.visible ? 1 : 0,
          Number(x.sort_order || 0),
          x.id
        )
        .run();
    else
      await env.DB.prepare(
        "INSERT INTO menus(label_en,label_ne,url,visible,sort_order) VALUES(?,?,?,?,?)"
      )
        .bind(
          x.label_en,
          x.label_ne || "",
          x.url || "#",
          x.visible === false ? 0 : 1,
          Number(x.sort_order || 0)
        )
        .run();
    return json({ ok: true });
  }
  if (p.startsWith("/api/admin/menus/") && method === "DELETE") {
    await env.DB.prepare("DELETE FROM menus WHERE id=?")
      .bind(p.split("/").pop())
      .run();
    return json({ ok: true });
  }
  if (p === "/api/admin/settings" && method === "POST") {
    const x = await body(req);
    for (const [k, v] of Object.entries(x)) {
      if (k === "site_management_links") continue;
      await env.DB.prepare(
        "INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value"
      )
        .bind(k, String(v))
        .run();
    }
    await syncSiteProfileQa(env, await getSettings(env));
    return json({ ok: true });
  }
  if (p === "/api/admin/management-links" && method === "GET") {
    const s = await getSettings(env);
    let links = [];
    try { links = JSON.parse(s.site_management_links || "[]"); } catch { links = []; }
    if (!Array.isArray(links)) links = [];
    return json({ links });
  }
  if (p === "/api/admin/management-links" && method === "POST") {
    const x = await body(req);
    const raw = Array.isArray(x.links) ? x.links : [];
    const clean = raw.slice(0, 120).map((item) => {
      const name = String(item?.name || "").trim().slice(0, 100);
      const category = String(item?.category || "Other").trim().slice(0, 50);
      const url = String(item?.url || "").trim().slice(0, 500);
      const note = String(item?.note || "").trim().slice(0, 260);
      return name ? { name, category, url, note } : null;
    }).filter(Boolean);
    await env.DB.prepare(
      "INSERT INTO settings(key,value) VALUES('site_management_links',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value"
    )
      .bind(JSON.stringify(clean))
      .run();
    return json({ ok: true, count: clean.length });
  }

  // Media
  if (p === "/api/admin/media" && method === "GET") {
    const dept = u.searchParams.get("department_id");
    const pageSlug = u.searchParams.get("page_slug");
    if (dept)
      return json(
        (
          await env.DB.prepare(
            "SELECT * FROM media WHERE department_id=? ORDER BY created_at DESC"
          )
            .bind(Number(dept))
            .all()
        ).results || []
      );
    if (pageSlug)
      return json(
        (
          await env.DB.prepare(
            "SELECT * FROM media WHERE page_slug=? ORDER BY created_at DESC"
          )
            .bind(pageSlug)
            .all()
        ).results || []
      );
    return json(
      (
        await env.DB.prepare(
          "SELECT * FROM media ORDER BY created_at DESC LIMIT 200"
        ).all()
      ).results || []
    );
  }
  if (p === "/api/admin/media/upload" && method === "POST") {
    if (!env.MEDIA) return json({ error: "R2 not configured." }, 503);
    const file = await req.arrayBuffer();
    const type = req.headers.get("content-type") || "application/octet-stream";
    const name = decodeURIComponent(
      req.headers.get("x-file-name") || "upload.bin"
    ).replace(/[^a-zA-Z0-9._-]/g, "_");
    const departmentId = req.headers.get("x-department-id")
      ? Number(req.headers.get("x-department-id"))
      : null;
    const pageSlug = req.headers.get("x-page-slug") || null;
    if (file.byteLength > 25 * 1024 * 1024)
      return json({ error: "Max 25 MB." }, 413);
    const key = `uploads/${crypto.randomUUID()}-${name}`;
    await env.MEDIA.put(key, file, { httpMetadata: { contentType: type } });
    const url = `/media/${key}`;
    await env.DB.prepare(
      "INSERT INTO media(key,name,url,content_type,size,department_id,page_slug,created_at) VALUES(?,?,?,?,?,?,?,?)"
    )
      .bind(
        key,
        name,
        url,
        type,
        file.byteLength,
        departmentId,
        pageSlug,
        new Date().toISOString()
      )
      .run();
    return json({ ok: true, key, url });
  }
  if (p.startsWith("/api/admin/media/") && method === "DELETE") {
    const key = decodeURIComponent(p.slice("/api/admin/media/".length));
    if (!key || key.includes("..")) return json({ error: "Invalid media key." }, 400);
    if (env.MEDIA) await env.MEDIA.delete(key);
    await env.DB.prepare("DELETE FROM media WHERE key=?").bind(key).run();
    return json({ ok: true });
  }

  // Messages + reply (text + optional attachments)
  if (p === "/api/admin/messages/sync" && method === "POST") {
    if (!env.RESEND_API_KEY || !env.DB) return json({error:"Resend receiving is not configured."},503);
    let imported=0, scanned=0, after="";
    try {
      for(let page=0;page<10;page++){
        const endpoint=new URL("https://api.resend.com/emails/receiving");
        endpoint.searchParams.set("limit","100");
        if(after) endpoint.searchParams.set("after",after);
        const response=await fetch(endpoint.toString(),{headers:{Authorization:"Bearer "+env.RESEND_API_KEY}});
        if(!response.ok) return json({error:"Resend inbox list failed: "+(await response.text()).slice(0,300)},502);
        const payload=await response.json(), data=payload.data||payload;
        const items=Array.isArray(data)?data:(data.data||[]);
        if(!items.length) break;
        for(const item of items){scanned++;const id=String(item.id||item.email_id||"");if(id&&await importReceivedEmail(env,id,item)) imported++;}
        const hasMore=Boolean(data.has_more||payload.has_more);
        after=String(items[items.length-1].id||items[items.length-1].email_id||"");
        if(!hasMore||!after) break;
      }
      return json({ok:true,imported,scanned});
    } catch(error){return json({error:String(error).slice(0,400),imported,scanned},502);}
  }
  // Keep Contact Us messages separate from the real info@ mailbox.
  if (p === "/api/admin/email" && method === "GET") {
    const folder = u.searchParams.get("folder") === "sent" ? "sent" : "inbox";
    if(folder==="sent"){
      const rows=await env.DB.prepare("SELECT m.*,1 AS is_read FROM messages m WHERE m.reply_text LIKE ? ORDER BY m.created_at DESC LIMIT 300").bind('{"outbound":true%').all();
      return json(rows.results||[]);
    }
    const rows=await env.DB.prepare("SELECT m.*,CASE WHEN r.message_id IS NULL THEN 0 ELSE 1 END AS is_read FROM messages m JOIN inbound_email_events e ON e.message_id=m.id LEFT JOIN admin_message_reads r ON r.message_id=m.id AND r.admin_email=? WHERE m.reply_text LIKE ? AND m.subject NOT LIKE '[Granshi]%' ORDER BY m.created_at DESC LIMIT 500").bind(who,'{"inbound":true%').all();
    const allowed=[];
    for(const row of (rows.results||[])){
      const event=await env.DB.prepare("SELECT recipients FROM inbound_email_events WHERE message_id=? LIMIT 1").bind(row.id).first();
      let recipients=[];try{recipients=JSON.parse(event?.recipients||"[]")}catch{}
      const addresses=recipients.map(v=>{const s=String(v||"").toLowerCase();const match=s.match(/<([^>]+)>/);return (match?match[1]:s).trim()});
      if(addresses.includes("info@gopalkoirala.com.np"))allowed.push(row);
    }
    return json(allowed.slice(0,300));
  }
  if (p === "/api/admin/email/send" && method === "POST") {
    const x = await body(req), to = String(x.to || "").trim().slice(0,180);
    const subject = String(x.subject || "").trim().slice(0,200), textBody = String(x.body || "").trim().slice(0,20000);
    const attachments = Array.isArray(x.attachments) ? x.attachments.slice(0,10) : [];
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(to)) return json({error:"Valid recipient email required."},400);
    if (!subject || !textBody) return json({error:"Subject and message are required."},400);
    const absUrl = (rawUrl) => { const v = String(rawUrl || ""); return v.startsWith("/") ? u.origin + v : v; };
    const attHtml = attachments.map(a=>'<p>Attachment: <a href="'+escapeHtml(absUrl(a.url))+'">'+escapeHtml(a.name||"file")+'</a></p>').join("");
    const html = '<div style="font:15px/1.7 Arial,sans-serif;white-space:pre-wrap">'+escapeHtml(textBody).replace(/\n/g,"<br>")+'</div>'+attHtml;
    const delivery = await sendEmail(env,{from:"info@gopalkoirala.com.np",to,subject,html,attachments});
    if (!delivery.sent) return json({error:"Email could not be sent.",detail:delivery.error||"Email service unavailable."},502);
    const stored = JSON.stringify({outbound:true,from:"info@gopalkoirala.com.np",attachments});
    await env.DB.prepare("INSERT INTO messages(department_id,name,email,subject,body,status,created_at,reply_text,replied_at) VALUES(NULL,?,?,?,?,?,?,?,?)").bind("Granshi",to,subject,textBody,"sent",new Date().toISOString(),stored,null).run();
    return json({ok:true});
  }
  if (p.match(/^\/api\/admin\/email\/\d+$/) && method === "DELETE") {
    const id=Number(p.split("/").pop());
    const row=await env.DB.prepare("SELECT id,reply_text FROM messages WHERE id=?").bind(id).first();
    if(!row || !(String(row.reply_text||"").startsWith('{"inbound":true') || String(row.reply_text||"").startsWith('{"outbound":true'))) return json({error:"Email not found."},404);
    // Keep the Resend event as a tombstone so manual Sync cannot restore a deleted email.
    await env.DB.prepare("UPDATE inbound_email_events SET message_id=NULL WHERE message_id=?").bind(id).run();
    await env.DB.prepare("DELETE FROM messages WHERE id=?").bind(id).run();
    return json({ok:true});
  }
  if (p.match(/^\/api\/admin\/email\/\d+\/reply$/) && method === "POST") {
    const id = p.split("/")[4], x = await body(req);
    const subject = String(x.subject || "").trim().slice(0,200), textBody = String(x.body || "").trim().slice(0,20000);
    const attachments = Array.isArray(x.attachments) ? x.attachments.slice(0,10) : [];
    const original = await env.DB.prepare("SELECT * FROM messages WHERE id=? AND reply_text LIKE ?").bind(id,'{"inbound":true%').first();
    if (!original) return json({error:"Incoming email not found."},404);
    if (!subject || !textBody) return json({error:"Subject and message are required."},400);
    const absUrl = (rawUrl) => { const v = String(rawUrl || ""); return v.startsWith("/") ? u.origin + v : v; };
    const attHtml = attachments.map(a=>'<p>Attachment: <a href="'+escapeHtml(absUrl(a.url))+'">'+escapeHtml(a.name||"file")+'</a></p>').join("");
    const html = '<div style="font:15px/1.7 Arial,sans-serif;white-space:pre-wrap">'+escapeHtml(textBody).replace(/\n/g,"<br>")+'</div>'+attHtml;
    const delivery = await sendEmail(env,{from:"info@gopalkoirala.com.np",to:original.email,subject,html,attachments});
    if (!delivery.sent) return json({error:"Reply could not be sent.",detail:delivery.error||"Email service unavailable."},502);
    const stored = JSON.stringify({outbound:true,from:"info@gopalkoirala.com.np",in_reply_to:Number(id),attachments});
    await env.DB.prepare("INSERT INTO messages(department_id,name,email,subject,body,status,created_at,reply_text,replied_at) VALUES(NULL,?,?,?,?,?,?,?,?)").bind("Granshi",original.email,subject,textBody,"sent",new Date().toISOString(),stored,null).run();
    return json({ok:true});
  }
  if (p === "/api/admin/messages" && method === "GET") {
    return json((await env.DB.prepare("SELECT m.*,d.name_en AS department_name,CASE WHEN r.message_id IS NULL THEN 0 ELSE 1 END AS is_read FROM messages m LEFT JOIN departments d ON d.id=m.department_id LEFT JOIN admin_message_reads r ON r.message_id=m.id AND r.admin_email=? WHERE (m.reply_text IS NULL OR (m.reply_text NOT LIKE ? AND m.reply_text NOT LIKE ?)) ORDER BY m.created_at DESC LIMIT 300").bind(who,'{"inbound":true%','{"outbound":true%').all()).results || []);
  }
  // Upload reply attachment → returns url (call before reply POST)
  if (p === "/api/admin/messages/attach" && method === "POST") {
    if (!env.MEDIA) return json({ error: "R2 not configured." }, 503);
    const file = await req.arrayBuffer();
    const type = req.headers.get("content-type") || "application/octet-stream";
    const name = decodeURIComponent(
      req.headers.get("x-file-name") || "attach.bin"
    ).replace(/[^a-zA-Z0-9._-]/g, "_");
    if (file.byteLength > 2 * 1024 * 1024)
      return json({ error: "Attachment max 2 MB after compression." }, 413);
    const key = `replies/${crypto.randomUUID()}-${name}`;
    await env.MEDIA.put(key, file, { httpMetadata: { contentType: type } });
    const url = `/media/${key}`;
    return json({
      ok: true,
      key,
      url,
      name,
      content_type: type,
      size: file.byteLength,
    });
  }
  if (p.match(/^\/api\/admin\/messages\/\d+\/reply$/) && method === "POST") {
    const id = p.split("/")[4];
    const x = await body(req);
    const reply = String(x.reply_text || x.reply || "")
      .trim()
      .slice(0, 5000);
    if (!reply) return json({ error: "Reply text required." }, 400);
    const attachments = Array.isArray(x.attachments)
      ? x.attachments.slice(0, 10)
      : [];
    const msg = await env.DB.prepare("SELECT * FROM messages WHERE id=?")
      .bind(id)
      .first();
    if (!msg) return json({ error: "Not found" }, 404);
    // Store attachments JSON at end of reply_text marker (no schema change required)
    const stored =
      attachments.length > 0
        ? reply + "\n\n<!--ATTACH:" + JSON.stringify(attachments) + "-->"
        : reply;
    const absUrl = (rawUrl) => { const v = String(rawUrl || ""); return v.startsWith("/") ? u.origin + v : v; };
    const attHtml = attachments
      .map((a) => {
        const href = escapeHtml(absUrl(a.url || ""));
        const n = escapeHtml(a.name || "file");
        const isImg =
          /\.(png|jpe?g|gif|webp)$/i.test(a.name || "") ||
          (a.content_type || "").startsWith("image/");
        if (isImg)
          return `<p><a href="${href}"><img src="${href}" alt="${n}" style="max-width:240px;border-radius:8px"></a></p>`;
        return `<p>Attachment: <a href="${href}">${n}</a></p>`;
      })
      .join("");
    const contactFooter = "थप सहयोग वा जानकारी आवश्यक परे हामीलाई info@gopalkoirala.com.np मा सिधै इमेल गर्नुहोला।";
    const finalReply = reply + "\n\n" + contactFooter;
    const storedReply = attachments.length > 0 ? finalReply + "\n\n<!--ATTACH:" + JSON.stringify(attachments) + "-->" : finalReply;
    const delivery = await sendEmail(env, {
      from: "noreply@gopalkoirala.com.np",
      replyTo: "info@gopalkoirala.com.np",
      to: msg.email,
      subject: `Re: ${msg.subject || "Your message to Granshi"}`,
      html: "<p>Hello " + escapeHtml(msg.name) + ",</p><p>" + escapeHtml(reply).replace(/\n/g, "<br>") + "</p>" + attHtml + "<p style='margin-top:22px;padding-top:14px;border-top:1px solid #ddd'>" + escapeHtml(contactFooter) + "</p><hr><p>Original: " + escapeHtml(msg.body || "") + "</p>",
      attachments,
    });
    if (!delivery.sent) return json({ error: "Reply could not be sent.", detail: delivery.error || "Email service unavailable." }, 502);
    await env.DB.prepare("UPDATE messages SET reply_text=?,replied_at=?,status=? WHERE id=?").bind(storedReply, new Date().toISOString(), "replied", id).run();
    return json({ ok: true });
  }
  if (p.startsWith("/api/admin/messages/") && method === "POST") {
    const x = await body(req);
    if (["new", "replied", "archived"].includes(x.status))
      await env.DB.prepare("UPDATE messages SET status=? WHERE id=?")
        .bind(x.status, p.split("/").pop())
        .run();
    return json({ ok: true });
  }
  if (p.startsWith("/api/admin/messages/") && method === "DELETE") {
    await env.DB.prepare("DELETE FROM messages WHERE id=?")
      .bind(p.split("/").pop())
      .run();
    return json({ ok: true });
  }

  if (p === "/api/admin/password" && method === "POST") {
    const x = await body(req);
    if (String(x.newPassword || "").length < 12)
      return json({ error: "Min 12 characters." }, 400);
    const old = await env.DB.prepare(
      "SELECT salt,password_hash FROM admins WHERE email=?"
    )
      .bind(who)
      .first();
    if (
      !old ||
      !(await verifyPassword(
        String(x.currentPassword || ""),
        old.salt,
        old.password_hash
      ))
    )
      return json({ error: "Current password incorrect." }, 401);
    const h = await passwordHash(x.newPassword);
    await env.DB.prepare(
      "UPDATE admins SET salt=?,password_hash=?,session_version=session_version+1,failed_login_attempts=0 WHERE email=?"
    ).bind(h.salt, h.hash, who).run();
    return json({ ok: true }, 200, { "set-cookie": clearCookie });
  }

  // Admin: comments moderation
  if (p === "/api/admin/comments" && method === "GET") {
    const rows = await safeAll(
      env,
      "SELECT * FROM comments ORDER BY created_at DESC LIMIT 300"
    );
    return json(rows);
  }
  if (p.match(/^\/api\/admin\/comments\/\d+\/status$/) && method === "POST") {
    const id = Number(p.split("/").slice(-2)[0]);
    const x = await body(req);
    const allowed = new Set(["pending", "read", "resolved", "approved", "spam"]);
    const nextStatus = String(x.status || "").toLowerCase();
    if (!allowed.has(nextStatus)) return json({ error: "Invalid feedback status." }, 400);
    const r = await env.DB.prepare("UPDATE comments SET status=? WHERE id=?").bind(nextStatus, id).run();
    if (!r?.meta?.changes) return json({ error: "Feedback item not found." }, 404);
    return json({ ok: true, status: nextStatus });
  }
  if (p.match(/^\/api\/admin\/comments\/\d+$/) && method === "POST") {
    const id = p.split("/").pop();
    const x = await body(req);
    if (
      x.status === "approved" ||
      x.status === "pending" ||
      x.status === "read" ||
      x.status === "resolved" ||
      x.status === "spam"
    ) {
      await env.DB.prepare("UPDATE comments SET status=? WHERE id=?")
        .bind(x.status, id)
        .run();
    }
    return json({ ok: true });
  }
  if (p.match(/^\/api\/admin\/comments\/\d+$/) && method === "DELETE") {
    await env.DB.prepare("DELETE FROM comments WHERE id=?")
      .bind(p.split("/").pop())
      .run();
    return json({ ok: true });
  }

  return json({ error: "API route not found." }, 404);
}

function commentsWidgetHtml(slug, lang = "en") {
  const s = escapeHtml(slug);
  const ne = lang === "ne";
  return `<section id="granshi-feedback" class="g-fb" data-slug="${s}">
<button type="button" id="g-fb-open" class="g-fb-open">${ne ? "सुझाव पठाउनुहोस्" : "Send Feedback"}</button>
<form id="g-fb-form" class="g-fb-form" hidden>
<div class="g-fb-fhd">
  <strong>${ne ? "सुझाव" : "Feedback"}</strong>
  <button type="button" id="g-fb-close" class="g-fb-close" aria-label="${ne ? "बन्द गर्नुहोस्" : "Close"}">✕</button>
</div>
<input name="name" maxlength="80" autocomplete="name" placeholder="${ne ? "नाम (वैकल्पिक)" : "Name (optional)"}">
<input name="email" type="email" maxlength="180" autocomplete="email" placeholder="${ne ? "इमेल (वैकल्पिक)" : "Email (optional)"}">
<input name="website" tabindex="-1" autocomplete="off" style="position:absolute;left:-9999px">
<textarea name="body" required maxlength="2000" rows="3" placeholder="${ne ? "आफ्नो सुझाव वा समस्या लेख्नुहोस्…" : "Write your suggestion or issue…"}"></textarea>
<button type="submit">${ne ? "पठाउनुहोस्" : "Send"}</button>
<p id="g-fb-msg" class="g-fb-msg"></p>
</form>
</section>
<style>
.g-fb{max-width:760px;margin:14px auto 18px;padding:10px 14px;border-top:1px solid #e5e7eb;font-family:system-ui,-apple-system,sans-serif;color:#111827;box-sizing:border-box;text-align:center}
.g-fb-open{display:inline-flex;align-items:center;justify-content:center;padding:8px 16px;border:1px solid #0f172a;border-radius:9px;background:#0f172a;color:#f5e4ba;font:600 13px system-ui,sans-serif;cursor:pointer;white-space:nowrap}
.g-fb-open:hover{opacity:.9}
.g-fb-form[hidden],.g-fb-open[hidden]{display:none!important}
.g-fb-form{text-align:left;padding:14px;background:#fff;border:1px solid #d1d5db;border-radius:12px;box-shadow:0 4px 18px rgba(15,23,42,.08);display:flex;flex-direction:column;gap:8px}
.g-fb-fhd{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:2px}
.g-fb-fhd strong{font-size:14px;color:#0f172a}
.g-fb-close{width:30px;height:30px;border:0;border-radius:7px;background:#f1f5f9;color:#334155;font-size:15px;cursor:pointer;display:grid;place-items:center}
.g-fb-close:hover{background:#e2e8f0}
.g-fb-form input,.g-fb-form textarea{width:100%;padding:8px 10px;border:1px solid #d1d5db;border-radius:8px;font:inherit;font-size:13.5px;box-sizing:border-box;background:#faf9f6;color:#111827}
.g-fb-form button[type=submit]{padding:9px 16px;border:0;border-radius:8px;background:#0f172a;color:#f5e4ba;font-weight:700;font-size:13px;cursor:pointer;align-self:flex-end}
.g-fb-msg{font-size:12.5px;margin:2px 0 0}.g-fb-msg.ok{color:#166534}.g-fb-msg.err{color:#b91c1c}
@media print{.g-fb{display:none!important}}
</style>
<script>
(function(){
var root=document.getElementById('granshi-feedback');if(!root)return;
var slug=root.getAttribute('data-slug'),openBtn=document.getElementById('g-fb-open'),closeBtn=document.getElementById('g-fb-close'),form=document.getElementById('g-fb-form'),msg=document.getElementById('g-fb-msg');
var ta=form.querySelector('textarea[name="body"]'),fbPushed=false;
function setOpen(open,fromPop){
  if(open&&form.hidden){
    form.hidden=false;openBtn.hidden=true;msg.textContent='';msg.className='g-fb-msg';
    try{history.pushState({granshiOverlay:'fb'},'');fbPushed=true;}catch(_){}
    if(ta&&ta.focus)try{ta.focus();}catch(_){}
  }else if(!open&&!form.hidden){
    form.hidden=true;openBtn.hidden=false;
    if(fbPushed){fbPushed=false;if(!fromPop){try{history.back();}catch(_){}}}
  }
}
openBtn.addEventListener('click',function(){setOpen(true);});
if(closeBtn)closeBtn.addEventListener('click',function(){setOpen(false);});
document.addEventListener('click',function(e){
  if(!form.hidden&&!root.contains(e.target)&&(!ta||!ta.value.trim()))setOpen(false);
});
document.addEventListener('keydown',function(e){if(e.key==='Escape'&&!form.hidden)setOpen(false);});
window.addEventListener('popstate',function(e){var st=e&&e.state;if(!form.hidden&&!(st&&(st.granshiOverlay==='fb'||st.gshOverlay==='drawer')))setOpen(false,true);});
form.addEventListener('submit',function(e){
e.preventDefault();msg.className='g-fb-msg';msg.textContent='${ne ? "पठाइँदैछ…" : "Sending…"}';
var fd=new FormData(form);
fetch('/api/comments',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({page_slug:slug,name:fd.get('name'),email:fd.get('email'),body:fd.get('body'),website:fd.get('website')})})
.then(function(r){return r.json().then(function(d){return{ok:r.ok,d:d}});})
.then(function(x){if(!x.ok)throw new Error(x.d.error||'Failed');msg.className='g-fb-msg ok';msg.textContent='${ne ? "धन्यवाद! तपाईंको सुझाव प्राप्त भयो।" : "Thank you! Your feedback has been received."}';form.reset();setTimeout(function(){setOpen(false);},1600);})
.catch(function(err){msg.className='g-fb-msg err';msg.textContent=err.message||'Error';});
});
})();
</script>`;
}

function isSensitiveTool(page, title = "", desc = "") {
  const kw = String(page?.seo_keywords || page?.keywords || "").toLowerCase();
  if (/\[no-agree\]|\bno-agree\b/.test(kw)) return false;
  if (/\[agree\]|\[sensitive\]|\bsensitive-tool\b|\brequires-agree\b/.test(kw)) return true;
  const hay = [
    page?.slug || "",
    page?.title_en || "",
    page?.title_ne || "",
    page?.description_en || "",
    page?.description_ne || "",
    title,
    desc,
    kw,
  ].join(" ").toLowerCase();
  const enRe = /\b(legal|law|lawyer|contract|agreement|tamasuk|tamashuk|kapali|affidavit|deed|petition|court|notice|kanun|nyaya|loan|emi|interest|tax|vat|audit|ledger|samuha|sahakari|cooperative|byaj|bank|khata|payroll|pension|medical|health|medicine|symptom|diagnosis|dosage|prescription|clinic|doctor|hospital|visa|passport|citizenship|license|nagarikta|sarkari|government|immigration|embassy)\b/i;
  const neRe = /(कानुन|कानूनी|अदालत|मुद्दा|तमसुक|कपाली|सम्झौता|करार|निवेदन|लिखत|बक्यौता|कर्जा|ऋण|ब्याज|कर|लेखा|समूह|सहकारी|खाता|बैंक|औषधि|स्वास्थ्य|रोग|लक्षण|डाक्टर|राहदानी|नागरिकता|लाइसेन्स|भिसा|सरकारी)/;
  return enRe.test(hay) || neRe.test(hay);
}

function appShellHtml(page, title, desc, lang = "en", feedbackOn = true, requiresAgree = false, manualHtml = "") {
  const ne = lang === "ne";
  const slugSafe = escapeHtml(page.slug || "");
  const titleSafe = escapeHtml(title || page.slug || "Tool");
  const descSafe = escapeHtml(desc || (ne ? "दैनिक काम सजिलो बनाउने डिजिटल उपकरण।" : "A practical digital tool for everyday use."));
  const altLangHref = ne ? "/" + encodeURIComponent(page.slug || "") : "/" + encodeURIComponent(page.slug || "") + "?lang=ne";
  const manualContent = manualHtml || `<ol>
        <li>${ne ? "मुख्य स्क्रिनमा आफ्नो मान, विवरण वा फाइल राख्नुहोस्।" : "Enter your values, details, or file on the main screen."}</li>
        <li>${ne ? "नतिजा तुरुन्तै तयार हुन्छ; चाहिँदा Save वा Print गर्नुहोस्।" : "Results update instantly; use Save or Print when needed."}</li>
        <li>${ne ? "डेटा सेभ हुने टुलमा समय-समयमा Backup डाउनलोड गर्नुहोस्।" : "For ledger/tracker tools, download a Backup periodically."}</li>
      </ol>`;
  return `<div id="gsh-root" data-slug="${slugSafe}" data-require-agree="${requiresAgree ? "1" : "0"}">
<header id="gsh-bar" role="banner">
  <a id="gsh-home" href="${ne ? "/?lang=ne" : "/"}" aria-label="${ne ? "सबै उपकरण" : "All tools"}">←</a>
  <strong id="gsh-title">${titleSafe}</strong>
  <button type="button" id="gsh-menu-btn" aria-label="${ne ? "एप मेनु" : "App menu"}" aria-expanded="false">☰</button>
</header>
<div id="gsh-backdrop" hidden></div>
<aside id="gsh-drawer" hidden role="dialog" aria-modal="true" aria-label="${ne ? "एप मेनु" : "App menu"}">
  <div id="gsh-d-head">
    <strong>${titleSafe}</strong>
    <button type="button" id="gsh-d-close" aria-label="${ne ? "बन्द" : "Close"}">✕</button>
  </div>
  <nav id="gsh-d-nav">
    <button type="button" data-gsh-pane="settings">${ne ? "सेटिङ" : "Settings"}</button>
    <button type="button" data-gsh-pane="manual">${ne ? "प्रयोग विधि" : "User Manual"}</button>
    <button type="button" data-gsh-pane="about">${ne ? "यस एपको बारेमा" : "About This App"}</button>
    ${feedbackOn ? `<button type="button" data-gsh-pane="feedback">${ne ? "सुझाव पठाउनुहोस्" : "Send Feedback"}</button>` : ""}
    <a href="${ne ? "/?lang=ne" : "/"}">${ne ? "← सबै उपकरणहरू" : "← All Tools"}</a>
  </nav>
  <div id="gsh-panes">
    <div class="gsh-pane" id="gsh-pane-settings" hidden>
      <h4>${ne ? "टुल सेटिङ" : "Tool Settings"}</h4>
      <div class="gsh-set-row">
        <span>${ne ? "भाषा" : "Language"}</span>
        <a class="gsh-act-btn" href="${escapeHtml(altLangHref)}">${ne ? "English" : "नेपाली"}</a>
      </div>
      <div class="gsh-set-row">
        <span>${ne ? "अक्षरको साइज" : "Text Size"}</span>
        <div class="gsh-btn-grp">
          <button type="button" class="gsh-act-btn" data-gsh-fs="0.92">A-</button>
          <button type="button" class="gsh-act-btn" data-gsh-fs="1">A</button>
          <button type="button" class="gsh-act-btn" data-gsh-fs="1.12">A+</button>
        </div>
      </div>
      <div class="gsh-set-row">
        <span>${ne ? "प्रिन्ट / PDF" : "Print / PDF"}</span>
        <button type="button" class="gsh-act-btn" id="gsh-print-btn">${ne ? "प्रिन्ट" : "Print"}</button>
      </div>
      ${requiresAgree ? `<div class="gsh-set-row">
        <span>${ne ? "सहमति सूचना" : "Tool Notice"}</span>
        <button type="button" class="gsh-act-btn" id="gsh-reack-btn">${ne ? "फेरि देखाउनुहोस्" : "Show again"}</button>
      </div>` : ""}
    </div>
    <div class="gsh-pane" id="gsh-pane-manual" hidden>
      <h4>${ne ? "प्रयोग विधि" : "User Manual"}</h4>
      <div class="gsh-manual-body">${manualContent}</div>
    </div>
    <div class="gsh-pane" id="gsh-pane-about" hidden>
      <h4>${ne ? "यस एपको बारेमा" : "About This App"}</h4>
      <p>${descSafe}</p>
    </div>
    <div class="gsh-pane" id="gsh-pane-feedback" hidden>
      <h4>${ne ? "सुझाव तथा प्रतिक्रिया" : "Feedback & Suggestions"}</h4>
      <form id="gsh-fb-form">
        <input name="name" maxlength="80" placeholder="${ne ? "नाम (वैकल्पिक)" : "Name (optional)"}">
        <input name="email" type="email" maxlength="180" placeholder="${ne ? "इमेल (वैकल्पिक)" : "Email (optional)"}">
        <input name="website" tabindex="-1" autocomplete="off" style="position:absolute;left:-9999px">
        <textarea name="body" required maxlength="2000" rows="3" placeholder="${ne ? "आफ्नो सुझाव वा समस्या लेख्नुहोस्…" : "Write your suggestion or issue…"}"></textarea>
        <button type="submit">${ne ? "पठाउनुहोस्" : "Send Feedback"}</button>
        <p id="gsh-fb-msg"></p>
      </form>
    </div>
  </div>
</aside>
<div id="gsh-gate" hidden role="dialog" aria-modal="true" aria-labelledby="gsh-gate-t">
  <div id="gsh-gate-card">
    <h3 id="gsh-gate-t">${titleSafe}</h3>
    <p id="gsh-gate-d">${descSafe}</p>
    <p id="gsh-gate-n">${ne ? "यो स्वतन्त्र व्यक्तिगत उपकरण हो — कुनै आधिकारिक सरकारी, बैंक वा कानुनी एप होइन। महत्त्वपूर्ण निर्णयअघि आधिकारिक स्रोतबाट पुष्टि गर्नुहोस्।" : "Independent personal tool — not an official government, bank, or legal app. Please verify important details with official sources."}</p>
    <div id="gsh-gate-act">
      <a href="${ne ? "/?lang=ne" : "/"}" id="gsh-gate-back">${ne ? "पछाडि" : "Back"}</a>
      <button type="button" id="gsh-gate-ok">${ne ? "OK / सहमति" : "OK / Agree"}</button>
    </div>
  </div>
</div>
</div>
<style>
html{overflow-x:hidden}
body{box-sizing:border-box;padding-top:44px!important;overflow-x:hidden}
header.bar,header.bar.no-print,header.topbar,header[role="banner"]:not(#gsh-bar),body>header:not(#gsh-bar){display:none!important}
#gsh-pane-manual [data-lang="${ne ? "en" : "ne"}"]{display:none!important}
#gsh-bar{position:fixed;top:0;left:0;right:0;height:44px;z-index:9990;background:#0f172a;color:#f8fafc;display:flex;align-items:center;justify-content:space-between;padding:0 6px;gap:8px;font-family:system-ui,-apple-system,sans-serif;border-bottom:1px solid rgba(216,180,106,.35)}
#gsh-home,#gsh-menu-btn,#gsh-d-close{width:36px;height:36px;display:grid;place-items:center;border:0;border-radius:8px;background:transparent;color:#f8fafc;font-size:18px;text-decoration:none;cursor:pointer;flex-shrink:0}
#gsh-home:hover,#gsh-menu-btn:hover{background:rgba(255,255,255,.12)}
#gsh-title{font-size:13.5px;font-weight:700;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;flex:1;text-align:center;color:#f5e4ba}
#gsh-backdrop{position:fixed;inset:0;z-index:9995;background:rgba(15,23,42,.52)}
#gsh-backdrop[hidden],#gsh-drawer[hidden],#gsh-gate[hidden],.gsh-pane[hidden]{display:none!important}
#gsh-drawer{position:fixed;top:0;right:0;bottom:0;width:min(320px,88vw);z-index:9996;background:#ffffff;color:#111827;font-family:system-ui,-apple-system,sans-serif;display:flex;flex-direction:column;overflow-y:auto;box-shadow:-12px 0 36px rgba(15,23,42,.24)}
#gsh-d-head{display:flex;align-items:center;justify-content:space-between;padding:10px 12px 10px 16px;background:#0f172a;color:#f5e4ba;font-size:14px}
#gsh-d-nav{display:flex;flex-direction:column;border-bottom:1px solid #e5e7eb;padding:6px}
#gsh-d-nav button,#gsh-d-nav a{width:100%;text-align:left;padding:10px 12px;border:0;border-radius:8px;background:transparent;color:#111827;font:600 13.5px system-ui,sans-serif;text-decoration:none;cursor:pointer}
#gsh-d-nav button:hover,#gsh-d-nav a:hover,#gsh-d-nav button.on{background:#f3f1ec;color:#0f172a}
#gsh-panes{padding:14px 16px;font-size:13.5px;line-height:1.55}
.gsh-pane h4{margin:0 0 8px;font-size:14.5px;color:#0f172a}
.gsh-pane p,.gsh-pane li{margin:0 0 8px;color:#334155}
.gsh-pane ol{margin:0;padding-left:18px}
.gsh-manual-body h2,.gsh-manual-body h3{font-size:13.5px;margin:10px 0 4px;color:#0f172a}
.gsh-manual-body p{font-size:12.5px;line-height:1.55;margin:0 0 8px;color:#334155}
.gsh-guide-hint{max-width:760px;margin:8px auto 0;padding:0 12px;text-align:center;font-family:system-ui,-apple-system,sans-serif}
.gsh-guide-hint button{border:1px solid #cbd5e1;background:#fff;color:#334155;border-radius:999px;padding:5px 12px;font-size:12px;font-weight:600;cursor:pointer}
.gsh-guide-hint button:hover{border-color:#0f172a;color:#0f172a}
.gsh-set-row{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:9px 0;border-bottom:1px solid #eef2f6}
.gsh-set-row:last-child{border-bottom:0}
.gsh-set-row span{font-size:13px;font-weight:600;color:#1e293b}
.gsh-btn-grp{display:flex;gap:4px}
.gsh-act-btn{display:inline-flex;align-items:center;justify-content:center;padding:6px 10px;border:1px solid #cbd5e1;border-radius:7px;background:#f8fafc;color:#0f172a;font:600 12.5px system-ui,sans-serif;text-decoration:none;cursor:pointer}
.gsh-act-btn:hover{background:#e2e8f0}
#gsh-fb-form{display:flex;flex-direction:column;gap:8px}
#gsh-fb-form input,#gsh-fb-form textarea{width:100%;box-sizing:border-box;padding:9px 10px;border:1px solid #cbd5e1;border-radius:8px;font:inherit;font-size:13.5px;background:#faf9f6;color:#111827}
#gsh-fb-form button{padding:10px;border:0;border-radius:8px;background:#0f172a;color:#fff;font-weight:700;cursor:pointer}
#gsh-fb-msg{margin:0;font-size:12.5px;font-weight:600}
#gsh-gate{position:fixed;inset:0;z-index:9999;background:rgba(15,23,42,.72);backdrop-filter:blur(4px);display:grid;place-items:center;padding:16px;font-family:system-ui,-apple-system,sans-serif}
#gsh-gate-card{width:min(360px,100%);background:#fff;color:#111827;border-radius:14px;padding:20px;box-shadow:0 20px 50px rgba(15,23,42,.35)}
#gsh-gate-t{margin:0 0 6px;font-size:17px;color:#0f172a}
#gsh-gate-d{margin:0 0 10px;font-size:13.5px;color:#334155;line-height:1.45}
#gsh-gate-n{margin:0 0 16px;padding:10px 12px;background:#f5eedc;border-radius:8px;font-size:12.5px;color:#3f3112;line-height:1.45}
#gsh-gate-act{display:flex;gap:8px;justify-content:flex-end;align-items:center}
#gsh-gate-back{padding:10px 14px;border-radius:8px;border:1px solid #cbd5e1;color:#334155;text-decoration:none;font-size:13.5px;font-weight:600}
#gsh-gate-ok{padding:10px 18px;border:0;border-radius:8px;background:#0f172a;color:#f5e4ba;font-size:13.5px;font-weight:700;cursor:pointer}
@media print{body{padding-top:0!important}#gsh-root,#gsh-bar,#gsh-drawer,#gsh-backdrop,#gsh-gate,.gsh-guide-hint{display:none!important}}
</style>
<script>
(function(){
var root=document.getElementById('gsh-root');if(!root)return;
var slug=root.getAttribute('data-slug')||'tool';
var ackKey='granshi_ack_'+slug;
var menuBtn=document.getElementById('gsh-menu-btn'),drawer=document.getElementById('gsh-drawer'),bd=document.getElementById('gsh-backdrop'),closeBtn=document.getElementById('gsh-d-close');
var gate=document.getElementById('gsh-gate'),gateOk=document.getElementById('gsh-gate-ok');
function showPane(name){
  document.querySelectorAll('.gsh-pane').forEach(function(p){p.hidden=p.id!=='gsh-pane-'+name;});
  document.querySelectorAll('#gsh-d-nav button[data-gsh-pane]').forEach(function(b){b.classList.toggle('on',b.getAttribute('data-gsh-pane')===name);});
}
var drawerPushed=false;
function setDrawer(open,pane,fromPop){
  if(open){
    var wasHidden=drawer.hidden;
    drawer.hidden=false;bd.hidden=false;menuBtn.setAttribute('aria-expanded','true');
    showPane(pane||'settings');
    if(wasHidden){try{history.pushState({gshOverlay:'drawer'},'');drawerPushed=true;}catch(_){}}
  }else{
    if(drawer.hidden)return;
    drawer.hidden=true;bd.hidden=true;menuBtn.setAttribute('aria-expanded','false');
    if(drawerPushed){drawerPushed=false;if(!fromPop){try{history.back();}catch(_){}}}
  }
}
menuBtn.addEventListener('click',function(){setDrawer(drawer.hidden,'settings');});
closeBtn.addEventListener('click',function(){setDrawer(false);});
bd.addEventListener('click',function(){setDrawer(false);});
document.querySelectorAll('#gsh-d-nav button[data-gsh-pane]').forEach(function(b){
  b.addEventListener('click',function(){showPane(b.getAttribute('data-gsh-pane'));});
});
document.querySelectorAll('[data-gsh-open-pane]').forEach(function(b){
  b.addEventListener('click',function(){setDrawer(true,b.getAttribute('data-gsh-open-pane')||'manual');});
});
document.addEventListener('keydown',function(e){if(e.key==='Escape'&&!drawer.hidden)setDrawer(false);});
window.addEventListener('popstate',function(e){var st=e&&e.state;if(!drawer.hidden&&!(st&&st.gshOverlay==='drawer'))setDrawer(false,null,true);});
var fsKey='granshi_fs_'+slug;
function applyFs(v){var n=parseFloat(v);if(!isFinite(n)||n<0.85||n>1.25)n=1;document.documentElement.style.fontSize=Math.round(n*100)+'%';}
try{var savedFs=localStorage.getItem(fsKey);if(savedFs)applyFs(savedFs);}catch(_){}
document.querySelectorAll('[data-gsh-fs]').forEach(function(b){
  b.addEventListener('click',function(){var v=b.getAttribute('data-gsh-fs');applyFs(v);try{localStorage.setItem(fsKey,v);}catch(_){}});
});
var printBtn=document.getElementById('gsh-print-btn');
if(printBtn)printBtn.addEventListener('click',function(){setDrawer(false);setTimeout(function(){window.print();},180);});
var requireAgree=root.getAttribute('data-require-agree')==='1';
var reackBtn=document.getElementById('gsh-reack-btn');
if(reackBtn)reackBtn.addEventListener('click',function(){try{localStorage.removeItem(ackKey);}catch(_){}setDrawer(false);gate.hidden=false;});
if(requireAgree){try{if(localStorage.getItem(ackKey)!=='1')gate.hidden=false;}catch(_){gate.hidden=false;}}
gateOk.addEventListener('click',function(){
  try{localStorage.setItem(ackKey,'1');}catch(_){}
  gate.hidden=true;
});
var fb=document.getElementById('gsh-fb-form'),msg=document.getElementById('gsh-fb-msg');
if(fb){fb.addEventListener('submit',function(e){
  e.preventDefault();msg.style.color='#475569';msg.textContent='${ne ? "पठाइँदैछ…" : "Sending…"}';
  var fd=new FormData(fb);
  fetch('/api/comments',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({page_slug:slug,name:fd.get('name'),email:fd.get('email'),body:fd.get('body'),website:fd.get('website')})})
  .then(function(r){return r.json().then(function(d){return{ok:r.ok,d:d}});})
  .then(function(x){if(!x.ok)throw new Error(x.d.error||'Failed');msg.style.color='#166534';msg.textContent='${ne ? "धन्यवाद! तपाईंको सुझाव प्राप्त भयो।" : "Thank you! Your feedback has been received."}';fb.reset();})
  .catch(function(err){msg.style.color='#b91c1c';msg.textContent=err.message||'Error';});
});}
})();
</script>`;
}

export default {
  async scheduled(controller, env, ctx) {
    ctx.waitUntil(runScheduledDiagnosis(env,controller.scheduledTime).catch(e=>console.error("Nightly diagnosis failed",e)));
  },
  async fetch(req, env, ctx) {
    const u = new URL(req.url);
    const isPublicHtmlMethod = req.method === "GET" || req.method === "HEAD";
    const isExcludedFromCanonical =
      u.pathname.startsWith("/api/") ||
      u.pathname.startsWith("/admin") ||
      u.pathname.startsWith("/_preview/") ||
      u.pathname.startsWith("/_p/") ||
      u.pathname.startsWith("/media/") ||
      u.pathname.startsWith("/download/") ||
      u.pathname.startsWith("/games/") ||
      u.pathname === "/sitemap.xml" ||
      u.pathname === "/robots.txt";
    // Consolidate www/http, /index.html, trailing slashes, and redundant ?lang=en into ONE single 301 hop.
    if (isPublicHtmlMethod && !isExcludedFromCanonical) {
      const target = new URL(u.toString());
      let needsRedirect = false;
      const canonicalBase = seoOrigin(u);
      const hostLower = target.hostname.toLowerCase();
      if (hostLower === "www.gopalkoirala.com.np" || (hostLower === "gopalkoirala.com.np" && target.protocol !== "https:")) {
        const cu = new URL(canonicalBase);
        target.protocol = cu.protocol;
        target.host = cu.host;
        needsRedirect = true;
      }
      if (target.pathname === "/index.html") {
        target.pathname = "/";
        needsRedirect = true;
      } else if (target.pathname.endsWith("/index.html")) {
        target.pathname = target.pathname.slice(0, -"/index.html".length) || "/";
        needsRedirect = true;
      }
      const lastSeg = target.pathname.split("/").pop() || "";
      if (target.pathname.length > 1 && target.pathname.endsWith("/") && !lastSeg.includes(".")) {
        target.pathname = target.pathname.replace(/\/+$/, "") || "/";
        needsRedirect = true;
      }
      if (target.searchParams.get("lang") === "en") {
        target.searchParams.delete("lang");
        needsRedirect = true;
      }
      // Bare /dept or /dept/ has no listing page; consolidate directly to / in 1 hop.
      if (target.pathname === "/dept") {
        target.pathname = "/";
        needsRedirect = true;
      }
      if (needsRedirect) {
        return Response.redirect(target.toString(), 301);
      }
    }
    const isMaintBypassPath =
      u.pathname.startsWith("/api/") ||
      u.pathname.startsWith("/admin") ||
      u.pathname.startsWith("/_preview/") ||
      u.pathname.startsWith("/_p/") ||
      u.pathname.startsWith("/media/") ||
      u.pathname.startsWith("/download/") ||
      /^\/apps\/[^/]+\/icon\.svg$/i.test(u.pathname) ||
      u.pathname === "/sitemap.xml" ||
      u.pathname === "/robots.txt" ||
      u.pathname === "/manifest.webmanifest" ||
      u.pathname === "/sw.js" ||
      u.pathname === "/icon.svg" ||
      /\.(css|js|mjs|json|webmanifest|png|jpe?g|webp|gif|svg|ico|woff2?|ttf|eot|map|txt|xml|apk|aab|pdf)$/i.test(u.pathname);
    let siteHubApp = null;
    if (isPublicHtmlMethod && !isMaintBypassPath) {
      siteHubApp = await getSiteHubConfig(env);
      if (siteHubApp && Number(siteHubApp.maintenance_mode) === 1) {
        const maintSettings = await getSettings(env);
        const maintLang = u.searchParams.get("lang") === "ne" ? "ne" : "en";
        return new Response(renderSiteMaintenanceHtml(siteHubApp, maintLang, maintSettings), {
          status: 503,
          headers: {
            "content-type": "text/html; charset=utf-8",
            "cache-control": "no-store",
            "retry-after": "300",
            "x-robots-tag": "noindex, nofollow",
          },
        });
      }
    }
    const siteNotice = buildSiteNoticeData(siteHubApp);
    // Lightweight drop-in script for external web apps: /embed/app-guard.js?app=<app-id>
    if (u.pathname === "/embed/app-guard.js" && (req.method === "GET" || req.method === "HEAD")) {
      const origin = seoOrigin(u);
      const script = `(function(){
  try{
    var sc=document.currentScript;
    var srcUrl=sc&&sc.src?new URL(sc.src):null;
    var appId=(sc&&sc.getAttribute('data-app'))||(srcUrl&&srcUrl.searchParams.get('app'))||'';
    appId=String(appId||'').trim().toLowerCase();
    if(!appId)return;
    var hub='${origin}';
    var langParam=(new URLSearchParams(location.search).get('lang')==='ne'||String(document.documentElement.lang||'').toLowerCase().indexOf('ne')===0)?'ne':'en';
    var dismissedKey='';
    var wasHidden=false;
    function hashStr(s){var h=5381;s=String(s||'');for(var i=0;i<s.length;i++)h=((h<<5)+h+s.charCodeAt(i))|0;return (h>>>0).toString(36);}
    function pick(ne,en){return langParam==='ne'?(ne||en||''):(en||ne||'');}
    function buildSafeHtmlNodes(raw){
      var str=String(raw||'').trim();
      if(!str)return null;
      try{
        var doc=new DOMParser().parseFromString('<div>'+str+'</div>','text/html');
        var root=doc.body&&doc.body.firstChild;
        if(!root)return null;
        var badTags={SCRIPT:1,IFRAME:1,OBJECT:1,EMBED:1,FORM:1,INPUT:1,TEXTAREA:1,SELECT:1,OPTION:1,META:1,LINK:1,BASE:1};
        function clean(node){
          if(node.nodeType===3)return document.createTextNode(node.nodeValue||'');
          if(node.nodeType!==1)return null;
          var tag=String(node.tagName||'').toUpperCase();
          if(badTags[tag])return null;
          if(tag==='STYLE'){
            var css=String(node.textContent||'');
            if(/@import|expression\\s*\\(|javascript:/i.test(css))return null;
            var st=document.createElement('style');
            st.textContent=css;
            return st;
          }
          var out=document.createElement(tag.toLowerCase());
          var attrs=node.attributes||[];
          for(var i=0;i<attrs.length;i++){
            var name=attrs[i].name;
            var ln=name.toLowerCase();
            var val=String(attrs[i].value||'');
            if(ln.indexOf('on')===0)continue;
            if((ln==='href'||ln==='src'||ln==='xlink:href')&&/^\\s*(javascript:|vbscript:|data:text\\/html)/i.test(val))continue;
            if(ln==='style'&&/expression\\s*\\(|javascript:|@import/i.test(val))continue;
            try{out.setAttribute(name,val);}catch(_){}
          }
          for(var j=0;j<node.childNodes.length;j++){
            var ch=clean(node.childNodes[j]);
            if(ch)out.appendChild(ch);
          }
          return out;
        }
        var wrap=document.createElement('div');
        wrap.style.cssText='width:100%;overflow:hidden';
        for(var k=0;k<root.childNodes.length;k++){
          var c=clean(root.childNodes[k]);
          if(c)wrap.appendChild(c);
        }
        return wrap.childNodes.length?wrap:null;
      }catch(_){return null;}
    }
    function applyCfg(cfg){
      if(!cfg||cfg.ok===false)return;
      if(cfg.maintenance_mode){
        if(document.getElementById('granshi-app-maint'))return;
        var ov=document.createElement('div');
        ov.id='granshi-app-maint';
        ov.style.cssText='position:fixed;inset:0;z-index:2147483647;display:grid;place-items:center;padding:20px;background:#faf9f6;color:#111827;font-family:system-ui,-apple-system,sans-serif';
        var card=document.createElement('div');
        card.style.cssText='width:min(480px,100%);background:#fff;border:1px solid #e5e7eb;border-radius:16px;padding:28px 22px;text-align:center;box-shadow:0 12px 32px rgba(15,23,42,.1)';
        var tag=document.createElement('div');
        tag.textContent=langParam==='ne'?'मर्मत मोड':'Maintenance Mode';
        tag.style.cssText='display:inline-block;padding:4px 10px;border-radius:6px;background:#fff7ed;border:1px solid #fed7aa;color:#9a3412;font-size:11px;font-weight:800;text-transform:uppercase;margin-bottom:12px';
        var h=document.createElement('h2');
        h.textContent=String(cfg.name||appId)+(langParam==='ne'?' — मर्मतमा छ':' — Under Maintenance');
        h.style.cssText='margin:0 0 10px;font-size:20px;color:#0f172a';
        var p=document.createElement('p');
        p.textContent=pick(cfg.maintenance_msg_ne,cfg.maintenance_msg_en)||(langParam==='ne'?'अहिले मर्मत कार्य भइरहेको छ। कृपया केही समयपछि पुनः प्रयास गर्नुहोस्।':'This service is temporarily under maintenance. Please check back shortly.');
        p.style.cssText='margin:0 0 18px;font-size:14.5px;line-height:1.6;color:#334155;white-space:pre-wrap';
        var btn=document.createElement('button');
        btn.type='button';
        btn.textContent=langParam==='ne'?'पुनः जाँच गर्नुहोस्':'Try Again';
        btn.style.cssText='padding:10px 18px;border:0;border-radius:9px;background:#0f172a;color:#f5e4ba;font-weight:700;cursor:pointer';
        btn.onclick=function(){location.reload();};
        card.appendChild(tag);card.appendChild(h);card.appendChild(p);card.appendChild(btn);
        ov.appendChild(card);
        (document.body||document.documentElement).appendChild(ov);
        return;
      }
      var oldOv=document.getElementById('granshi-app-maint');
      if(oldOv)oldOv.remove();
      var nMsg=pick(cfg.notice_ne,cfg.notice_en);
      var safeHtmlNode=cfg.notice_html?buildSafeHtmlNodes(cfg.notice_html):null;
      var oldBar=document.getElementById('granshi-app-notice');
      if(!nMsg&&!safeHtmlNode){if(oldBar)oldBar.remove();return;}
      var lvl=cfg.notice_level==='critical'?'critical':(cfg.notice_level==='warn'?'warn':'info');
      var nKey=hashStr(appId+'|'+lvl+'|'+(cfg.notice_en||'')+'|'+(cfg.notice_ne||'')+'|'+(cfg.notice_html||'').slice(0,120)+'|'+(cfg.updated_at||''));
      if(dismissedKey===nKey)return;
      if(oldBar&&oldBar.getAttribute('data-k')===nKey)return;
      if(oldBar)oldBar.remove();
      var bar=document.createElement('div');
      bar.id='granshi-app-notice';
      bar.setAttribute('data-k',nKey);
      var cls=document.createElement('button');
      cls.type='button';cls.textContent='✕';
      cls.setAttribute('aria-label',langParam==='ne'?'बन्द गर्नुहोस्':'Dismiss');
      cls.onclick=function(){dismissedKey=nKey;bar.remove();};
      if(safeHtmlNode){
        bar.style.cssText='width:100%;box-sizing:border-box;position:relative;z-index:2147483640;font:500 13.5px/1.45 system-ui,-apple-system,sans-serif';
        bar.appendChild(safeHtmlNode);
        if(nMsg){
          var sub=document.createElement('div');
          sub.textContent=nMsg;
          sub.style.cssText='padding:6px 14px;background:#f8fafc;border-bottom:1px solid #e2e8f0;color:#1e293b;font-size:13px';
          bar.appendChild(sub);
        }
        cls.style.cssText='position:absolute;top:8px;right:10px;border:0;background:rgba(15,23,42,.58);color:#fff;cursor:pointer;font-size:14px;width:28px;height:28px;border-radius:999px;display:grid;place-items:center';
        bar.appendChild(cls);
      }else{
        var bg=lvl==='critical'?'#fef2f2':(lvl==='warn'?'#fffbeb':'#eff6ff');
        var bd=lvl==='critical'?'#fecaca':(lvl==='warn'?'#fde68a':'#bfdbfe');
        var fg=lvl==='critical'?'#991b1b':(lvl==='warn'?'#92400e':'#1e3a8a');
        bar.style.cssText='width:100%;box-sizing:border-box;padding:10px 14px;background:'+bg+';border-bottom:1px solid '+bd+';color:'+fg+';font:500 13.5px/1.45 system-ui,-apple-system,sans-serif;display:flex;align-items:center;gap:10px;position:relative;z-index:2147483640';
        var bdg=document.createElement('span');
        bdg.textContent=lvl==='critical'?(langParam==='ne'?'अत्यावश्यक':'IMPORTANT'):(lvl==='warn'?(langParam==='ne'?'सूचना':'NOTICE'):(langParam==='ne'?'जानकारी':'UPDATE'));
        bdg.style.cssText='flex-shrink:0;font-size:10.5px;font-weight:800;padding:2px 7px;border-radius:4px;background:rgba(15,23,42,.08)';
        var txt=document.createElement('span');
        txt.textContent=nMsg;
        txt.style.cssText='flex:1;min-width:0;word-break:break-word';
        cls.style.cssText='flex-shrink:0;border:0;background:transparent;color:inherit;cursor:pointer;font-size:14px;padding:4px 6px';
        bar.appendChild(bdg);bar.appendChild(txt);bar.appendChild(cls);
      }
      var root=document.body||document.documentElement;
      if(root.firstChild)root.insertBefore(bar,root.firstChild);else root.appendChild(bar);
    }
    function run(){
      fetch(hub+'/api/public/app-config/'+encodeURIComponent(appId),{cache:'no-store'})
        .then(function(r){return r.ok?r.json():null;})
        .then(applyCfg)
        .catch(function(){});
    }
    if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',run);else run();
    document.addEventListener('visibilitychange',function(){
      if(document.hidden){wasHidden=true;}
      else if(wasHidden){wasHidden=false;dismissedKey='';run();}
    });
    window.addEventListener('pageshow',function(e){if(e&&e.persisted){dismissedKey='';run();}});
    setInterval(run,30000);
  }catch(_){}
})();`;
      return new Response(req.method === "HEAD" ? null : script, {
        status: 200,
        headers: {
          "content-type": "application/javascript; charset=utf-8",
          "access-control-allow-origin": "*",
          "cache-control": "no-store",
        },
      });
    }
    // Stable shared APK download redirect: /download/<app-id> -> current apk_url (paused during Maintenance)
    if (u.pathname.startsWith("/download/") && (req.method === "GET" || req.method === "HEAD")) {
      await ensureHubTables(env);
      const dlAppId = normalizeHubAppId(decodeURIComponent(u.pathname.slice("/download/".length).split("/")[0] || ""));
      if (!dlAppId) return new Response("Not found", { status: 404, headers: { "x-robots-tag": "noindex" } });
      const appRow = await env.DB.prepare(
        "SELECT app_id, name, apk_url, enabled, maintenance_mode, maintenance_msg_en, maintenance_msg_ne FROM connected_apps WHERE app_id=? AND enabled=1"
      ).bind(dlAppId).first().catch(() => null);
      if (appRow && Number(appRow.maintenance_mode) === 1) {
        const ne = u.searchParams.get("lang") === "ne";
        const msg = ne
          ? (appRow.maintenance_msg_ne || appRow.maintenance_msg_en || `${appRow.name} अहिले मर्मत तथा अद्यावधिकको क्रममा छ।`)
          : (appRow.maintenance_msg_en || appRow.maintenance_msg_ne || `${appRow.name} is temporarily under maintenance. Downloads are paused.`);
        const accept = String(req.headers.get("accept") || "");
        if (req.method === "GET" && accept.includes("text/html")) {
          const settings = await getSettings(env);
          const maintHtml = renderSiteMaintenanceHtml({
            maintenance_msg_en: `${appRow.name}: ${msg}`,
            maintenance_msg_ne: `${appRow.name}: ${msg}`,
          }, ne ? "ne" : "en", settings);
          return new Response(maintHtml, {
            status: 503,
            headers: {
              "content-type": "text/html; charset=utf-8",
              "cache-control": "no-store",
              "retry-after": "300",
              "x-robots-tag": "noindex, nofollow",
            },
          });
        }
        return new Response(`${appRow.name} is in maintenance mode: ${msg}`, {
          status: 503,
          headers: {
            "content-type": "text/plain; charset=utf-8",
            "cache-control": "no-store",
            "retry-after": "300",
            "x-robots-tag": "noindex, nofollow",
          },
        });
      }
      const targetUrl = sanitizePublicAppConfigUrl(appRow?.apk_url || "");
      if (!appRow || !targetUrl) {
        return new Response("Download not available for this app.", { status: 404, headers: { "content-type": "text/plain; charset=utf-8", "x-robots-tag": "noindex", "cache-control": "no-store" } });
      }
      if (isSelfDownloadRedirectUrl(targetUrl, dlAppId, u.origin)) {
        return new Response(`Invalid download target: /download/${dlAppId} cannot point to itself. Open Granshi Central -> ${appRow.name} -> Info -> Public & APK -> Edit and paste the real source .apk URL.`, { status: 409, headers: { "content-type": "text/plain; charset=utf-8", "x-robots-tag": "noindex", "cache-control": "no-store" } });
      }
      const absTarget = targetUrl.startsWith("/") ? seoOrigin(u) + targetUrl : targetUrl;
      if (req.method === "GET") {
        const inc = env.DB.prepare("UPDATE connected_apps SET download_count = COALESCE(download_count, 0) + 1 WHERE app_id=?").bind(dlAppId).run().catch(() => {});
        if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(inc);
        else await inc;
      }
      return new Response(null, {
        status: 302,
        headers: {
          location: absTarget,
          "cache-control": "no-store",
          "x-robots-tag": "noindex",
        },
      });
    }
    // Auto-generated branded app icon SVG: /apps/<app-id>/icon.svg (used automatically when no custom icon_url is synced)
    const iconSvgMatch = u.pathname.match(/^\/apps\/([^/]+)\/icon\.svg$/);
    if (iconSvgMatch && (req.method === "GET" || req.method === "HEAD")) {
      await ensureHubTables(env);
      const iconAppId = normalizeHubAppId(decodeURIComponent(iconSvgMatch[1] || ""));
      const a = iconAppId ? await env.DB.prepare("SELECT app_id, name FROM connected_apps WHERE app_id=? AND enabled=1 AND is_builtin=0").bind(iconAppId).first().catch(() => null) : null;
      const svg = generateAutoAppIconSvg(a?.name || iconAppId || "Granshi", a?.app_id || iconAppId || "granshi");
      return new Response(svg, {
        headers: {
          "content-type": "image/svg+xml; charset=utf-8",
          "cache-control": "public, max-age=86400",
        },
      });
    }
    // Auto-generated Google Play-ready Privacy Policy page for EVERY connected public app: /apps/<app-id>/privacy
    const privMatch = u.pathname.match(/^\/apps\/([^/]+)\/privacy\/?$/);
    if (privMatch && (req.method === "GET" || req.method === "HEAD")) {
      await ensureHubTables(env);
      let decodedPrivId = "";
      try { decodedPrivId = decodeURIComponent(privMatch[1] || ""); } catch { decodedPrivId = privMatch[1] || ""; }
      const privAppId = normalizeHubAppId(decodedPrivId);
      const a = privAppId ? await env.DB.prepare("SELECT * FROM connected_apps WHERE app_id=? AND enabled=1 AND is_builtin=0 AND COALESCE(show_in_public,1)=1").bind(privAppId).first().catch(() => null) : null;
      if (a) {
        if (decodedPrivId !== a.app_id) {
          const qsCanon = u.searchParams.get("lang") === "ne" ? "?lang=ne" : "";
          return Response.redirect(`${seoOrigin(u)}/apps/${encodeURIComponent(a.app_id)}/privacy${qsCanon}`, 301);
        }
        const settings = await getSettings(env);
        const lang = u.searchParams.get("lang") === "ne" ? "ne" : "en";
        const ne = lang === "ne";
        const qs = ne ? "?lang=ne" : "";
        const supportEmail = String(a.support_email || settings.contact_email || "info@gopalkoirala.com.np").trim();
        const pkgName = String(a.package_name || "").trim();
        const dataSafety = ne ? (a.data_safety_ne || a.data_safety_en || "") : (a.data_safety_en || a.data_safety_ne || "");
        const perms = ne ? (a.permissions_summary_ne || a.permissions_summary_en || "") : (a.permissions_summary_en || a.permissions_summary_ne || "");
        const updatedDate = String(a.updated_at || new Date().toISOString()).slice(0, 10);
        const pageTitle = ne ? `${a.name} — गोपनीयता नीति (Privacy Policy)` : `${a.name} — Privacy Policy`;
        const pageDesc = ne
          ? `${a.name} को आधिकारिक गोपनीयता नीति, डेटा सुरक्षा र प्रयोगकर्ता अधिकार।`
          : `Official Privacy Policy and Data Safety details for ${a.name} by Granshi.`;
        const bodyHtml = `<section class="page-hero"><div class="wrap">
          <p style="margin:0 0 8px"><a href="/apps/${encodeURIComponent(a.app_id)}${qs}" style="color:#475569;font:600 13.5px system-ui,sans-serif">← ${escapeHtml(a.name)}</a></p>
          <h1>${escapeHtml(pageTitle)}</h1>
          <p>${ne ? `अन्तिम अद्यावधिक: ${escapeHtml(updatedDate)} · विकासकर्ता: ग्रान्शी (Gopal Prasad Koirala)` : `Last updated: ${escapeHtml(updatedDate)} · Developer: Granshi (Gopal Prasad Koirala)`}</p>
        </div></section>
        <article class="wrap">
          <h2 class="blk-h">${ne ? "१. परिचय" : "1. Overview"}</h2>
          <p class="blk-p">${ne
            ? `यो गोपनीयता नीति <b>${escapeHtml(a.name)}</b>${pkgName ? ` (<code>${escapeHtml(pkgName)}</code>)` : ""} एप र यससँग सम्बन्धित सेवाहरूमा लागू हुन्छ। प्रयोगकर्ताको गोपनीयता र डेटा सुरक्षा हाम्रो पहिलो प्राथमिकता हो।`
            : `This Privacy Policy explains how <b>${escapeHtml(a.name)}</b>${pkgName ? ` (<code>${escapeHtml(pkgName)}</code>)` : ""}, published by Granshi (Gopal Prasad Koirala), handles information and protects user privacy.`}</p>
          <h2 class="blk-h">${ne ? "२. डेटा सुरक्षा र संकलन" : "2. Data Safety & Collection"}</h2>
          <p class="blk-p" style="white-space:pre-wrap">${escapeHtml(dataSafety || (ne
            ? "यो एपले तपाईंको निजी सामग्री अनावश्यक रूपमा बाहिर पठाउँदैन वा बिक्री गर्दैन। एप चलाउन, सुरक्षा कायम गर्न र प्रयोगकर्ताले आफैं पठाएका सुझाव/समस्या समाधान गर्न मात्र आवश्यक न्यूनतम प्राविधिक जानकारी प्रयोग हुन सक्छ।"
            : "This app does not sell personal data or collect private content unnecessarily. Only minimal technical data required to operate the service, keep it secure, and respond to voluntary support/feedback submissions may be processed."))}</p>
          ${perms ? `<h2 class="blk-h">${ne ? "३. अनुमतिहरू (Permissions)" : "3. App Permissions"}</h2><p class="blk-p" style="white-space:pre-wrap">${escapeHtml(perms)}</p>` : ""}
          <h2 class="blk-h">${ne ? (perms ? "४." : "३.") + " तेस्रो-पक्ष सेवाहरू र विज्ञापन" : (perms ? "4." : "3.") + " Third-Party Services & Links"}</h2>
          <p class="blk-p">${ne
            ? "यदि एपमा बाहिरी डाउनलोड लिङ्क, Google Play Store वा अन्य सेवाहरू जोडिएका छन् भने तिनका आ-आफ्नै गोपनीयता नीति लागू हुन सक्छन्। समग्र वेबसाइट नीतिहरू ग्रान्शीको मुख्य गोपनीयता नीतिमा हेर्न सकिन्छ।"
            : "Where external services (such as Google Play Store, cloud hosting, or optional analytics) are used, their respective privacy policies apply. Site-wide policies are available in the main Granshi Privacy Policy."}</p>
          <p class="blk-p"><a href="/legal/privacy${qs}" style="color:#0f172a;text-decoration:underline;font-weight:600">${ne ? "मुख्य ग्रान्शी गोपनीयता नीति हेर्नुहोस् →" : "Read the main Granshi Privacy Policy →"}</a></p>
          <h2 class="blk-h">${ne ? (perms ? "५." : "४.") + " डेटा मेटाउने र सम्पर्क" : (perms ? "5." : "4.") + " Data Deletion & Contact"}</h2>
          <p class="blk-p">${ne
            ? `कुनै पनि डेटा हटाउन, सुधार गर्न वा गोपनीयतासम्बन्धी प्रश्न सोध्न सिधै <a href="mailto:${escapeHtml(supportEmail)}" style="text-decoration:underline;font-weight:600">${escapeHtml(supportEmail)}</a> मा सम्पर्क गर्नुहोस्।`
            : `To request data deletion, review, or ask privacy questions about ${escapeHtml(a.name)}, contact us at <a href="mailto:${escapeHtml(supportEmail)}" style="text-decoration:underline;font-weight:600">${escapeHtml(supportEmail)}</a>.`}</p>
        </article>`;
        return new Response(
          pageChrome(pageTitle, pageDesc, bodyHtml, settings, lang, { origin: seoOrigin(u), pathname: `/apps/${encodeURIComponent(a.app_id)}/privacy`, hasNepaliVariant: true, siteNotice }),
          { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "public, max-age=0, must-revalidate" } }
        );
      }
    }
    // Auto-generated official detail page for EVERY connected public app: /apps/<app-id>
    if (u.pathname.startsWith("/apps/") && u.pathname !== "/apps/" && (req.method === "GET" || req.method === "HEAD")) {
      await ensureHubTables(env);
      const rawSeg = u.pathname.slice("/apps/".length).replace(/\/+$/, "");
      if (rawSeg && !rawSeg.includes("/")) {
        let decodedDetailId = "";
        try { decodedDetailId = decodeURIComponent(rawSeg); } catch { decodedDetailId = rawSeg; }
        const detailAppId = normalizeHubAppId(decodedDetailId);
        const a = detailAppId ? await env.DB.prepare("SELECT * FROM connected_apps WHERE app_id=? AND enabled=1 AND is_builtin=0 AND COALESCE(show_in_public,1)=1").bind(detailAppId).first().catch(() => null) : null;
        if (a) {
          if (decodedDetailId !== a.app_id) {
            const qsCanon = u.searchParams.get("lang") === "ne" ? "?lang=ne" : "";
            return Response.redirect(`${seoOrigin(u)}/apps/${encodeURIComponent(a.app_id)}${qsCanon}`, 301);
          }
          const settings = await getSettings(env);
          const lang = u.searchParams.get("lang") === "ne" ? "ne" : "en";
          const ne = lang === "ne";
          const qs = ne ? "?lang=ne" : "";
          const origin = seoOrigin(u);
          const safeApk = sanitizePublicAppConfigUrl(a.apk_url);
          const dlHref = safeApk ? `/download/${encodeURIComponent(a.app_id)}` : "";
          const isApkOnly = a.app_type === "apk";
          const webHref = !isApkOnly ? sanitizePublicAppConfigUrl(a.base_url || "") : "";
          const playUrl = sanitizePublicAppConfigUrl(a.play_store_url || "");
          const privacyHref = sanitizePublicAppConfigUrl(a.privacy_url || "") || `/apps/${encodeURIComponent(a.app_id)}/privacy${qs}`;
          const iconSrc = resolveAppIconUrl(a);
          const iconAbs = iconSrc.startsWith("http") ? iconSrc : origin + iconSrc;
          const appDesc = ne ? (a.description_ne || a.description_en || "") : (a.description_en || a.description_ne || "");
          const notice = ne ? (a.notice_ne || a.notice_en || "") : (a.notice_en || a.notice_ne || "");
          const maint = Boolean(a.maintenance_mode);
          const maintMsg = ne ? (a.maintenance_msg_ne || a.maintenance_msg_en || "अहिले मर्मतमा छ।") : (a.maintenance_msg_en || a.maintenance_msg_ne || "Temporarily under maintenance.");
          const releaseNotes = ne ? (a.release_notes_ne || a.release_notes_en || "") : (a.release_notes_en || a.release_notes_ne || "");
          const sha256 = String(a.apk_sha256 || "").trim().toLowerCase();
          const apkSize = String(a.apk_size || "").trim();
          const pkgName = String(a.package_name || "").trim();
          const category = String(a.category || "Utilities").trim();
          const minAndroid = String(a.min_android || "").trim();
          const contentRating = String(a.content_rating || "Everyone").trim();
          const supportEmail = String(a.support_email || settings.contact_email || "info@gopalkoirala.com.np").trim();
          const rawFeatures = ne ? (a.features_ne || a.features_en || "") : (a.features_en || a.features_ne || "");
          const featureItems = rawFeatures.split(/\r?\n/).map((s) => s.replace(/^[-•*]\s*/, "").trim()).filter(Boolean).slice(0, 12);
          const dataSafety = ne ? (a.data_safety_ne || a.data_safety_en || "") : (a.data_safety_en || a.data_safety_ne || "");
          const perms = ne ? (a.permissions_summary_ne || a.permissions_summary_en || "") : (a.permissions_summary_en || a.permissions_summary_ne || "");
          const screenshots = parseScreenshotsList(a.screenshots_json);
          const linkedPage = a.page_slug ? await env.DB.prepare("SELECT slug FROM pages WHERE slug=? AND published=1").bind(a.page_slug).first().catch(() => null) : null;
          const relatedApps = await safeAll(
            env,
            "SELECT app_id, name, app_type, icon_url, latest_version, category, description_en, description_ne FROM connected_apps WHERE enabled=1 AND is_builtin=0 AND COALESCE(show_in_public,1)=1 AND app_id<>? ORDER BY COALESCE(sort_order,0) ASC, name ASC LIMIT 4",
            [a.app_id]
          );
          const typeTxt = a.app_type === "apk" ? (ne ? "एन्ड्रोइड APK" : "Android APK") : a.app_type === "hybrid" ? (ne ? "वेब + APK" : "Web + APK") : (ne ? "वेब एप" : "Web App");
          const metaParts = [escapeHtml(category), escapeHtml(typeTxt)];
          if (a.latest_version) metaParts.push("v" + escapeHtml(a.latest_version));
          if (apkSize) metaParts.push(escapeHtml(apkSize));
          if (Number(a.download_count || 0) > 0 && dlHref) metaParts.push(Number(a.download_count).toLocaleString() + (ne ? " डाउनलोड" : " downloads"));
          const ctas = [];
          if (maint) {
            ctas.push(`<span class="gad-btn gad-btn-maint" aria-disabled="true">${ne ? "मर्मत मोड सक्रिय · डाउनलोड रोकिएको छ" : "Maintenance Mode ON · Access Paused"}</span>`);
          } else {
            if (playUrl) ctas.push(`<a class="gad-btn gad-btn-pri" href="${escapeHtml(playUrl)}" target="_blank" rel="noopener noreferrer">${ne ? "Google Play मा पाउनुहोस् ↗" : "Get it on Google Play ↗"}</a>`);
            if (dlHref) ctas.push(`<a class="gad-btn ${playUrl ? "gad-btn-sec" : "gad-btn-pri"}" href="${escapeHtml(dlHref)}" rel="nofollow noopener">${ne ? "आधिकारिक APK डाउनलोड ↓" : "Download Official APK ↓"}</a>`);
            if (webHref) ctas.push(`<a class="gad-btn ${(dlHref || playUrl) ? "gad-btn-sec" : "gad-btn-pri"}" href="${escapeHtml(webHref)}" target="_blank" rel="noopener noreferrer">${ne ? "वेब एप खोल्नुहोस् ↗" : "Open App ↗"}</a>`);
          }
          if (linkedPage?.slug) ctas.push(`<a class="gad-btn gad-btn-sec" href="/${encodeURIComponent(linkedPage.slug)}${qs}">${ne ? "विस्तृत गाइड →" : "Full Guide →"}</a>`);
          const detailRows = [
            [ne ? "विकासकर्ता" : "Developer", "Granshi (Gopal Prasad Koirala)"],
            [ne ? "श्रेणी" : "Category", category],
          ];
          if (pkgName) detailRows.push([ne ? "प्याकेज नाम" : "Package ID", pkgName]);
          if (a.latest_version) detailRows.push([ne ? "संस्करण" : "Version", "v" + a.latest_version]);
          if (a.min_version) detailRows.push([ne ? "न्यूनतम संस्करण" : "Minimum Version", "v" + a.min_version]);
          if (apkSize) detailRows.push([ne ? "फाइल साइज" : "File Size", apkSize]);
          if (minAndroid) detailRows.push([ne ? "Android आवश्यकता" : "Requires Android", minAndroid]);
          if (contentRating) detailRows.push([ne ? "उमेर रेटिङ" : "Content Rating", contentRating]);
          if (a.updated_at) detailRows.push([ne ? "अद्यावधिक मिति" : "Updated", String(a.updated_at).slice(0, 10)]);
          if (dlHref) detailRows.push([ne ? "स्थायी डाउनलोड लिङ्क" : "Official Download Link", origin + dlHref]);
          const jsonLd = {
            "@context": "https://schema.org",
            "@type": a.app_type === "web" ? "WebApplication" : "SoftwareApplication",
            name: a.name,
            url: origin + "/apps/" + encodeURIComponent(a.app_id),
            image: iconAbs,
            applicationCategory: category + "Application",
            operatingSystem: a.app_type === "web" ? "All" : (minAndroid || "Android"),
            description: appDesc || `${a.name} is an official Granshi app.`,
            offers: { "@type": "Offer", price: "0", priceCurrency: "USD" },
            publisher: { "@type": "Organization", name: "Granshi", url: origin },
            ...(a.latest_version ? { softwareVersion: a.latest_version } : {}),
            ...(apkSize ? { fileSize: apkSize } : {}),
            ...(dlHref ? { downloadUrl: origin + dlHref } : {}),
          };
          const jsonLdSafe = JSON.stringify(jsonLd).replace(/</g, "\\u003c");
          const detailCss = `<style>
            .gad-back{display:inline-flex;align-items:center;gap:6px;margin:0 0 14px;color:#475569;text-decoration:none;font:600 13.5px system-ui,sans-serif}
            .gad-back:hover{color:#101a2c}
            .gad-hero{display:flex;align-items:center;gap:16px;flex-wrap:wrap}
            .gad-ico{width:76px;height:76px;border-radius:18px;overflow:hidden;flex-shrink:0;box-shadow:0 8px 22px rgba(16,26,44,.14);background:#101a2c}
            .gad-ico img{width:100%;height:100%;object-fit:cover;display:block}
            .gad-meta{margin:6px 0 0;color:#475569;font-size:14px}
            .gad-trust{display:flex;flex-wrap:wrap;gap:14px;margin:10px 0 0;font-size:12.5px;color:#0f766e;font-weight:600}
            .gad-card{background:#fff;border:1px solid #e2e8f0;border-radius:14px;padding:18px;margin:16px 0}
            .gad-card h2{margin:0 0 10px;font-size:16.5px;color:#101a2c}
            .gad-ctas{display:flex;flex-wrap:wrap;gap:10px;margin:18px 0 6px}
            .gad-btn{display:inline-flex;align-items:center;justify-content:center;min-height:46px;padding:0 18px;border-radius:10px;font:700 14.5px system-ui,sans-serif;text-decoration:none;border:1px solid transparent;cursor:pointer}
            .gad-btn-pri{background:#101a2c;color:#f5e4ba}
            .gad-btn-pri:hover{background:#1c2d4b}
            .gad-btn-sec{background:#f1f5f9;color:#101a2c;border-color:#cbd5e1}
            .gad-btn-sec:hover{background:#e2e8f0}
            .gad-btn-maint{background:#fff7ed;color:#9a3412;border-color:#fed7aa;cursor:not-allowed}
            .gad-note{padding:12px 15px;border-radius:10px;margin:12px 0;font-size:14px;border:1px solid #bfdbfe;background:#eff6ff;color:#1e3a8a}
            .gad-note.is-warn{background:#fffbeb;border-color:#fde68a;color:#92400e}
            .gad-note.is-critical{background:#fef2f2;border-color:#fecaca;color:#991b1b}
            .gad-note.is-maint{background:#fff7ed;border-color:#fed7aa;color:#9a3412}
            .gad-feats{margin:0;padding-left:18px;display:grid;gap:7px;color:#334155;font-size:14.5px;line-height:1.55}
            .gad-shots{display:flex;gap:12px;overflow-x:auto;padding-bottom:6px;scroll-snap-type:x mandatory}
            .gad-shots img{height:320px;width:auto;border-radius:12px;border:1px solid #e2e8f0;scroll-snap-align:start;flex-shrink:0;background:#f8fafc}
            .gad-kv{display:flex;justify-content:space-between;gap:12px;padding:9px 0;border-bottom:1px solid #f1f5f9;font-size:14px;flex-wrap:wrap}
            .gad-kv:last-child{border-bottom:0}
            .gad-kv span{color:#64748b;font-weight:600}
            .gad-kv b,.gad-kv a{color:#101a2c;word-break:break-all;text-align:right}
            .gad-kv a{text-decoration:underline}
            .gad-tech summary{cursor:pointer;font-weight:600;color:#475569;font-size:13.5px;padding:6px 0}
            .gad-sha{background:#f8fafc;border:1px solid #e2e8f0;border-radius:10px;padding:10px 12px;margin-top:8px;display:flex;gap:10px;align-items:center;justify-content:space-between;flex-wrap:wrap}
            .gad-sha code{font:600 12px ui-monospace,SFMono-Regular,Consolas,monospace;color:#0f172a;word-break:break-all;flex:1;min-width:180px}
            .gad-copy{background:#fff;border:1px solid #cbd5e1;color:#101a2c;border-radius:8px;padding:7px 12px;font:600 12.5px system-ui,sans-serif;cursor:pointer;min-height:38px}
            .gad-pre{white-space:pre-wrap;margin:0;line-height:1.68;color:#334155;font-size:14.5px}
            .gad-faq details{border-bottom:1px solid #f1f5f9;padding:9px 0}
            .gad-faq details:last-child{border-bottom:0}
            .gad-faq summary{cursor:pointer;font-weight:600;color:#101a2c;font-size:14px}
            .gad-faq p{margin:6px 0 0;color:#475569;font-size:13.5px;line-height:1.6}
            .gad-rel{display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:12px}
            .gad-rel a{display:flex;align-items:center;gap:10px;padding:12px;border:1px solid #e2e8f0;border-radius:12px;background:#f8fafc;text-decoration:none;color:inherit}
            .gad-rel a:hover{border-color:#cbd5e1;background:#fff}
            .gad-rel img{width:40px;height:40px;border-radius:10px;object-fit:cover;flex-shrink:0}
          </style>`;
          const noticeLvlCls = a.notice_level === "critical" ? " is-critical" : a.notice_level === "warn" ? " is-warn" : "";
          const bodyHtml = `${detailCss}<script type="application/ld+json">${jsonLdSafe}</script>
          <section class="page-hero"><div class="wrap">
            <a class="gad-back" href="/apps${qs}">← ${ne ? "सबै एप्स" : "All Granshi Apps"}</a>
            <div class="gad-hero">
              <div class="gad-ico"><img src="${escapeHtml(iconSrc)}" alt="${escapeHtml(a.name)}" width="76" height="76"></div>
              <div style="min-width:0;flex:1">
                <h1 style="margin:0">${escapeHtml(a.name)}</h1>
                <p class="gad-meta">${metaParts.join(" · ")}</p>
                <div class="gad-trust">
                  <span>✓ ${ne ? "आधिकारिक ग्रान्शी एप" : "Official Granshi App"}</span>
                  <span>✓ ${ne ? "निःशुल्क" : "Free"}</span>
                  ${privacyHref ? `<a href="${escapeHtml(privacyHref)}" style="color:#0f766e;text-decoration:underline">✓ ${ne ? "गोपनीयता नीति" : "Privacy Policy"}</a>` : ""}
                </div>
              </div>
            </div>
            ${maint ? `<div class="gad-note is-maint"><b>${ne ? "मर्मत सूचना:" : "Maintenance:"}</b> ${escapeHtml(maintMsg)}</div>` : ""}
            ${a.notice_html ? `<div class="gad-note${noticeLvlCls}" style="padding:0;overflow:hidden">${sanitizeBannerHtml(a.notice_html)}${notice ? `<div style="padding:8px 14px">${escapeHtml(notice)}</div>` : ""}</div>` : notice ? `<div class="gad-note${noticeLvlCls}"><b>${ne ? "सूचना:" : "Notice:"}</b> ${escapeHtml(notice)}</div>` : ""}
            ${ctas.length ? `<div class="gad-ctas">${ctas.join("")}</div>` : ""}
          </div></section>
          <section class="wrap" style="padding-bottom:44px">
            <div class="gad-card"><h2>${ne ? "एपको बारेमा" : "About this app"}</h2><p class="gad-pre">${escapeHtml(appDesc || (ne
              ? `${a.name} ग्रान्शी (Gopal Prasad Koirala) द्वारा विकसित आधिकारिक एप हो। सुरक्षित र निरन्तर अपडेटका लागि सधैं यही आधिकारिक पेज प्रयोग गर्नुहोस्।`
              : `${a.name} is an official application published by Granshi (Gopal Prasad Koirala). Always use this official page for verified information, privacy details, and direct updates.`))}</p></div>
            ${featureItems.length ? `<div class="gad-card"><h2>${ne ? "मुख्य विशेषताहरू" : "Key Features"}</h2><ul class="gad-feats">${featureItems.map((f) => `<li>${escapeHtml(f)}</li>`).join("")}</ul></div>` : ""}
            ${screenshots.length ? `<div class="gad-card"><h2>${ne ? "स्क्रिनशटहरू" : "Screenshots"}</h2><div class="gad-shots">${screenshots.map((s, i) => `<img src="${escapeHtml(s)}" alt="${escapeHtml(a.name)} screenshot ${i + 1}" loading="lazy">`).join("")}</div></div>` : ""}
            ${releaseNotes ? `<div class="gad-card"><h2>${ne ? "नयाँ के छ?" : "What's New"}</h2><p class="gad-pre">${escapeHtml(releaseNotes)}</p></div>` : ""}
            <div class="gad-card"><h2>${ne ? "डेटा सुरक्षा र गोपनीयता" : "Data Safety & Privacy"}</h2>
              <p class="gad-pre">${escapeHtml(dataSafety || (ne
                ? "ग्रान्शीले प्रयोगकर्ताको गोपनीयतालाई सम्मान गर्दछ र निजी जानकारी बिक्री गर्दैन। विस्तृत जानकारीका लागि तलको गोपनीयता नीति हेर्नुहोस्।"
                : "Granshi respects user privacy and does not sell personal data. Read the dedicated app privacy policy below for full details."))}</p>
              ${perms ? `<p class="gad-pre" style="margin-top:10px;font-size:13.5px;color:#475569"><b>${ne ? "अनुमतिहरू:" : "Permissions:"}</b> ${escapeHtml(perms)}</p>` : ""}
              <p style="margin:12px 0 0"><a href="${escapeHtml(privacyHref)}" style="color:#0f172a;text-decoration:underline;font:600 13.5px system-ui,sans-serif">${ne ? `${escapeHtml(a.name)} गोपनीयता नीति पढ्नुहोस् →` : `Read ${escapeHtml(a.name)} Privacy Policy →`}</a></p>
            </div>
            <div class="gad-card"><h2>${ne ? "एप विवरण (Specifications)" : "App Information"}</h2>
              ${detailRows.map(([k, v]) => `<div class="gad-kv"><span>${escapeHtml(k)}</span><b>${escapeHtml(v)}</b></div>`).join("")}
              <div class="gad-kv"><span>${ne ? "सम्पर्क / सपोर्ट" : "Support Email"}</span><a href="mailto:${escapeHtml(supportEmail)}">${escapeHtml(supportEmail)}</a></div>
              <div class="gad-kv"><span>${ne ? "गोपनीयता नीति" : "Privacy Policy"}</span><a href="${escapeHtml(privacyHref)}">${ne ? "हेर्नुहोस् →" : "View Privacy Policy →"}</a></div>
              ${sha256 ? `<details class="gad-tech" style="margin-top:10px;border-top:1px solid #f1f5f9;padding-top:6px">
                <summary>${ne ? "प्राविधिक र सुरक्षा प्रमाणीकरण (SHA-256 — ऐच्छिक)" : "Technical & Security Verification (SHA-256 — Optional)"}</summary>
                <p style="margin:6px 0 8px;color:#64748b;font-size:13px;line-height:1.5">${ne ? "साधारण प्रयोगकर्तालाई यो जाँच्न जरुरी छैन। सुरक्षा परीक्षण गर्न चाहनेले डाउनलोड गरिएको APK सँग यो कोड मिलाउन सक्नुहुन्छ।" : "Regular users can skip this. Advanced users who want to verify the downloaded APK file integrity can compare this checksum."}</p>
                <div class="gad-sha"><code id="gadSha">${escapeHtml(sha256)}</code><button type="button" class="gad-copy" onclick="navigator.clipboard&&navigator.clipboard.writeText('${escapeHtml(sha256)}').then(()=>{this.textContent='${ne ? "कपि भयो ✓" : "Copied ✓"}'}).catch(()=>{})">${ne ? "कपि" : "Copy"}</button></div>
              </details>` : ""}
            </div>
            <div class="gad-card gad-faq"><h2>${ne ? "प्रायः सोधिने प्रश्नहरू (FAQ)" : "Frequently Asked Questions"}</h2>
              <details><summary>${ne ? `${escapeHtml(a.name)} डाउनलोड गर्नु सुरक्षित छ?` : `Is ${escapeHtml(a.name)} safe to download?`}</summary><p>${ne ? "हो। यो ग्रान्शीको आधिकारिक पेज हो र यहाँबाट जहिले पनि पछिल्लो आधिकारिक संस्करण प्राप्त हुन्छ।" : `Yes. This is the official ${escapeHtml(a.name)} page published by Granshi, providing the latest verified version directly.`}</p></details>
              <details><summary>${ne ? "एप अपडेट कसरी हुन्छ?" : "How do I get future updates?"}</summary><p>${ne ? "जब नयाँ संस्करण सार्वजनिक हुन्छ, एपको संस्करण र डाउनलोड लिङ्क यही आधिकारिक पेजमा स्वतः अद्यावधिक हुन्छ।" : "Whenever a new release is published, the version details and official download link update automatically on this page."}</p></details>
              <details><summary>${ne ? "समस्या वा सुझाव कहाँ पठाउने?" : "Where can I report an issue or send feedback?"}</summary><p>${ne ? `एपभित्रको सुझाव विकल्प प्रयोग गर्नुहोस् वा <a href="mailto:${escapeHtml(supportEmail)}" style="text-decoration:underline">${escapeHtml(supportEmail)}</a> मा इमेल गर्नुहोस्।` : `Send feedback directly inside the app or email <a href="mailto:${escapeHtml(supportEmail)}" style="text-decoration:underline">${escapeHtml(supportEmail)}</a>.`}</p></details>
            </div>
            ${relatedApps.length ? `<div class="gad-card"><h2>${ne ? "ग्रान्शीका अन्य एप्स" : "More Granshi Apps"}</h2><div class="gad-rel">${relatedApps.map((ra) => `<a href="/apps/${encodeURIComponent(ra.app_id)}${qs}"><img src="${escapeHtml(resolveAppIconUrl(ra))}" alt="${escapeHtml(ra.name)}" width="40" height="40" loading="lazy"><div style="min-width:0"><b style="display:block;font-size:14px;color:#101a2c">${escapeHtml(ra.name)}</b><span style="font-size:12px;color:#64748b">${escapeHtml(ra.category || "Utilities")}${ra.latest_version ? " · v" + escapeHtml(ra.latest_version) : ""}</span></div></a>`).join("")}</div></div>` : ""}
          </section>`;
          const pageTitle = `${a.name} — ${ne ? "आधिकारिक डाउनलोड र विवरण" : "Official Download & Details"}`;
          const pageDesc = (appDesc || (ne ? `${a.name} ग्रान्शीको आधिकारिक एप हो।` : `${a.name} is an official Granshi app.`)).slice(0, 160);
          return new Response(
            pageChrome(pageTitle, pageDesc, bodyHtml, settings, lang, { origin, pathname: `/apps/${encodeURIComponent(a.app_id)}`, hasNepaliVariant: true, image: iconAbs, siteNotice }),
            { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "public, max-age=0, must-revalidate" } }
          );
        }
      }
    }
    // Public Granshi Apps & Downloads catalog page powered directly by Granshi Central
    if ((u.pathname === "/apps" || u.pathname === "/apps/") && (req.method === "GET" || req.method === "HEAD")) {
      await ensureHubTables(env);
      const settings = await getSettings(env);
      const lang = u.searchParams.get("lang") === "ne" ? "ne" : "en";
      const ne = lang === "ne";
      const qs = ne ? "?lang=ne" : "";
      const origin = seoOrigin(u);
      const rows = await safeAll(
        env,
        "SELECT * FROM connected_apps WHERE enabled=1 AND is_builtin=0 AND COALESCE(show_in_public,1)=1 ORDER BY COALESCE(sort_order,0) ASC, name ASC"
      );
      const title = ne ? "ग्रान्शी एप्स र डाउनलोडहरू" : "Granshi Apps & Downloads";
      const desc = ne
        ? "ग्रान्शीका सबै आधिकारिक वेब एप तथा एन्ड्रोइड APK डाउनलोडहरू एकै ठाउँमा।"
        : "All official Granshi web apps and Android APK downloads in one place.";
      const typeLabel = (t) => {
        if (t === "apk") return ne ? "एन्ड्रोइड APK" : "Android APK";
        if (t === "hybrid") return ne ? "वेब + APK" : "Web + APK";
        return ne ? "वेब एप" : "Web App";
      };
      const cardsHtml = rows.length
        ? `<div class="g-apps-grid">${rows.map((a) => {
            const safeApk = sanitizePublicAppConfigUrl(a.apk_url);
            const dlHref = safeApk ? `/download/${encodeURIComponent(a.app_id)}` : "";
            const isApkOnly = a.app_type === "apk";
            const webHref = !isApkOnly ? sanitizePublicAppConfigUrl(a.base_url || "") : "";
            const detailHref = `/apps/${encodeURIComponent(a.app_id)}${qs}`;
            const iconSrc = resolveAppIconUrl(a);
            const appDesc = ne ? (a.description_ne || a.description_en || "") : (a.description_en || a.description_ne || "");
            const notice = ne ? (a.notice_ne || a.notice_en || "") : (a.notice_en || a.notice_ne || "");
            const maint = Boolean(a.maintenance_mode);
            const maintMsg = ne ? (a.maintenance_msg_ne || a.maintenance_msg_en || "अहिले मर्मतमा छ।") : (a.maintenance_msg_en || a.maintenance_msg_ne || "Temporarily under maintenance.");
            const metaParts = [escapeHtml(a.category || typeLabel(a.app_type))];
            if (a.latest_version) metaParts.push("v" + escapeHtml(a.latest_version));
            if (Number(a.download_count || 0) > 0 && dlHref) metaParts.push(Number(a.download_count).toLocaleString() + (ne ? " डाउनलोड" : " downloads"));
            const btns = [];
            if (maint) {
              btns.push(`<span class="g-app-btn" style="background:#fff7ed;color:#9a3412;border-color:#fed7aa;cursor:not-allowed">${ne ? "मर्मतमा छ" : "Under Maintenance"}</span>`);
            } else {
              if (dlHref) btns.push(`<a class="g-app-btn g-app-btn-primary" href="${escapeHtml(dlHref)}" rel="nofollow noopener">${ne ? "APK डाउनलोड" : "Download APK"}</a>`);
              if (webHref) btns.push(`<a class="g-app-btn ${dlHref ? "g-app-btn-ghost" : "g-app-btn-primary"}" href="${escapeHtml(webHref)}" target="_blank" rel="noopener noreferrer">${ne ? "वेब एप खोल्नुहोस् ↗" : "Open App ↗"}</a>`);
            }
            btns.push(`<a class="g-app-btn g-app-btn-ghost" href="${escapeHtml(detailHref)}">${ne ? "विवरण" : "Details"}</a>`);
            const noteLvlStyle = a.notice_level === "critical"
              ? "background:#fef2f2;border-color:#fecaca;color:#991b1b"
              : a.notice_level === "warn"
                ? "background:#fffbeb;border-color:#fde68a;color:#92400e"
                : "background:#eff6ff;border-color:#bfdbfe;color:#1e3a8a";
            return `<article class="g-app-card">
              <a class="g-app-top" href="${escapeHtml(detailHref)}" style="text-decoration:none;color:inherit">
                <div class="g-app-ico"><img src="${escapeHtml(iconSrc)}" alt="${escapeHtml(a.name)}" loading="lazy" width="52" height="52"></div>
                <div class="g-app-id">
                  <h2>${escapeHtml(a.name)}</h2>
                  <p class="g-app-meta">${metaParts.join(" · ")}</p>
                </div>
              </a>
              ${appDesc ? `<p class="g-app-desc">${escapeHtml(appDesc)}</p>` : ""}
              ${maint ? `<p class="g-app-note is-maint"><b>${ne ? "मर्मत:" : "Maintenance:"}</b> ${escapeHtml(maintMsg)}</p>` : ""}
              ${a.notice_html ? `<div class="g-app-note" style="padding:0;overflow:hidden;${noteLvlStyle}">${sanitizeBannerHtml(a.notice_html)}${notice ? `<div style="padding:6px 12px">${escapeHtml(notice)}</div>` : ""}</div>` : notice ? `<p class="g-app-note" style="${noteLvlStyle}"><b>${ne ? "सूचना:" : "Notice:"}</b> ${escapeHtml(notice)}</p>` : ""}
              <div class="g-app-actions">${btns.join("")}</div>
            </article>`;
          }).join("")}</div>`
        : `<div class="g-apps-empty"><p>${ne ? "अहिले सार्वजनिक एपहरू थपिने क्रममा छन्। छिट्टै यहाँ उपलब्ध हुनेछन्।" : "Official Granshi apps will appear here as soon as they are published from Granshi Central."}</p><a class="g-app-btn g-app-btn-ghost" href="${ne ? "/?lang=ne" : "/"}">${ne ? "← गृहपृष्ठमा फर्कनुहोस्" : "← Back to Home"}</a></div>`;
      const itemListLd = JSON.stringify({
        "@context": "https://schema.org",
        "@type": "CollectionPage",
        name: title,
        url: origin + "/apps",
        description: desc,
        mainEntity: {
          "@type": "ItemList",
          itemListElement: rows.map((a, idx) => ({
            "@type": "ListItem",
            position: idx + 1,
            name: a.name,
            url: origin + "/apps/" + encodeURIComponent(a.app_id),
          })),
        },
      }).replace(/</g, "\\u003c");
      const appsCss = `<style>
        .g-apps-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(280px,1fr));gap:16px;margin:24px 0 40px}
        .g-app-card{background:#fff;border:1px solid #e5e7eb;border-radius:14px;padding:18px;display:flex;flex-direction:column;gap:12px}
        .g-app-top{display:flex;align-items:center;gap:12px}
        .g-app-ico{width:52px;height:52px;border-radius:13px;background:#101a2c;overflow:hidden;flex-shrink:0}
        .g-app-ico img{width:100%;height:100%;object-fit:cover;display:block}
        .g-app-id h2{margin:0;font-size:17px;color:#101a2c;line-height:1.25}
        .g-app-meta{margin:3px 0 0;font-size:12.5px;color:#64748b}
        .g-app-desc{margin:0;font-size:14px;line-height:1.55;color:#334155}
        .g-app-note{margin:0;padding:8px 10px;border-radius:8px;background:#f8fafc;border:1px solid #e2e8f0;font-size:12.5px;color:#334155}
        .g-app-note.is-maint{background:#fff7ed;border-color:#fed7aa;color:#9a3412}
        .g-app-actions{display:flex;flex-wrap:wrap;gap:8px;margin-top:auto;padding-top:4px}
        .g-app-btn{display:inline-flex;align-items:center;justify-content:center;min-height:42px;padding:0 15px;border-radius:9px;font:600 13.5px system-ui,sans-serif;text-decoration:none;border:1px solid transparent}
        .g-app-btn-primary{background:#101a2c;color:#f5e4ba}
        .g-app-btn-primary:hover{background:#1c2d4b}
        .g-app-btn-ghost{background:#f1f5f9;color:#101a2c;border-color:#e2e8f0}
        .g-app-btn-ghost:hover{background:#e2e8f0}
        .g-apps-empty{margin:24px 0 40px;padding:28px;border:1px solid #e5e7eb;border-radius:14px;background:#fff;text-align:center;color:#475569}
      </style>`;
      const bodyHtml = `${appsCss}<script type="application/ld+json">${itemListLd}</script><section class="page-hero"><div class="wrap"><h1>${escapeHtml(title)}</h1><p>${escapeHtml(desc)}</p></div></section><section class="wrap">${cardsHtml}</section>`;
      return new Response(
        pageChrome(title, desc, bodyHtml, settings, lang, { origin, pathname: "/apps", hasNepaliVariant: true, siteNotice }),
        { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "public, max-age=0, must-revalidate" } }
      );
    }
    // Public SEO routes: generate from currently published database content.
    if (u.pathname === "/sitemap.xml") {
      const origin = seoOrigin(u);
      const xmlEscape = (value) => String(value ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&apos;");
      const reservedSlugs = new Set(["admin", "api", "media", "legal", "sitemap", "robots", "apps", "download", "games", "index.html"]);
      const urls = new Map();
      const addUrl = (path, updatedAt = "", hasNe = true) => {
        const cleanPath = normalizeSeoPathname(path);
        const loc = origin + cleanPath;
        const entry = { loc, updatedAt: String(updatedAt || ""), hasNe: !!hasNe };
        const previous = urls.get(loc);
        if (!previous || entry.updatedAt > previous.updatedAt) {
          urls.set(loc, { loc, updatedAt: entry.updatedAt || previous?.updatedAt || "", hasNe: entry.hasNe || !!previous?.hasNe });
        }
      };
      addUrl("/", "", true);
      const pubAppsRows = await safeAll(env, "SELECT app_id, updated_at FROM connected_apps WHERE enabled=1 AND is_builtin=0 AND COALESCE(show_in_public,1)=1 ORDER BY sort_order ASC");
      if (pubAppsRows.length > 0) {
        addUrl("/apps", "", true);
        for (const pa of pubAppsRows) {
          const aid = normalizeHubAppId(pa.app_id);
          if (!aid) continue;
          addUrl("/apps/" + encodeURIComponent(aid), pa.updated_at, true);
          addUrl("/apps/" + encodeURIComponent(aid) + "/privacy", pa.updated_at, true);
        }
      }
      const pages = await safeAll(env, "SELECT slug,title_en,title_ne,description_ne,content,template,updated_at FROM pages WHERE published=1 AND slug IS NOT NULL AND slug<>'' ORDER BY updated_at DESC LIMIT 5000");
      for (const page of pages) {
        const rawSlug = String(page.slug || "").trim().replace(/^\/+|\/+$/g, "");
        if (!rawSlug || rawSlug.includes("/") || rawSlug.includes(".") || reservedSlugs.has(rawSlug.toLowerCase())) continue;
        const isZip = String(page.template || "").startsWith("zip:");
        addUrl("/" + encodeURIComponent(rawSlug), page.updated_at, isZip ? true : pageHasNepaliContent(page));
      }
      const departments = await safeAll(env, "SELECT slug FROM departments WHERE visible=1 AND slug IS NOT NULL AND slug<>'' ORDER BY sort_order LIMIT 500");
      for (const dept of departments) {
        const dSlug = String(dept.slug || "").trim().replace(/^\/+|\/+$/g, "");
        if (!dSlug || dSlug.includes("/") || dSlug.includes(".") || reservedSlugs.has(dSlug.toLowerCase())) continue;
        addUrl("/" + encodeURIComponent(dSlug), "", true);
      }
      for (const slug of ["about","contact","privacy","terms","disclaimer","cookies","copyright"]) addUrl("/legal/" + slug, "", true);
      const entries = [...urls.values()].sort((a,b) => a.loc.localeCompare(b.loc)).map(item => {
        const parsedDate = item.updatedAt ? Date.parse(item.updatedAt) : NaN;
        const lastmod = !Number.isNaN(parsedDate) ? "<lastmod>" + new Date(parsedDate).toISOString().slice(0, 10) + "</lastmod>" : "";
        const alternates = item.hasNe
          ? `<xhtml:link rel="alternate" hreflang="en" href="${xmlEscape(item.loc)}"/><xhtml:link rel="alternate" hreflang="ne" href="${xmlEscape(item.loc + "?lang=ne")}"/><xhtml:link rel="alternate" hreflang="x-default" href="${xmlEscape(item.loc)}"/>`
          : "";
        return "<url><loc>" + xmlEscape(item.loc) + "</loc>" + lastmod + alternates + "</url>";
      }).join("");
      return new Response('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">' + entries + "</urlset>", {
        headers: { "content-type": "application/xml; charset=utf-8", "cache-control": "public, max-age=300" }
      });
    }
    if (u.pathname === "/robots.txt") {
      return new Response("User-agent: *\nAllow: /\nDisallow: /admin\nDisallow: /api/\nDisallow: /_preview/\nSitemap: " + seoOrigin(u) + "/sitemap.xml\n", {
        headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "public, max-age=300" }
      });
    }
    if (u.pathname === "/sitemap") {
      const settings = await getSettings(env);
      const lang = u.searchParams.get("lang") === "ne" ? "ne" : "en";
      const qs = lang === "ne" ? "?lang=ne" : "";
      const depts = await safeAll(env, "SELECT id,slug,name_en,name_ne FROM departments WHERE visible=1 ORDER BY sort_order LIMIT 200");
      const pgs = await safeAll(env, "SELECT slug,title_en,title_ne,updated_at FROM pages WHERE published=1 ORDER BY updated_at DESC LIMIT 500");
      const pubApps = await safeAll(env, "SELECT app_id,name FROM connected_apps WHERE enabled=1 AND is_builtin=0 AND COALESCE(show_in_public,1)=1 ORDER BY COALESCE(sort_order,0) ASC, name ASC").catch(() => []);
      const title = lang === "ne" ? "वेबसाइट निर्देशिका (Sitemap)" : "Site Directory";
      const deptLinks = depts.map(d => `<li><a href="/${encodeURIComponent(String(d.slug||d.id))}${qs}">${escapeHtml(lang==="ne"&&d.name_ne?d.name_ne:d.name_en)}</a></li>`).join("");
      const appLinks = pubApps.length ? `<li><a href="/apps${qs}">${lang==="ne"?"सबै ग्रान्शी एप्स":"All Granshi Apps"}</a></li>` + pubApps.map(a => `<li><a href="/apps/${encodeURIComponent(a.app_id)}${qs}">${escapeHtml(a.name)}</a> · <a href="/apps/${encodeURIComponent(a.app_id)}/privacy${qs}">${lang==="ne"?"गोपनीयता":"Privacy"}</a></li>`).join("") : "";
      const pageLinks = pgs.map(p => `<li><a href="/${encodeURIComponent(String(p.slug||""))}${qs}">${escapeHtml(lang==="ne"&&p.title_ne?p.title_ne:p.title_en)}</a> <small style="color:#64748b">${escapeHtml(String(p.updated_at||"").slice(0,10))}</small></li>`).join("");
      const legalLinks = ["about","contact","privacy","terms","disclaimer","cookies","copyright"].map(s => `<li><a href="/legal/${s}${qs}">${escapeHtml(s[0].toUpperCase()+s.slice(1))}</a></li>`).join("");
      const bodyHtml = `<section class="page-hero"><div class="wrap"><h1>${escapeHtml(title)}</h1><p>${lang==="ne"?"वेबसाइटमा प्रकाशित विभाग, लेख, उपकरण, एप तथा नीति पृष्ठहरूको पूर्ण सूची। (Search Engine का लागि XML संस्करण /sitemap.xml मा उपलब्ध छ।)":"Complete directory of published departments, articles, tools, apps, and policy pages. (Machine-readable XML for search engines lives at /sitemap.xml.)"}</p></div></section><article class="wrap"><div class="blk-cols"><div><h2 class="blk-h" style="margin-top:0">${lang==="ne"?"विभागहरू":"Departments"}</h2><ul style="line-height:2">${deptLinks||"<li>—</li>"}</ul>${appLinks?`<h2 class="blk-h">${lang==="ne"?"ग्रान्शी एप्स":"Granshi Apps"}</h2><ul style="line-height:2">${appLinks}</ul>`:""}<h2 class="blk-h">${lang==="ne"?"जानकारी तथा नीतिहरू":"Information & Policies"}</h2><ul style="line-height:2">${legalLinks}</ul></div><div><h2 class="blk-h" style="margin-top:0">${lang==="ne"?"प्रकाशित पेज तथा उपकरणहरू":"Published Pages & Tools"}</h2><ul style="line-height:2">${pageLinks||"<li>—</li>"}</ul></div></div></article>`;
      return new Response(pageChrome(title, "Site directory and published links", bodyHtml, settings, lang, { origin: seoOrigin(u), pathname: "/sitemap", hasNepaliVariant: true, siteNotice }), { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "public, max-age=0, must-revalidate" } });
    }
    if (u.pathname.startsWith("/api/")) {
      try {
        const apiRes = await api(req, env, ctx);
        const ah = new Headers(apiRes.headers);
        if (!ah.has("x-robots-tag")) ah.set("x-robots-tag", "noindex, nofollow");
        return new Response(apiRes.body, { status: apiRes.status, statusText: apiRes.statusText, headers: ah });
      } catch (e) {
        return json({ error: "Server error", detail: String(e) }, 500, { "x-robots-tag": "noindex, nofollow" });
      }
    }
    if (u.pathname.startsWith("/media/")) {
      if (!env.MEDIA)
        return new Response("Media not configured", { status: 503 });
      const key = u.pathname.slice(7);
      if (key.startsWith("inbound/")) return new Response("Not found", { status: 404 });
      const obj = await env.MEDIA.get(key);
      if (!obj) return new Response("Not found", { status: 404 });
      const h = new Headers();
      obj.writeHttpMetadata(h);
      h.set("etag", obj.httpEtag);
      h.set("cache-control", "public, max-age=86400");
      return new Response(obj.body, { headers: h });
    }
    // Static files for ZIP pages: /_p/{slug}/path
    if (u.pathname.startsWith("/_p/") && env.MEDIA) {
      const rest = u.pathname.slice(4); // slug/path
      const cleanQs = u.searchParams.get("lang") === "ne" ? "?lang=ne" : "";
      if (rest && (rest.endsWith("/") || !rest.includes("/"))) {
        let slugOnly = rest.replace(/\/+$/, "");
        try { slugOnly = decodeURIComponent(slugOnly); } catch {}
        if (slugOnly) return Response.redirect(`${seoOrigin(u)}/${encodeURIComponent(slugOnly)}${cleanQs}`, 301);
      }
      // Prevent indexing raw ZIP entry HTML directly when navigated to (duplicate without canonical)
      const entryDocMatch = rest.match(/^([^/]+)\/index\.html$/i);
      const secDest = String(req.headers.get("sec-fetch-dest") || "").toLowerCase();
      const acceptHdr = String(req.headers.get("accept") || "").toLowerCase();
      const isDocNav = secDest === "document" || (!secDest && acceptHdr.includes("text/html"));
      if (entryDocMatch && (req.method === "GET" || req.method === "HEAD") && isDocNav) {
        let slugOnly = entryDocMatch[1];
        try { slugOnly = decodeURIComponent(slugOnly); } catch {}
        return Response.redirect(`${seoOrigin(u)}/${encodeURIComponent(slugOnly)}${cleanQs}`, 301);
      }
      let decodedRest = rest;
      try { decodedRest = decodeURIComponent(rest); } catch {}
      const key = `pages/${decodedRest}`;
      const obj = await env.MEDIA.get(key) || (decodedRest !== rest ? await env.MEDIA.get(`pages/${rest}`) : null);
      if (!obj) return new Response("Not found", { status: 404, headers: { "x-robots-tag": "noindex" } });
      const h = new Headers();
      obj.writeHttpMetadata(h);
      h.set("cache-control", "public, max-age=120");
      h.set("x-robots-tag", "noindex");
      return new Response(obj.body, { headers: h });
    }
    // Admin/public preview of zip or blocks page (auth for unpublished)
    if (u.pathname.startsWith("/_preview/")) {
      const slug = u.pathname.slice(10).replace(/\/$/, "");
      try {
        const page = await env.DB.prepare("SELECT * FROM pages WHERE slug=?")
          .bind(slug)
          .first();
        if (!page) return new Response("Not found", { status: 404 });
        if (!page.published) {
          const who = await auth(req, env);
          if (!who)
            return new Response("Login required for preview", { status: 401 });
        }
        const previewRes = await renderAnyPage(page, env, u);
        const ph = new Headers(previewRes.headers);
        ph.set("x-robots-tag", "noindex, nofollow");
        return new Response(previewRes.body, { status: previewRes.status, headers: ph });
      } catch (e) {
        return new Response("Preview error: " + String(e), { status: 500 });
      }
    }
    // Editable public information and policy pages.

    if (u.pathname.startsWith('/legal/')) {
      const slug = u.pathname.slice(7).replace(/\/$/, '');
      const settings = await getSettings(env);
      const contactEmail = (settings.contact_email && settings.contact_email !== "hello@gopalkoirala.com.np")
        ? settings.contact_email
        : "info@gopalkoirala.com.np";
      const defs = {
        about: [
          "About Granshi",
          "ग्रान्शीको बारेमा",
          `Granshi is an independently operated personal website created to share practical knowledge, learning guides, useful tools, creative work and personal projects.\n\nThis site is not a government portal, public authority, school or formal institution. It is maintained as an independent digital notebook and public showcase.\n\nEvery article and tool is published in good faith with clarity in mind. Thoughtful feedback, corrections and suggestions are always welcome—when an error is pointed out, we review and update it promptly.\n\nWe never intentionally publish material to mislead, target or harm anyone. If something unintentionally causes concern, please reach out via ${contactEmail} with the page link so we can review and address it.\n\nThank you for visiting and exploring.`,
          `Granshi व्यक्तिगत प्रयासमा सञ्चालन गरिएको स्वतन्त्र डिजिटल वेबसाइट हो। यसको उद्देश्य व्यावहारिक ज्ञान, सिकाइ सामग्री, उपयोगी डिजिटल उपकरण, सिर्जनात्मक काम र व्यक्तिगत परियोजनाहरू साझा गर्नु हो।\n\nयो कुनै सरकारी वेबसाइट, सार्वजनिक निकाय, विद्यालय वा औपचारिक संस्थाको पोर्टल होइन। यो एक स्वतन्त्र व्यक्तिगत डिजिटल संग्रह र प्रकाशन मञ्च हो।\n\nयहाँका लेख र उपकरणहरू सरल, स्पष्ट र उपयोगी बनाउने प्रयास गरिएको छ। तपाईंका सुझाव, प्रश्न र सुधारका प्रतिक्रिया सधैँ स्वागत छन्—कुनै त्रुटि औँल्याइएमा हामी समीक्षा गरी सुधार गर्नेछौँ।\n\nकसैलाई हानि, भ्रम वा अपमान गर्ने उद्देश्यले कुनै सामग्री प्रकाशन गरिँदैन। यदि कुनै सामग्रीले अनपेक्षित रूपमा असुविधा पारेमा कृपया सम्बन्धित पेजको लिंकसहित ${contactEmail} मा जानकारी दिनुहोस्।\n\nभ्रमण र साथका लागि धन्यवाद।`
        ],
        contact: [
          "Contact",
          "सम्पर्क",
          `Questions, suggestions, corrections and collaboration inquiries are welcome.\n\nDirect email: ${contactEmail}\n\nYou can also send a message using the Contact form on the homepage. When reporting an issue on a specific page, please include the page URL and clear details.\n\nPlease do not send passwords, banking credentials or other sensitive personal information via email or public forms.`,
          `प्रश्न, सुझाव, सुधारका कुरा तथा सहकार्यका प्रस्तावहरू स्वागत छन्।\n\nसीधा इमेल: ${contactEmail}\n\nतपाईंले वेबसाइटको गृहपृष्ठमा रहेको सम्पर्क फारमबाट पनि सन्देश पठाउन सक्नुहुन्छ। कुनै पेजमा त्रुटि वा सुधार औँल्याउँदा सम्बन्धित पेजको लिंक र स्पष्ट विवरण राखिदिनुहोला।\n\nकृपया इमेल वा सामान्य फारममार्फत पासवर्ड, बैंक विवरण वा अन्य संवेदनशील व्यक्तिगत जानकारी नपठाउनुहोस्।`
        ],
        privacy: [
          "Privacy Policy",
          "गोपनीयता नीति",
          `Granshi is a personal website designed to respect visitor privacy and collect only the information reasonably needed to operate the site and respond to inquiries.\n\nWhen you submit the contact form, send an email or leave feedback, details such as your name, email address and message are processed solely to respond, moderate comments and maintain site security. Basic technical logs may be processed by our hosting and security infrastructure to protect and deliver the service.\n\nWe do not sell or rent visitor information to third parties. Please avoid sharing sensitive personal or financial information in public comments or contact forms.\n\nIf optional analytics or advertising services are introduced in the future, this policy will be updated accordingly along with clear consent choices where required.\n\nFor privacy inquiries or requests regarding messages you have submitted, contact ${contactEmail}.`,
          `Granshi आगन्तुकको गोपनीयताको सम्मान गर्ने व्यक्तिगत वेबसाइट हो। वेबसाइट सञ्चालन गर्न र तपाईंको सन्देशको जवाफ दिन आवश्यक न्यूनतम जानकारी मात्र प्रयोग गरिन्छ।\n\nतपाईंले सम्पर्क फारम भर्दा, इमेल पठाउँदा वा टिप्पणी लेख्दा प्राप्त नाम, इमेल ठेगाना र सन्देश जवाफ दिन, टिप्पणी व्यवस्थापन गर्न र वेबसाइट सुरक्षित राख्न मात्र प्रयोग गरिन्छ। होस्टिङ तथा सुरक्षा प्रदायकले सेवा सञ्चालनका लागि सामान्य प्राविधिक अभिलेख राख्न सक्छन्।\n\nहामी आगन्तुकका व्यक्तिगत विवरण कसैलाई बिक्री वा भाडामा दिँदैनौँ। सार्वजनिक टिप्पणी वा सामान्य फारममा संवेदनशील व्यक्तिगत वा वित्तीय विवरण नराख्नुहोला।\n\nभविष्यमा वैकल्पिक Analytics वा विज्ञापन सेवा थपिएमा आवश्यक सहमति र विवरणसहित यो नीति अद्यावधिक गरिनेछ।\n\nगोपनीयतासम्बन्धी कुनै प्रश्न वा अनुरोध भए ${contactEmail} मा सम्पर्क गर्नुहोस्।`
        ],
        terms: [
          "Terms & Conditions",
          "प्रयोगका सर्तहरू",
          "By using Granshi, you agree to browse and interact respectfully and lawfully.\n\nContent and tools on this website are provided for general information, learning and creative exploration. Please do not attempt to disrupt site services, bypass security, impersonate others or submit abusive, unlawful or infringing content.\n\nYou remain responsible for any messages or comments you submit. Content may be updated, corrected or removed at any time as the site evolves.\n\nLinks to external websites are provided for convenience; Granshi is not responsible for the content or practices of third-party sites.\n\nGranshi is a personal website, not a formal educational institution or government service. Please review the Disclaimer page for scope limitations.",
          "Granshi प्रयोग गर्दा तपाईं वेबसाइटलाई सम्मानजनक र कानुनसम्मत तरिकाले प्रयोग गर्न सहमत भएको मानिन्छ।\n\nयहाँका सामग्री र उपकरणहरू सामान्य जानकारी, सिकाइ र सिर्जनात्मक अध्ययनका लागि उपलब्ध गराइएका हुन्। वेबसाइटको सेवा अवरुद्ध गर्ने, सुरक्षा छल्ने, अरूको पहिचान नक्कल गर्ने वा अपमानजनक तथा गैरकानुनी सामग्री पठाउने कार्य नगर्नुहोस्।\n\nतपाईंले पठाउने सन्देश र टिप्पणीको जिम्मेवारी तपाईं स्वयंको हुनेछ। आवश्यकताअनुसार वेबसाइटका सामग्री अद्यावधिक, सुधार वा हटाउन सकिनेछ।\n\nबाह्य वेबसाइटका लिंकहरू सुविधाका लागि मात्र राखिएका हुन्; तिनको सामग्री वा नीतिमाथि Granshi को नियन्त्रण हुँदैन।\n\nयो स्वतन्त्र व्यक्तिगत वेबसाइट हो, औपचारिक शैक्षिक संस्था वा सरकारी सेवा होइन। थप विवरणका लागि अस्वीकरण (Disclaimer) पृष्ठ पढ्नुहोस्।"
        ],
        disclaimer: [
          "Disclaimer",
          "अस्वीकरण",
          "All articles, notes and tools on Granshi are shared in good faith for general knowledge, learning and creative purposes. Nothing published here should be taken as professional medical, legal, financial or engineering advice.\n\nWhile reasonable care is taken to ensure clarity and accuracy, content may occasionally be incomplete or outdated. Always verify important matters with qualified professionals or authoritative sources.\n\nInteractive tools, calculators and demonstrations are provided for educational convenience; outputs may be approximate.\n\nIf you spot an error or have concerns about any page, please let us know so we can review and update it.",
          "Granshi मा प्रकाशित लेख, नोट र उपकरणहरू सामान्य ज्ञान, सिकाइ र सिर्जनात्मक प्रयोजनका लागि सद्भावपूर्वक साझा गरिएका हुन्। यहाँको कुनै पनि सामग्रीलाई चिकित्सकीय, कानुनी, आर्थिक वा व्यावसायिक विशेषज्ञ सल्लाहको विकल्पका रूपमा लिनु हुँदैन।\n\nजानकारी स्पष्ट र उपयोगी बनाउने प्रयास गरिन्छ, तर कतिपय सामग्री समयसँगै पुरानो वा अपूर्ण हुन सक्छन्। महत्त्वपूर्ण निर्णय गर्नुअघि आधिकारिक स्रोत वा विज्ञबाट पुष्टि गर्नुहोस्।\n\nइन्टर्‍याक्टिभ उपकरण, क्यालकुलेटर र उदाहरणहरू सामान्य सिकाइ र प्रयोगका लागि हुन्; तिनको नतिजा अनुमानित हुन सक्छ।\n\nकुनै गल्ती वा सुधार आवश्यक देखिएमा कृपया सम्पर्क गरी जानकारी दिनुहोला।"
        ],
        cookies: [
          "Cookie Policy",
          "कुकी नीति",
          "Cookies and browser storage are small files saved in your browser to remember preferences or support core website features.\n\nGranshi currently uses essential browser storage only where needed—for example, remembering your EN/Nepali language preference and maintaining secure admin sessions.\n\nIf optional analytics or advertising cookies are introduced in the future, they will remain disabled until you are given clear information and choice where required. You can clear or manage cookies anytime through your browser settings.",
          "Cookies र Browser Storage तपाईंको ब्राउजरमा भाषा छनोट वा आधारभूत सुविधा सम्झन प्रयोग हुने साना डेटा फाइल हुन्।\n\nGranshi ले हाल आवश्यक आधारभूत कामका लागि मात्र ब्राउजर स्टोरेज प्रयोग गर्छ—जस्तै तपाईंले रोज्नुभएको अंग्रेजी/नेपाली भाषा सम्झन र सुरक्षित Admin सत्र कायम राख्न।\n\nभविष्यमा वैकल्पिक Analytics वा विज्ञापनसम्बन्धी कुकी थपिएमा आवश्यक सहमति नलिई सक्रिय गरिने छैन र यो नीति अद्यावधिक गरिनेछ। तपाईंले जुनसुकै बेला आफ्नो ब्राउजर सेटिङबाट कुकी हटाउन सक्नुहुन्छ।"
        ],
        copyright: [
          "Copyright Policy",
          "प्रतिलिपि अधिकार नीति",
          `Original writing, designs and custom tools on Granshi are the work of their creator unless otherwise noted. We respect the intellectual property of authors, photographers and developers.\n\nPlease do not copy, scrape or republish substantial parts of this website without permission or proper attribution.\n\nIf you believe any material here infringes your copyright or lacks proper credit, please email ${contactEmail} with the page URL and details so we can review, credit or remove it promptly.`,
          `अन्यथा उल्लेख गरिएको बाहेक Granshi मा प्रकाशित मौलिक लेख, डिजाइन र उपकरणहरू स्रष्टाकै सिर्जना हुन्। हामी अन्य लेखक, फोटोग्राफर र विकासकर्ताको बौद्धिक सम्पत्तिको सम्मान गर्छौँ।\n\nअनुमति वा उचित स्रोत उल्लेखबिना यस वेबसाइटका सामग्री हुबहु प्रतिलिपि वा पुनःप्रकाशन नगर्नुहोला।\n\nयदि यहाँ प्रकाशित कुनै सामग्रीले तपाईंको प्रतिलिपि अधिकार उल्लङ्घन गरेको वा श्रेय छुटेको लागेमा सम्बन्धित पेजको लिंकसहित ${contactEmail} मा इमेल गर्नुहोस्, हामी तुरुन्तै समीक्षा गरी आवश्यक सुधार वा हटाउने कदम चाल्नेछौँ।`
        ]
      };
      if (Object.prototype.hasOwnProperty.call(defs, slug)) {
        const lang = u.searchParams.get('lang') === 'ne' ? 'ne' : 'en';
        const item = defs[slug];
        const title = item[lang === 'ne' ? 1 : 0];
        const content = settings['legal_' + slug + '_' + lang] || item[lang === 'ne' ? 3 : 2];
        const kicker = lang === 'ne' ? 'जानकारी तथा नीति' : 'Information &amp; Policy';
        const contactFormHtml = slug === 'contact' ? `<div style="margin-top:28px;background:#fff;border:1px solid #e5e7eb;border-radius:14px;padding:22px"><h2 style="margin:0 0 6px;font-family:Fraunces,Georgia,serif;font-size:1.35rem">${lang==='ne'?'सीधा सन्देश पठाउनुहोस्':'Send a Direct Message'}</h2><p style="margin:0 0 16px;color:#525d70;font-size:14px">${lang==='ne'?'प्रश्न, सुझाव वा सहकार्यको लागि तलको फारम भर्नुहोस्।':'Fill out the form below for inquiries, feedback, or corrections.'}</p><form id="legalContactForm"><div style="display:grid;grid-template-columns:1fr 1fr;gap:12px"><div><label style="display:block;font-size:12.5px;font-weight:600;margin:8px 0 4px">${lang==='ne'?'तपाईंको नाम *':'Your name *'}</label><input name="name" required maxlength="120" style="width:100%;padding:10px 12px;border:1px solid #d1d5db;border-radius:8px;font:inherit"></div><div><label style="display:block;font-size:12.5px;font-weight:600;margin:8px 0 4px">${lang==='ne'?'इमेल *':'Your email *'}</label><input name="email" type="email" required maxlength="180" style="width:100%;padding:10px 12px;border:1px solid #d1d5db;border-radius:8px;font:inherit"></div></div><div><label style="display:block;font-size:12.5px;font-weight:600;margin:8px 0 4px">${lang==='ne'?'विषय':'Subject'}</label><input name="subject" maxlength="200" style="width:100%;padding:10px 12px;border:1px solid #d1d5db;border-radius:8px;font:inherit"></div><div><label style="display:block;font-size:12.5px;font-weight:600;margin:8px 0 4px">${lang==='ne'?'सन्देश *':'Message *'}</label><textarea name="body" required maxlength="5000" rows="4" style="width:100%;padding:10px 12px;border:1px solid #d1d5db;border-radius:8px;font:inherit"></textarea></div><div style="display:flex;align-items:center;gap:12px;margin-top:14px;flex-wrap:wrap"><button type="submit" class="btn">${lang==='ne'?'सन्देश पठाउनुहोस्':'Send Message'}</button><span id="lcStatus" style="font-size:13px;font-weight:600"></span></div></form></div><script>(function(){var f=document.getElementById('legalContactForm'),st=document.getElementById('lcStatus');if(!f)return;f.addEventListener('submit',function(e){e.preventDefault();var fd=new FormData(f),btn=f.querySelector('button[type=submit]');btn.disabled=true;st.style.color='#525d70';st.textContent='${lang==='ne'?'पठाइँदैछ…':'Sending…'}';fetch('/api/contact',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({name:fd.get('name'),email:fd.get('email'),subject:fd.get('subject'),body:fd.get('body')})}).then(function(r){return r.json().then(function(d){return{ok:r.ok,d:d}})}).then(function(x){if(!x.ok)throw new Error(x.d.error||'Failed');st.style.color='#166534';st.textContent='${lang==='ne'?'सन्देश पठाइयो। धन्यवाद!':'Message sent. Thank you!'}';f.reset()}).catch(function(err){st.style.color='#b91c1c';st.textContent=err.message||'Error'}).finally(function(){btn.disabled=false})})})();</script>` : '';
        const bodyHtml = '<section class="page-hero"><div class="wrap"><span style="display:block;font-size:12px;font-weight:600;letter-spacing:.06em;color:var(--gold);margin-bottom:8px">' + kicker + '</span><h1>' + escapeHtml(title) + '</h1></div></section><article class="wrap">' + content.split(/\n+/).map(x => '<p class="blk-p">' + escapeHtml(x) + '</p>').join('') + contactFormHtml + '</article>';
        return new Response(pageChrome(title, content.slice(0, 155), bodyHtml, settings, lang, { origin: seoOrigin(u), pathname: "/legal/" + slug, hasNepaliVariant: true, siteNotice }), { headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'public, max-age=0, must-revalidate' } });
      }
    }
    // Legacy /dept/:slug URL -> 301 redirect to clean /:slug (or /games/ directly in 1 hop)
    if (u.pathname.startsWith("/dept/")) {
      const rawDeptSeg = u.pathname.slice(6).replace(/\/+$/, "");
      let slug = rawDeptSeg;
      try { slug = decodeURIComponent(rawDeptSeg); } catch {}
      if (slug) {
        const cleanQs = u.searchParams.get("lang") === "ne" ? "?lang=ne" : "";
        const mappedDeptSlug = LEGACY_DEPT_REDIRECTS[slug.toLowerCase()];
        try {
          if (slug.toLowerCase() === "games" || mappedDeptSlug === "games") {
            return Response.redirect(new URL(appendLangNe("/games/", cleanQs), seoOrigin(u)).toString(), 301);
          }
          const dept = await findVisibleDepartment(env, slug) || (mappedDeptSlug ? await findVisibleDepartment(env, mappedDeptSlug) : null);
          if (dept) {
            const target = String(dept.slug || "").toLowerCase() === "games"
              ? appendLangNe("/games/", cleanQs)
              : `/${encodeURIComponent(dept.slug || dept.id)}${cleanQs}`;
            return Response.redirect(new URL(target, seoOrigin(u)).toString(), 301);
          }
          const autoTarget = await resolveVerifiedAutoRedirect(env, `/dept/${slug}`) || await resolveVerifiedAutoRedirect(env, `/${slug}`);
          if (autoTarget) {
            return Response.redirect(new URL(appendLangNe(autoTarget, cleanQs), seoOrigin(u)).toString(), 301);
          }
        } catch (_) {}
      }
    }
    if (
      u.pathname !== "/" &&
      !u.pathname.startsWith("/admin") &&
      !u.pathname.startsWith("/_")
    ) {
      const segs = u.pathname.replace(/^\/+|\/+$/g, "").split("/").filter(Boolean);
      let slug = segs[0] || "";
      try { slug = decodeURIComponent(slug); } catch {}
      if (segs.length === 1 && slug && !slug.includes(".")) {
        const cleanQs = u.searchParams.get("lang") === "ne" ? "?lang=ne" : "";
        try {
          let page = await env.DB.prepare(
            "SELECT * FROM pages WHERE slug=? AND published=1"
          )
            .bind(slug)
            .first();
          if (!page) {
            const ciPage = await env.DB.prepare(
              "SELECT slug FROM pages WHERE LOWER(slug)=LOWER(?) AND published=1 LIMIT 1"
            ).bind(slug).first().catch(() => null);
            if (ciPage?.slug && ciPage.slug !== slug) {
              return Response.redirect(new URL("/" + encodeURIComponent(ciPage.slug) + cleanQs, seoOrigin(u)).toString(), 301);
            }
          }
          if (page) return await renderAnyPage(page, env, u, siteNotice);
        } catch (_) {}
        const reserved = new Set(["api", "media", "legal", "sitemap", "robots", "admin", "apps", "download"]);
        if (!reserved.has(slug.toLowerCase())) {
          try {
            let dept = await findVisibleDepartment(env, slug);
            if (!dept) {
              const allDepts = await safeAll(env, "SELECT id,slug FROM departments WHERE visible=1");
              dept = allDepts.find((d) => d.slug && String(d.slug).toLowerCase() === slug.toLowerCase()) || null;
            }
            if (dept) {
              const canonicalDeptSlug = String(dept.slug || dept.id);
              if (dept.slug && slug !== canonicalDeptSlug) {
                return Response.redirect(new URL("/" + encodeURIComponent(canonicalDeptSlug) + cleanQs, seoOrigin(u)).toString(), 301);
              }
              return await renderDepartmentPage(dept, env, u, siteNotice);
            }
          } catch (_) {}
          if (req.method === "GET" || req.method === "HEAD") {
            // Verified legacy slug redirects: allow / and /games/* directly; verify D1 targets before 301.
            const legacyTarget = LEGACY_SLUG_REDIRECTS[slug.toLowerCase()];
            if (legacyTarget) {
              if (legacyTarget === "/" || legacyTarget.startsWith("/games/")) {
                return Response.redirect(new URL(appendLangNe(legacyTarget, cleanQs), seoOrigin(u)).toString(), 301);
              }
              const targetSlug = legacyTarget.replace(/^\//, "");
              try {
                const targetPage = await env.DB.prepare("SELECT slug FROM pages WHERE slug=? AND published=1").bind(targetSlug).first();
                if (targetPage) {
                  return Response.redirect(new URL("/" + encodeURIComponent(targetPage.slug) + cleanQs, seoOrigin(u)).toString(), 301);
                }
              } catch (_) {}
            }
            // Verified legacy department slug aliases (e.g. /games-entertainment -> /games/).
            const legacyDeptSlug = LEGACY_DEPT_REDIRECTS[slug.toLowerCase()];
            if (legacyDeptSlug) {
              if (legacyDeptSlug === "games") {
                return Response.redirect(new URL(appendLangNe("/games/", cleanQs), seoOrigin(u)).toString(), 301);
              }
              try {
                const targetDept = await findVisibleDepartment(env, legacyDeptSlug);
                if (targetDept) {
                  return Response.redirect(new URL(`/${encodeURIComponent(targetDept.slug || targetDept.id)}${cleanQs}`, seoOrigin(u)).toString(), 301);
                }
              } catch (_) {}
            }
            // Dynamic auto-managed redirect registry (auto-updated on dept/page create, edit, delete).
            const autoTarget = await resolveVerifiedAutoRedirect(env, `/${slug}`);
            if (autoTarget) {
              return Response.redirect(new URL(appendLangNe(autoTarget, cleanQs), seoOrigin(u)).toString(), 301);
            }
          }
        }
      }
    }
    const assetRes = await env.ASSETS.fetch(req);
    if (u.pathname.startsWith("/admin")) {
      const adh = new Headers(assetRes.headers);
      adh.set("x-robots-tag", "noindex, nofollow");
      return new Response(assetRes.body, { status: assetRes.status, statusText: assetRes.statusText, headers: adh });
    }
    if (u.pathname === "/" && assetRes.ok && (assetRes.headers.get("content-type") || "").includes("text/html")) {
      const lang = u.searchParams.get("lang") === "ne" ? "ne" : "en";
      const settings = await getSettings(env);
      const shortBrand = String(settings.brand_name || "Granshi").split("—")[0].trim() || "Granshi";
      const homeTitle = settings.brand_name || `${shortBrand} — Digital Tools & Guides`;
      const homeDesc = lang === "ne"
        ? (settings.about_ne || "गोपाल प्रसाद कोइरालाद्वारा तयार गरिएका उपयोगी डिजिटल उपकरण र गाइडहरू।")
        : (settings.about_en || "Practical digital tools, clear guides and everyday resources by Gopal Koirala.");
      let html = await assetRes.text();
      html = html.replace(/<html\s+lang=["'][^"']*["']/i, `<html lang="${lang}"`);
      const homeTags = buildSeoHeadTags({
        origin: seoOrigin(u),
        pathname: "/",
        lang,
        hasNepaliVariant: true,
        title: homeTitle,
        desc: homeDesc,
      });
      html = injectSeoHead(html, homeTags);
      if (siteNotice) {
        const noticeHtml = renderSiteNoticeBarHtml(siteNotice, lang);
        if (noticeHtml) {
          if (html.includes('<div id="granshiSiteNoticeSlot"></div>')) {
            html = html.replace('<div id="granshiSiteNoticeSlot"></div>', `<div id="granshiSiteNoticeSlot">${noticeHtml}</div>`);
          } else if (/<main\b[^>]*>/i.test(html)) {
            html = html.replace(/<main\b[^>]*>/i, (m) => `${noticeHtml}\n${m}`);
          }
        }
      }
      const hh = new Headers(assetRes.headers);
      hh.delete("content-length");
      hh.set("cache-control", "public, max-age=0, must-revalidate");
      return new Response(html, { status: assetRes.status, headers: hh });
    }
    if (assetRes.status === 404 && !u.pathname.split("/").pop()?.includes(".")) {
      const segs = u.pathname.replace(/^\/+|\/+$/g, "").split("/").filter(Boolean);
      if (segs.length === 1) {
        let decodedSeg = segs[0];
        try { decodedSeg = decodeURIComponent(segs[0]); } catch {}
        const trySlug = normalizeHubAppId(decodedSeg);
        if (trySlug) {
          await ensureHubTables(env);
          const matchedApp = await env.DB.prepare(
            "SELECT app_id FROM connected_apps WHERE (app_id=? OR page_slug=?) AND enabled=1 AND is_builtin=0 AND COALESCE(show_in_public,1)=1 LIMIT 1"
          ).bind(trySlug, trySlug).first().catch(() => null);
          if (matchedApp?.app_id) {
            const langQs = u.searchParams.get("lang") === "ne" ? "?lang=ne" : "";
            return Response.redirect(seoOrigin(u) + "/apps/" + encodeURIComponent(matchedApp.app_id) + langQs, 301);
          }
        }
      }
      const settings = await getSettings(env);
      const lang = u.searchParams.get("lang") === "ne" ? "ne" : "en";
      const title = lang === "ne" ? "पेज भेटिएन (404)" : "Page Not Found (404)";
      const body404 = `<section class="page-hero"><div class="wrap"><h1>404</h1><p>${lang === "ne" ? "माफ गर्नुहोला, तपाईंले खोज्नुभएको पृष्ठ भेटिएन वा प्रकाशित गरिएको छैन।" : "Sorry, the page you requested could not be found or is not published."}</p><p style="margin-top:18px"><a class="btn" href="/${lang === "ne" ? "?lang=ne" : ""}">${lang === "ne" ? "गृहपृष्ठमा फर्कनुहोस्" : "Back to Home"}</a></p></div></section>`;
      return new Response(pageChrome(title, "", body404, settings, lang, { noindex: true, siteNotice }), {
        status: 404,
        headers: {
          "content-type": "text/html; charset=utf-8",
          "x-robots-tag": "noindex, follow",
          "cache-control": "no-store",
        },
      });
    }
    if (assetRes.ok && (assetRes.headers.get("content-type") || "").includes("text/html") && siteNotice) {
      const lang = u.searchParams.get("lang") === "ne" ? "ne" : "en";
      const noticeHtml = renderSiteNoticeBarHtml(siteNotice, lang);
      if (noticeHtml) {
        let html = await assetRes.text();
        if (!html.includes("granshi-site-notice")) {
          if (/<\/header>/i.test(html)) html = html.replace(/<\/header>/i, (m) => `${m}\n${noticeHtml}`);
          else if (/<body\b[^>]*>/i.test(html)) html = html.replace(/<body\b[^>]*>/i, (m) => `${m}\n${noticeHtml}`);
        }
        const hh = new Headers(assetRes.headers);
        hh.delete("content-length");
        hh.set("cache-control", "public, max-age=0, must-revalidate");
        return new Response(html, { status: assetRes.status, headers: hh });
      }
    }
    return assetRes;
  },
};

async function findVisibleDepartment(env, slug) {
  let dept = null;
  if (/^\d+$/.test(slug)) {
    dept = await env.DB.prepare("SELECT * FROM departments WHERE id=? AND visible=1").bind(Number(slug)).first();
  }
  if (!dept) {
    try {
      dept = await env.DB.prepare("SELECT * FROM departments WHERE slug=? AND visible=1").bind(slug).first();
    } catch (_) {
      dept = null;
    }
  }
  if (!dept) {
    const all = await safeAll(env, "SELECT * FROM departments WHERE visible=1");
    dept = all.find((d) => (d.slug && d.slug === slug) || String(d.id) === slug) || null;
  }
  return dept;
}

async function renderDepartmentPage(dept, env, u, siteNotice = null) {
  const settings = await getSettings(env);
  const pages = await env.DB.prepare(
    "SELECT slug,title_en,title_ne,description_en,description_ne,thumbnail_image,thumbnail_title_en,thumbnail_title_ne,thumbnail_summary_en,thumbnail_summary_ne,thumbnail_alt,thumbnail_focal_x,thumbnail_focal_y,updated_at,content FROM pages WHERE department_id=? AND published=1 ORDER BY sort_order,updated_at DESC"
  )
    .bind(dept.id)
    .all();
  const lang = u.searchParams.get("lang") === "ne" ? "ne" : "en";
  const title = lang === "ne" && dept.name_ne ? dept.name_ne : dept.name_en;
  const deptShortMap = [
    [/land[-_\s]+area|ropani|bigha|land[-_\s]+conv/i, "Land Measurement", "जग्गा नाप"],
    [/vat[-_\s]+(invoice|bill)|tax[-_\s]+invoice/i, "VAT Invoice", "भ्याट बिल"],
    [/rent[-_\s]+agreement/i, "Rent Agreement", "घरभाडा सम्झौता"],
    [/udharo|cashbook|shop[-_\s]+borrow/i, "Udharo Ledger", "उधारो खाता"],
    [/samuha|saving[-_\s]+group/i, "Samuha Ledger", "समूह खाता"],
    [/hardware[-_\s]+test|mobile.*test|phone[-_\s]+test/i, "Phone Tester", "फोन टेस्टर"],
    [/image.*pdf|jpg.*pdf|photo[-_\s]+compress/i, "Image to PDF", "फोटो PDF"],
    [/wi-?fi[-_\s]*qr|qr[-_\s]*wifi/i, "Wi-Fi QR", "वाइफाइ QR"],
    [/house[-_\s]+(construct|estimat)/i, "House Estimate", "घर इस्टिमेट"],
    [/health|bmi/i, "BMI & Health", "स्वास्थ्य BMI"],
    [/invitation|greeting/i, "Invite Card", "निमन्त्रणा कार्ड"],
    [/nivedan|application/i, "Nivedan Hub", "नेपाली निवेदन"],
    [/\bcv\b|resume|biodata/i, "CV Builder", "CV बायोडाटा"],
    [/govt|government[-_\s]+service/i, "Govt Services", "सरकारी सेवा"],
    [/nepali[-_\s]+date|bs[-_\s]*ad/i, "BS-AD Date", "मिति रूपान्तरण"],
  ];
  const stripNoise = (s) => String(s || "").replace(/^[\s\-_—–|]+|[\s\-_—–|]+$/g, "").replace(/[-_]+/g, " ").replace(/\s{2,}/g, " ").trim();
  const deptShortTitle = (pg) => {
    const raw = String(lang === "ne" ? (pg.title_ne || pg.title_en || "") : (pg.title_en || pg.title_ne || "")).trim();
    const custom = String(lang === "ne" ? (pg.thumbnail_title_ne || "") : (pg.thumbnail_title_en || "")).trim();
    const probe = `${pg.slug || ""} ${pg.title_en || ""} ${pg.title_ne || ""} ${custom}`;
    for (const [re, en, ne] of deptShortMap) {
      if (re.test(probe)) return lang === "ne" ? ne : en;
    }
    const customLooksSlug = /^-|-$|[a-z]-[a-z]/i.test(custom);
    if (custom && custom.length <= 24 && !customLooksSlug) {
      const cc = stripNoise(custom);
      if (cc) return cc;
    }
    let clean = stripNoise(raw.split(/[—–|:(\[]/)[0]);
    if (lang !== "ne") {
      const trimmed = clean.replace(/\b(Nepal|Nepali|Free|Online|All-in-One|Studio|Pro|Complete|Ultimate|Interactive)\b/gi, "").replace(/\s{2,}/g, " ").trim();
      if (trimmed.length >= 4) clean = trimmed;
    }
    const words = clean.split(/\s+/).filter(Boolean);
    if (words.length > 3) clean = words.slice(0, 3).join(" ");
    if (!clean) clean = stripNoise(raw);
    if (clean && lang !== "ne" && clean === clean.toLowerCase()) clean = clean.replace(/\b[a-z]/g, (ch) => ch.toUpperCase());
    return clean || "Tool";
  };
  const list = (pages.results || []).map((pg) => {
    const fullTitle = String(lang === "ne" ? (pg.title_ne || pg.title_en || "") : (pg.title_en || pg.title_ne || "")).trim();
    const label = deptShortTitle(pg);
    const initial = ((label || "").match(/[A-Za-z0-9\u0900-\u097F]/) || ["G"])[0].toUpperCase();
    const media = pg.thumbnail_image
      ? `<img src="${escapeHtml(pg.thumbnail_image)}" alt="${escapeHtml(pg.thumbnail_alt || label)}" loading="lazy" referrerpolicy="no-referrer" style="object-position:${Number(pg.thumbnail_focal_x ?? 50)}% ${Number(pg.thumbnail_focal_y ?? 50)}%">`
      : `<div class="dt-fb" aria-hidden="true">${escapeHtml(initial)}</div>`;
    return `<a class="dt-tile" href="/${escapeHtml(pg.slug)}${lang === "ne" ? "?lang=ne" : ""}" title="${escapeHtml(fullTitle)}"><div class="dt-media">${media}</div><div class="dt-name">${escapeHtml(label)}</div></a>`;
  }).join("");
  const countVal = (pages.results || []).length;
  const body = `<section class="page-hero" style="padding:20px 0 16px"><div class="wrap" style="display:flex;align-items:baseline;justify-content:space-between;gap:12px;flex-wrap:wrap"><h1 style="font-size:clamp(1.35rem,3vw,1.85rem);margin:0">${escapeHtml(title)}</h1><span class="dt-count">${countVal}</span></div></section><section class="wrap" style="padding:18px 0 42px"><div class="dt-grid">${list || `<div class="dt-empty"><p>${lang === "ne" ? "यस विभागमा अहिले सामग्री छैन।" : "No items in this department yet."}</p><a class="btn" href="/${lang === "ne" ? "?lang=ne" : ""}">${lang === "ne" ? "गृहपृष्ठमा जानुहोस्" : "Back to Home"}</a></div>`}</div><style>.dt-count{font-size:13px;font-weight:700;color:#525d70;font-variant-numeric:tabular-nums}.dt-grid{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));gap:12px}.dt-tile{display:flex;flex-direction:column;background:#fff;border:1px solid #e5e3dc;border-radius:10px;overflow:hidden;transition:transform .16s,border-color .16s}.dt-tile:hover{transform:translateY(-2px);border-color:#cfccc3}.dt-media{width:100%;aspect-ratio:16/10;background:#0f172a;overflow:hidden;display:grid;place-items:center}.dt-media img{width:100%;height:100%;object-fit:cover;display:block}.dt-fb{width:100%;height:100%;display:grid;place-items:center;background:linear-gradient(145deg,#182438,#0f172a);color:#f2d99e;font-family:"Fraunces",Georgia,serif;font-size:20px;font-weight:700}.dt-name{padding:8px 8px 9px;font-size:12.5px;font-weight:600;line-height:1.3;text-align:center;color:#111827;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;min-height:36px}.dt-empty{grid-column:1/-1;background:#fff;border:1px solid #e5e3dc;border-radius:10px;padding:24px 18px;text-align:center}.dt-empty p{margin:0 0 14px;color:#525d70;font-size:14px}@media(max-width:1024px){.dt-grid{grid-template-columns:repeat(5,minmax(0,1fr));gap:10px}}@media(max-width:820px){.dt-grid{grid-template-columns:repeat(4,minmax(0,1fr));gap:10px}}@media(max-width:640px){.dt-grid{grid-template-columns:repeat(3,minmax(0,1fr));gap:8px}.dt-tile{border-radius:9px}.dt-name{padding:6px 5px 7px;font-size:11.5px;line-height:1.25;min-height:34px}.dt-fb{font-size:17px}}</style></section>`;
  return new Response(pageChrome(title, lang === "ne" && dept.description_ne ? dept.description_ne : (dept.description_en || ""), body, settings, lang, {
    origin: seoOrigin(u),
    pathname: "/" + encodeURIComponent(dept.slug || dept.id),
    hasNepaliVariant: true,
    image: dept.image || "",
    siteNotice,
  }), {
    headers: { "content-type": "text/html; charset=utf-8", "cache-control": "public, max-age=0, must-revalidate" },
  });
}

async function renderAnyPage(page, env, u, siteNotice = null) {
  const settings = await getSettings(env);
  const lang = u.searchParams.get("lang") === "ne" ? "ne" : "en";
  const title = lang === "ne" && page.title_ne ? page.title_ne : page.title_en;
  const desc =
    lang === "ne" && page.description_ne
      ? page.description_ne
      : page.description_en || "";
  const commentsOn = settings.comments_enabled !== "0";
  const widget = commentsOn ? commentsWidgetHtml(page.slug, lang) : "";
  const isZip = String(page.template || "").startsWith("zip:");
  if (isZip && env.MEDIA) {
    const entry = String(page.template).slice(4) || "index.html";
    const obj = await env.MEDIA.get(`pages/${page.slug}/${entry}`);
    if (!obj) {
      return new Response(
        `ZIP page missing entry: ${entry}. Re-upload the package.`,
        { status: 404 }
      );
    }
    let html = await obj.text();
    const base = `/_p/${encodeURIComponent(page.slug)}/`;
    if (/<base\s/i.test(html)) {
      html = html.replace(/<base[^>]*>/i, `<base href="${base}">`);
    } else if (/<head[^>]*>/i.test(html)) {
      html = html.replace(/<head[^>]*>/i, (m) => `${m}\n<base href="${base}">`);
    } else {
      html = `<base href="${base}">` + html;
    }
    // Strip legacy "Granshi (gopalkoirala.com.np)" footers inside uploaded zip tools
    html = html.replace(/<footer\b[^>]*class="[^"]*\bfoot\b[^"]*"[^>]*>[\s\S]*?gopalkoirala\.com\.np[\s\S]*?<\/footer>/gi, "");
    // Extract <details class="guide-fold"><article class="guide">...</article></details> or plain <article class="guide">...</article> into Menu's User Manual pane
    let manualHtml = "";
    const guideRe = /(?:<details\b[^>]*class="[^"]*\bguide-fold\b[^"]*"[^>]*>[\s\S]*?)?<article\b[^>]*class="[^"]*\bguide\b[^"]*"[^>]*>([\s\S]*?)<\/article>(?:\s*<\/details>)?/i;
    const guideMatch = html.match(guideRe);
    if (guideMatch) {
      manualHtml = guideMatch[1].trim();
      const hintBtn = `<div class="gsh-guide-hint"><button type="button" data-gsh-open-pane="manual">${lang === "ne" ? "प्रयोग विधि हेर्न यहाँ वा ☰ मेनु खोल्नुहोस्" : "Open User Manual (☰ Menu)"}</button></div>`;
      html = html.replace(guideRe, hintBtn);
    }
    const requiresAgree = isSensitiveTool(page, title, desc);
    const shell = appShellHtml(page, title, desc, lang, commentsOn, requiresAgree, manualHtml);
    const noteFooter = granshiContentNoteFooterHtml(settings, lang);
    let injected = "";
    if (commentsOn && !html.includes('id="granshi-feedback"')) injected += widget + "\n";
    if (!html.includes('id="granshi-content-note"')) injected += noteFooter + "\n";
    if (!html.includes('id="gsh-root"')) injected += shell;
    if (injected) {
      if (/<\/body>/i.test(html)) html = html.replace(/<\/body>(?![\s\S]*<\/body>)/i, () => injected + "\n</body>");
      else html += injected;
    }
    html = sanitizeZipToolInternalLinks(html, page.slug);
    const hasNe = Boolean(
      (page.title_ne && String(page.title_ne).trim() && String(page.title_ne).trim() !== String(page.title_en || "").trim()) ||
      /data-lang=["']ne["']|lang\s*===?\s*["']ne["']/i.test(html)
    );
    const seoTags = buildSeoHeadTags({
      origin: seoOrigin(u),
      pathname: "/" + encodeURIComponent(page.slug),
      lang,
      hasNepaliVariant: hasNe,
      title,
      desc,
      image: page.thumbnail_image || "",
    });
    html = injectSeoHead(html, seoTags);
    const zipNoticeBar = siteNotice ? renderSiteNoticeBarHtml(siteNotice, lang) : "";
    if (zipNoticeBar && !html.includes('id="granshi-site-notice"')) {
      if (/<body\b[^>]*>/i.test(html)) html = html.replace(/<body\b[^>]*>/i, (m) => m + "\n" + zipNoticeBar);
      else html = zipNoticeBar + "\n" + html;
    }
    return new Response(html, {
      headers: {
        "content-type": "text/html; charset=utf-8",
        "cache-control": "public, max-age=0, must-revalidate",
      },
    });
  }
  const isLink = String(page.template || "").startsWith("link:");
  if (isLink) {
    const targetUrl = String(page.template).slice(5).trim();
    let parsedTarget = null;
    try { parsedTarget = new URL(targetUrl); } catch {}
    if (!parsedTarget || !["http:", "https:"].includes(parsedTarget.protocol)) {
      return new Response(pageChrome(title, desc, `<article class="wrap"><p class="blk-p">${lang === "ne" ? "यो लिंक उपलब्ध छैन।" : "This link is unavailable."}</p></article>`, settings, lang, { noindex: true, siteNotice }), {
        status: 400,
        headers: { "content-type": "text/html; charset=utf-8" },
      });
    }
    const safeUrl = parsedTarget.toString();
    const host = parsedTarget.hostname.toLowerCase();
    const pathLower = parsedTarget.pathname.toLowerCase();
    const isApkFile = /\.(apk|aab)($|\?)/i.test(pathLower + parsedTarget.search);
    const isReleasePage = host === "github.com" && /\/releases(\/|$)/i.test(pathLower);
    const isPlayStore = host === "play.google.com";
    const isNonEmbedHost = isApkFile || isReleasePage || isPlayStore || /(^|\.)(github\.com|gitlab\.com|bitbucket\.org|facebook\.com|instagram\.com|t\.me|whatsapp\.com|apps\.apple\.com)$/.test(host);
    const safeThumb = page.thumbnail_image
      ? `<div style="margin:0 0 20px;border-radius:12px;overflow:hidden;border:1px solid var(--line);max-width:420px"><img src="${escapeHtml(page.thumbnail_image)}" alt="${escapeHtml(page.thumbnail_alt || title)}" style="width:100%;max-height:260px;object-fit:cover;display:block"></div>`
      : "";
    const summaryText = lang === "ne" ? (page.thumbnail_summary_ne || page.thumbnail_summary_en || "") : (page.thumbnail_summary_en || "");

    if (isNonEmbedHost) {
      let badgeLabel = lang === "ne" ? "बाह्य लिंक" : "External Link";
      let btnLabel = lang === "ne" ? "खोल्नुहोस् ↗" : "Open ↗";
      let helperNote = "";
      let linkAttrs = `target="_blank" rel="noopener noreferrer"`;
      if (isApkFile) {
        badgeLabel = lang === "ne" ? "Android एप (APK डाउनलोड)" : "Android App (APK Download)";
        btnLabel = lang === "ne" ? "APK डाउनलोड गर्नुहोस् ↓" : "Download APK ↓";
        linkAttrs = `download rel="noopener noreferrer"`;
        helperNote = lang === "ne"
          ? "डाउनलोड सुरु भएन वा WebView भित्र खुल्यो भने Copy Link गरेर Chrome ब्राउजरमा पेस्ट गरी डाउनलोड गर्नुहोस्।"
          : "If download does not start inside an in-app browser, tap Copy Link and open it in Chrome.";
      } else if (isReleasePage) {
        badgeLabel = lang === "ne" ? "GitHub Release (APK डाउनलोड)" : "GitHub Release (APK Download)";
        btnLabel = lang === "ne" ? "Release / APK खोल्नुहोस् ↗" : "Open Release / APK ↗";
        helperNote = lang === "ne"
          ? "खुलेको पेजमा तल Assets भित्रको .apk फाइलमा थिचेर डाउनलोड गर्नुहोस्।"
          : "Tap the .apk file under Assets on the release page to download.";
      } else if (isPlayStore) {
        badgeLabel = "Google Play";
        btnLabel = lang === "ne" ? "Play Store बाट डाउनलोड ↗" : "Get on Google Play ↗";
      }
      const copyBtn = isApkFile
        ? `<button type="button" id="glkCopyBtn" style="display:inline-flex;align-items:center;padding:11px 16px;border-radius:9px;border:1px solid #cfccc3;background:#fff;color:#111827;font-weight:600;font-size:14px;cursor:pointer">${lang === "ne" ? "लिंक कपी" : "Copy Link"}</button>`
        : "";
      const copyScript = isApkFile
        ? `<script>(function(){var b=document.getElementById("glkCopyBtn");if(!b)return;b.addEventListener("click",function(){var u=${JSON.stringify(safeUrl).replace(/</g, "\\u003c")};var done=function(){var old=b.textContent;b.textContent=${JSON.stringify(lang === "ne" ? "कपी भयो ✓" : "Copied ✓")};setTimeout(function(){b.textContent=old;},1800);};if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(u).then(done).catch(done);}else{var i=document.createElement("input");i.value=u;document.body.appendChild(i);i.select();try{document.execCommand("copy");}catch(_){}i.remove();done();}});})();</script>`
        : "";
      const body = `<section class="page-hero" style="padding:26px 0 22px"><div class="wrap"><span style="display:block;font-size:12px;font-weight:600;letter-spacing:.05em;color:var(--gold);margin-bottom:6px">${escapeHtml(badgeLabel)} · ${escapeHtml(host)}</span><h1 style="font-size:clamp(1.45rem,3vw,2.1rem);margin:0">${escapeHtml(title)}</h1>${desc ? `<p style="margin-top:8px;font-size:14.5px">${escapeHtml(desc)}</p>` : ""}<div style="margin-top:16px;display:flex;gap:8px;flex-wrap:wrap;align-items:center"><a class="btn" href="${escapeHtml(safeUrl)}" ${linkAttrs}>${btnLabel}</a>${copyBtn}</div>${helperNote ? `<p style="margin-top:10px;font-size:12.5px;color:var(--muted);max-width:56ch">${escapeHtml(helperNote)}</p>` : ""}</div></section><article class="wrap" style="padding:22px 0 36px">${safeThumb}${summaryText ? `<p class="blk-p">${escapeHtml(summaryText)}</p>` : ""}</article>${copyScript}${widget}`;
      const hasNeLink = pageHasNepaliContent(page);
      return new Response(pageChrome(title, desc, body, settings, lang, {
        origin: seoOrigin(u),
        pathname: "/" + encodeURIComponent(page.slug),
        hasNepaliVariant: hasNeLink,
        image: page.thumbnail_image || "",
        siteNotice,
      }), {
        headers: {
          "content-type": "text/html; charset=utf-8",
          "cache-control": "public, max-age=0, must-revalidate",
        },
      });
    }

    // Playable web app / browser game: render compact 44px bar + full-viewport iframe
    const backHref = lang === "ne" ? "/?lang=ne" : "/";
    const openLabel = lang === "ne" ? "फुल स्क्रिन ↗" : "Full View ↗";
    const fallbackNote = lang === "ne"
      ? `यदि तलको स्क्रिन लोड भएन भने <a href="${escapeHtml(safeUrl)}" target="_blank" rel="noopener noreferrer" style="color:#0f172a;font-weight:700;text-decoration:underline">${escapeHtml(host)} मा सिधै खोल्नुहोस् ↗</a>`
      : `If the screen below stays blank, <a href="${escapeHtml(safeUrl)}" target="_blank" rel="noopener noreferrer" style="color:#0f172a;font-weight:700;text-decoration:underline">open directly on ${escapeHtml(host)} ↗</a>`;
    const noteFooter = granshiContentNoteFooterHtml(settings, lang);
    const hasNeEmbed = pageHasNepaliContent(page);
    const embedSeoTags = buildSeoHeadTags({
      origin: seoOrigin(u),
      pathname: "/" + encodeURIComponent(page.slug),
      lang,
      hasNepaliVariant: hasNeEmbed,
      title,
      desc,
      image: page.thumbnail_image || "",
    });
    const embedNoticeBar = siteNotice ? renderSiteNoticeBarHtml(siteNotice, lang) : "";
    const embedHtml = `<!doctype html><html lang="${lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1"><title>${escapeHtml(title)}</title><meta name="description" content="${escapeHtml(desc || "")}">${embedSeoTags}<style>*{box-sizing:border-box}html,body{margin:0;padding:0;background:#faf9f6;color:#111827;font-family:system-ui,-apple-system,"Noto Sans Devanagari",sans-serif}.glk-bar{position:sticky;top:0;z-index:20;height:44px;display:flex;align-items:center;gap:8px;padding:0 10px;background:#0f172a;color:#fff;border-bottom:1px solid rgba(255,255,255,.1)}.glk-btn{display:inline-flex;align-items:center;justify-content:center;height:30px;padding:0 10px;border-radius:7px;background:rgba(255,255,255,.12);color:#fff;text-decoration:none;font-size:12.5px;font-weight:600;white-space:nowrap;flex-shrink:0}.glk-btn:hover{background:rgba(255,255,255,.2)}.glk-title{flex:1;min-width:0;text-align:center;font-size:14px;font-weight:700;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.glk-frame{display:block;width:100%;height:calc(100vh - 44px);min-height:500px;border:0;background:#fff}.glk-fallback{padding:8px 12px;text-align:center;font-size:12px;color:#525d70;background:#f1efe9;border-top:1px solid #e5e3dc}</style></head><body><header class="glk-bar"><a class="glk-btn" href="${backHref}" aria-label="Back">←</a><div class="glk-title">${escapeHtml(title)}</div><a class="glk-btn" href="${escapeHtml(safeUrl)}" target="_blank" rel="noopener noreferrer">${openLabel}</a></header>${embedNoticeBar}<iframe class="glk-frame" src="${escapeHtml(safeUrl)}" title="${escapeHtml(title)}" allow="fullscreen; autoplay; clipboard-write" sandbox="allow-scripts allow-same-origin allow-forms allow-popups allow-downloads allow-modals"></iframe><div class="glk-fallback">${fallbackNote}</div>${commentsOn ? widget : ""}${noteFooter}</body></html>`;
    return new Response(embedHtml, {
      headers: {
        "content-type": "text/html; charset=utf-8",
        "cache-control": "public, max-age=0, must-revalidate",
      },
    });
  }
  const hasNeBlocks = pageHasNepaliContent(page);
  const body = `<section class="page-hero"><div class="wrap"><h1>${escapeHtml( title )}</h1>${ desc ? `<p>${escapeHtml(desc)}</p>` : "" }</div></section><article class="wrap">${renderBlocks( page.content, lang )}</article>${widget}`;
  return new Response(pageChrome(title, desc, body, settings, lang, {
    origin: seoOrigin(u),
    pathname: "/" + encodeURIComponent(page.slug),
    hasNepaliVariant: hasNeBlocks,
    image: page.thumbnail_image || "",
    siteNotice,
  }), {
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "public, max-age=0, must-revalidate",
    },
  });
}
