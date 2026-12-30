# GRANSHI CMS v4 — Department-Centric CMS

**Cloudflare Workers + D1 + R2**  
Domain target: `gopalkoirala.com.np`  
Brand: Granshi — Our Digital World

Completely free-tier friendly. No paid services required (optional Resend for real email).

---

## What’s included

### Public site
- Bilingual homepage (EN / नेपाली)
- Dynamic menus, hero, colors, footer from Settings
- Department cards + search
- Contact form with department selector
- Published CMS pages at `/slug`
- Product pages ready (`/product-slug`) when marketplace is on

### Admin panel (full control)
- **Drag & drop page builder** (SortableJS)
  - Blocks: Heading, Paragraph, Image, Button, Quote, Hero, Columns, Cards, Video, Spacer, Divider, Custom HTML
  - Reorder by dragging
- Departments (with per-department email)
- Messages inbox
- Menus
- Media library (R2, 25 MB/file)
- **Marketplace ready**
  - Products (price, stock, images, status)
  - Categories
  - Orders list (for future checkout)
- Site settings (colors, texts, marketplace toggle)
- Single-admin security (PBKDF2 + signed cookie)

---

## Initial deployment (new environment only)

```bash
npm install
npx wrangler login

# 1. Create D1
npx wrangler d1 create granshi-db
# → put database_id into wrangler.toml

# 2. Migrate
npx wrangler d1 migrations apply granshi-db --remote

# 3. R2 bucket
npx wrangler r2 bucket create granshi-media

# 4. Secrets
npx wrangler secret put SESSION_SECRET
npx wrangler secret put SETUP_TOKEN
# optional email:
# npx wrangler secret put RESEND_API_KEY

# 5. Deploy
npx wrangler deploy
```

Connect domain in Cloudflare Dashboard → Workers → granshi → Domains.

First visit: `https://yoursite.com/admin`  
Create admin with SETUP_TOKEN.

---

## How to use the page builder

1. Admin → **Pages (Builder)** → New page  
2. Fill title + slug  
3. Click blocks on the right (Heading, Cards, Hero…)  
4. **Drag ⠿ handle** to reorder  
5. Check **Published** → Save  
6. Open `https://yoursite.com/your-slug`

---

## Marketplace (future-ready)

1. Admin → **Categories** → add categories  
2. Admin → **Products** → add products, set status = Published  
3. Admin → **Settings** → enable **Marketplace enabled**  
4. Products appear on homepage and at `/product-slug`

Checkout / payment is not built yet (you can add eSewa / Khalti / Stripe later). Schema and admin UI are ready.

---

## Resend inbound email and attachments

After deploying the worker, configure a Resend webhook:
- Endpoint: `https://gopalkoirala.com.np/api/webhooks/resend`
- Event: `email.received`
- Save the webhook signing secret as the Cloudflare Worker secret `RESEND_WEBHOOK_SECRET`.
- Keep the existing `RESEND_API_KEY` as a Worker secret. Never put either secret in this repository.
- Apply the new D1 migration: `npx wrangler d1 migrations apply granshi-db --remote`.

The endpoint verifies Svix signatures and timestamp freshness, fetches the full received message from Resend, stores the message in the Admin Inbox, and copies received attachments into the configured R2 bucket. Repeated webhook deliveries are deduplicated by Resend email ID. Test with a real message after deploying; repository checks cannot verify Cloudflare secrets, Resend webhook delivery, DNS routing, or live R2/D1 permissions.

Admin replies use the configured Resend sender and set `info@gopalkoirala.com.np` as Reply-To. Uploaded files are attached to the outgoing email as base64 content. Image attachments are converted/compressed without cropping while preserving aspect ratio; the 100 KB target is best-effort, not guaranteed for every image.

## Department email

- Edit department → set **Contact email**  
- Visitor chooses department on contact form  
- Message always saved in **Messages**  
- If `RESEND_API_KEY` is set → email is also sent to that department (or global contact email)

---

## Free-tier limits (Cloudflare)

| Resource | Free allowance (approx.) |
|----------|--------------------------|
| Workers requests | 100,000 / day |
| D1 reads | 5 million / day |
| D1 writes | 100,000 / day |
| R2 storage | 10 GB |
| R2 Class A ops | 1 million / month |

Enough for a growing personal / brand site.

---

## Security

- Single-admin login with PBKDF2 password hashing and signed session cookie.
- Session cookies are HttpOnly, Secure and SameSite=Lax.
- Login lockout, recovery authorization, session revocation and security-event logging are managed by the Admin Security feature.
- Never commit secrets or place them in public files.

## Repository maintenance

- `src/worker.js` is the Cloudflare Worker/API implementation.
- `public/index.html` and `public/admin/index.html` are the public site and Admin interface.
- `database/0001_*.sql` through `database/0009_*.sql` are ordered, historical D1 migrations. Keep every applied migration; do not edit or delete an old migration to clean up the repository. Add a new numbered migration for future schema changes.
- `wrangler.toml` contains the Worker, D1, R2 and asset bindings. Keep credentials in Cloudflare Worker secrets, never in this file.
- `.github/workflows/validate.yml` checks JavaScript syntax and migration compatibility on pushes and pull requests to `main`.
- `database/README.txt` contains the short D1 migration commands.

The GitHub Actions checks validate repository code and SQL against fresh/in-memory SQLite databases. They do not prove that production Cloudflare bindings, secrets, DNS, R2, Resend webhooks or the live website are working.

Before changing or deleting a tracked file, search its references and confirm it is not used by the Worker, public site, Admin, migrations or deployment configuration. Do not delete historical migrations.  

---

## Not included (by design / free constraint)

- Visual WYSIWYG like WordPress Gutenberg (this is structured blocks + drag reorder)
- Multi-admin roles  
- Built-in payment gateway  
- Cloudflare Turnstile (you can add later for spam)  
- Image auto-resize (use external or Cloudflare Images later)

This is a complete, deployable foundation you control 100% from the admin panel, with marketplace structure already in place for the next stage.

---

## Granshi Central: Connecting Any App (Step-by-Step Guide)

Every app added to Granshi Central follows the **exact same rules, endpoints, and auto-generated public pages**. Once an app is connected, its developer setup prompts stay out of the day-to-day Overview so the Admin UI stays clean.

### Auto-generated public URLs (per connected app)
- Catalog page: `https://gopalkoirala.com.np/apps`
- App detail & APK page (Play Store & SEO ready): `https://gopalkoirala.com.np/apps/<app-id>`
- Auto fallback icon: `https://gopalkoirala.com.np/apps/<app-id>/icon.svg`
- Privacy Policy page (EN + NE, contact `info@gopalkoirala.com.np`): `https://gopalkoirala.com.np/apps/<app-id>/privacy`
- Permanent download redirect + counter: `https://gopalkoirala.com.np/download/<app-id>`
- Public remote config JSON: `https://gopalkoirala.com.np/api/public/app-config/<app-id>`

### Step 1 — Register the app in Granshi Admin
1. Open `/admin` → **Apps** → **＋ Add**.
2. Enter the app name, lowercase `app-id` (e.g. `my-app`), type (`apk` or `web`), and description.
3. Copy the one-time **`GRANSHI_HUB_KEY`** (starts with `ghub_`). It is shown once and stored hashed in D1.

### Step 2 — Configure Cloudflare Worker Secrets
Never hardcode secrets in code, APKs, or browser JS.
- On the **app's Worker only**: set `GRANSHI_HUB_KEY` (the `ghub_...` value from Step 1).
- On **BOTH** the **Granshi Worker** and the **app's Worker**: set the exact same `GRANSHI_BRIDGE_SECRET`.

```bash
# In the app Worker repo:
npx wrangler secret put GRANSHI_HUB_KEY
npx wrangler secret put GRANSHI_BRIDGE_SECRET

# In the Granshi Worker repo (once, shared for all apps):
npx wrangler secret put GRANSHI_BRIDGE_SECRET
```

### Step 3 — Paste this Universal Master Prompt into the app repo
Replace `<APP_NAME>` and `<APP_ID>` with your app's name and ID:

```text
Connect "<APP_NAME>" ("<APP_ID>") completely to Granshi Central (https://gopalkoirala.com.np) and prepare to remove its standalone Admin UI:

SECRETS (NEVER hardcode or expose to browser/APK — Cloudflare Worker Secrets only):
- GRANSHI_HUB_KEY: unique key for "<APP_ID>" (app Worker ONLY, used for app -> Granshi).
- GRANSHI_BRIDGE_SECRET: shared secret (SAME value on BOTH Granshi Worker and this app's Worker, used for Granshi -> app).

PART 1 — Remote Config, Alerts & Auto-Synced Release (app -> Granshi):
1. Fetch remote config (latest_version, min_version, apk_url, public_download_url, notice_en/ne, notice_level, maintenance_mode, maintenance_msg_en/ne) from:
   GET https://gopalkoirala.com.np/api/public/app-config/<APP_ID>
2. Send user feedback, anonymous errors, and important alerts to:
   POST https://gopalkoirala.com.np/api/hub/events
   Headers: x-app-id: "<APP_ID>", x-hub-key: env.GRANSHI_HUB_KEY, x-hub-timestamp: String(Date.now())
   Body: { event_type, severity, title, body, sender_name, sender_email }
3. Push release metadata automatically after every build/release (and periodic heartbeat):
   POST https://gopalkoirala.com.np/api/hub/release (or /api/hub/heartbeat)
   Same 3 headers, JSON body:
   {
     version, min_version, icon_url, apk_url, apk_sha256, apk_size,
     release_notes_en, release_notes_ne, package_name, min_android,
     category, play_store_url, screenshots
   }
   Note: Never pass /download/<APP_ID> as apk_url (Granshi guards against redirect loops).
   Granshi keeps latest_version, min_version, icon_url, SHA-256, size, package_name, and release notes strictly auto-synced (read-only) in Admin.

PART 2 — Full Admin Bridge v2 (Granshi -> app, auto-discovers new features):
Verify every request under /api/hub/admin/* using HMAC-SHA256:
- Headers: x-granshi-app-id, x-granshi-timestamp (ms), x-granshi-signature (hex).
- Reject if |Date.now() - Number(ts)| > 5 min or x-granshi-app-id !== "<APP_ID>".
- Signed string: `${ts}.${method}.${subPath}.${sha256Hex(rawBody)}.<APP_ID>` (subPath = "/summary", "/items", or "/action").
- Implement ALL 3 endpoints:
  1. GET /api/hub/admin/summary ->
     {
       "metrics": [{ "label": "Total Installs", "value": 0 }],
       "breakdowns": [{ "title": "App Version Breakdown", "rows": [{ "label": "1.0.0", "value": 0 }] }],
       "sections": [
         { "key": "overview", "label": "Overview" },
         { "key": "notices", "label": "Notices" },
         { "key": "errors", "label": "Errors", "filters": ["open", "resolved"] },
         { "key": "feedback", "label": "Feedback", "filters": ["open", "resolved"] },
         { "key": "<app-unique-module>", "label": "Module", "count": 0 }
       ],
       "quick_actions": [
         { "action": "rebuild_index", "label": "Rebuild Index", "style": "ghost", "confirm": true }
       ],
       "forms": [
         {
           "section": "<app-unique-module>", "action": "create_item", "title": "Add Item", "submit_label": "Save",
           "fields": [{ "name": "title", "label": "Title", "type": "text", "required": true }]
         }
       ],
       "note": "Optional policy banner."
     }
     Any new section, section.count, form, or quick_action returned by /summary automatically appears in Granshi Central without changing Granshi code.
  2. GET /api/hub/admin/items?section=&q=&status=&limit= ->
     {
       "items": [{
         "id": "...", "title": "...", "subtitle": "...", "status": "open", "meta": "...",
         "actions": [
           { "action": "edit_item", "label": "Edit", "style": "ghost", "fields": [{ "name": "title", "label": "Title", "type": "text", "default": "..." }] },
           { "action": "resolve", "label": "Resolve", "style": "gold" },
           { "action": "delete", "label": "Delete", "style": "danger", "confirm": true }
         ]
       }]
     }
  3. POST /api/hub/admin/action -> accepts { action, id, payload }, updates D1/R2, returns { ok: true, message: "Saved" }.

PART 3 — Shared vs. App-Unique Controls:
- General notices and maintenance toggles for all apps are managed centrally in Granshi Admin -> Notices (supports Broadcast to all apps or selected apps).
- Errors, feedback, and alerts arrive in Granshi Admin -> Inbox.
- Health checks for the website and all connected apps live in one shared Apps -> Health sheet.
```

### Step 4 — Link & verify in Granshi Admin
1. Open `/admin` → **Apps** → choose your app → **Info** → **Connection & Details** → **Edit**.
2. Paste `https://<YOUR-APP-WORKER-DOMAIN>/api/hub/admin` into **Admin Bridge URL** and save.
3. Tap **Health** in the **Apps** header (checks the website and every connected app in one place) or open **Tools** to confirm live sections/buttons appear.
4. Trigger one release push (`POST /api/hub/release`) so version, icon, SHA-256, size, and release notes populate automatically.

### Step 5 — Remove standalone Admin UI from the app repo
Once verified inside Granshi Central:
- **Remove**: standalone Admin screens/pages, Admin login screen, menu/button entries pointing to Admin, duplicate notice/maintenance UI, unused admin CSS/JS/assets.
- **Keep**: public app/APK code, D1/R2 storage, `/api/public/app-config/<app-id>` fetch, `/api/hub/events` + `/api/hub/release` pushes, `/api/hub/admin/*` HMAC Bridge v2 endpoints, and Worker secrets (`GRANSHI_HUB_KEY`, `GRANSHI_BRIDGE_SECRET`).

### Notes on Central Broadcasts & Auto-Discovery
- **`POST /api/admin/apps/broadcast-notice`** (used by **Notices → Send Notice**) updates `notice_en`, `notice_ne`, and `notice_level` on all enabled apps or a picked subset without modifying `maintenance_mode`.
- Any future remote action added to an app's `/api/hub/admin/summary` inside `quick_actions` (supporting `confirm` and `fields` form sheets) or `sections` (with optional live `count`) shows up automatically in Granshi Central.

