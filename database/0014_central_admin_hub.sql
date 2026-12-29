CREATE TABLE IF NOT EXISTS connected_apps (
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
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_connected_apps_status ON connected_apps(status, enabled);

CREATE TABLE IF NOT EXISTS hub_events (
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
);
CREATE INDEX IF NOT EXISTS idx_hub_events_app_status ON hub_events(app_id, status, created_at DESC);

CREATE TABLE IF NOT EXISTS hub_audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  admin_email TEXT NOT NULL,
  app_id TEXT NOT NULL,
  action TEXT NOT NULL,
  summary TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_hub_audit_created ON hub_audit_logs(created_at DESC);
