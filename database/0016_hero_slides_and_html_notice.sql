-- Separate Custom HTML Broadcast Notices and Hero Showcase / Pinned Page Slides
ALTER TABLE connected_apps ADD COLUMN notice_html TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS hero_slides (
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
);

CREATE INDEX IF NOT EXISTS idx_hero_slides_enabled_order ON hero_slides(enabled, sort_order, id);
