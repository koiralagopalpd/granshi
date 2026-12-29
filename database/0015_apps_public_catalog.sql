-- Add public catalog and shared APK download counter fields to connected_apps
-- (Safe to apply on top of 0014_central_admin_hub.sql; runtime ensureHubTables also auto-adds missing columns.)
ALTER TABLE connected_apps ADD COLUMN description_en TEXT NOT NULL DEFAULT '';
ALTER TABLE connected_apps ADD COLUMN description_ne TEXT NOT NULL DEFAULT '';
ALTER TABLE connected_apps ADD COLUMN icon_url TEXT NOT NULL DEFAULT '';
ALTER TABLE connected_apps ADD COLUMN show_in_public INTEGER NOT NULL DEFAULT 1;
ALTER TABLE connected_apps ADD COLUMN sort_order INTEGER NOT NULL DEFAULT 0;
ALTER TABLE connected_apps ADD COLUMN download_count INTEGER NOT NULL DEFAULT 0;
