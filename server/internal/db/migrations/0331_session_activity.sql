-- When a technician last used the page (a click, a key, a scroll). A session ends once that is longer ago than the "sign_in"
-- setting allows; expires_at is now only its longest life. last_seen_at is any request, also a page refreshing itself.
alter table sessions add column last_active_at timestamptz not null default now();
