-- Desktop previews (docs/agent-protocol.md section 13): small pictures of a device's console screen, taken by the
-- agent every few minutes when the device's policy turns them on. Only the newest few per device are kept (the
-- policy's "keep", 1 by default), none older than 24 hours, and all of a device's are deleted as soon as its policy
-- turns previews off. Seeing them needs the "See desktop previews" permission (desktop_preview.view), which no role
-- has until an administrator gives it.

create table device_previews (
    id           bigserial primary key,
    device_id    bigint not null references devices(id) on delete cascade,
    captured_at  timestamptz not null,
    received_at  timestamptz not null default now(),
    width        int not null,
    height       int not null,
    user_name    text not null default '',          -- DOMAIN\user at the console when it was taken
    image        bytea not null,                    -- JPEG, re-encoded by the server
    requested_by bigint references users(id) on delete set null  -- a technician's "Capture now"
);

create index device_previews_device_idx on device_previews (device_id, captured_at desc);
create index device_previews_received_idx on device_previews (received_at);

-- What the agent found the last time it tried: a picture, or why there is none.
create table device_preview_state (
    device_id   bigint primary key references devices(id) on delete cascade,
    status      text not null,                      -- ok | no_user | locked | disabled | failed
    message     text not null default '',
    user_name   text not null default '',
    reported_at timestamptz not null default now()
);
