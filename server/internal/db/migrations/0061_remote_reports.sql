-- Remote access: what is needed to match the module's connection reports to a session exactly and to
-- disconnect a session a technician ended while it was connected. Additive, like 0060.

-- The module's own connection numbers for this session, remembered from its opening reports. One session
-- can have several (the viewer opens another connection for file transfer, for example).
alter table remote_sessions add column if not exists conn_ids text[] not null default '{}';

-- Set when the server ended the session (a technician's "End session", or a newer request replacing it).
-- Until this time the module's heartbeat is answered with the connections to close.
alter table remote_sessions add column if not exists disconnect_until timestamptz;
create index if not exists remote_sessions_disconnect_idx on remote_sessions (disconnect_until)
    where disconnect_until is not null;
