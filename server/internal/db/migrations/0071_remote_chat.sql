-- Remote access: the chat of each session, as the device's ITKJ Remote module reports it (audit/chat), so a
-- technician can read it later with the session's record. Additive, like 0060.

create table if not exists remote_session_messages (
    id          bigint generated always as identity primary key,
    session_id  uuid not null references remote_sessions(id) on delete cascade,
    -- technician: sent from ITKJ Remote Viewer; user: typed by the person at the device
    sender      text not null check (sender in ('technician', 'user')),
    sender_name text,
    body        text not null,
    -- When the module saw the message (its clock, used only when close to the server's), and when the
    -- server stored it.
    sent_at     timestamptz not null default now(),
    received_at timestamptz not null default now(),
    -- The module's per-report nonce: a report it retries after a lost answer is stored once.
    nonce       text
);
create unique index if not exists remote_session_messages_nonce_idx on remote_session_messages (session_id, nonce)
    where nonce is not null;
create index if not exists remote_session_messages_session_idx on remote_session_messages (session_id, sent_at, id);
