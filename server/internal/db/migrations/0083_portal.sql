-- Client portal: a client's contacts sign in (a one-time link sent by email, or a password they set) to open and
-- follow tickets, see invoices and quotes, and read the knowledge base articles shared with them. Portal sessions are
-- separate from technician sessions.

alter table contacts
    add column portal_access        boolean not null default false,
    -- user: their own tickets. manager: every ticket of the client, and invoices and quotes.
    add column portal_role          text not null default 'user' check (portal_role in ('user', 'manager')),
    add column portal_password_hash text,
    add column portal_last_login_at timestamptz;

create table portal_tokens (
    hash       text primary key,       -- SHA-256 of the token in the emailed link
    contact_id bigint not null references contacts(id) on delete cascade,
    expires_at timestamptz not null,
    used_at    timestamptz,
    created_at timestamptz not null default now()
);
create index portal_tokens_contact_idx on portal_tokens (contact_id);

create table portal_sessions (
    id           text primary key,     -- SHA-256 of the session cookie
    contact_id   bigint not null references contacts(id) on delete cascade,
    created_at   timestamptz not null default now(),
    expires_at   timestamptz not null,
    last_seen_at timestamptz not null default now(),
    ip           text,
    user_agent   text
);
create index portal_sessions_contact_idx on portal_sessions (contact_id);

-- Knowledge base articles shown in the portal (a client's own, or global ones for every client).
alter table documents add column portal_visible boolean not null default false;
