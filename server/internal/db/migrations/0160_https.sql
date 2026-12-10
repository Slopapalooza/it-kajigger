-- HTTPS certificates (docs/https.md): the server answers https itself with a certificate from an ACME CA such as
-- Let's Encrypt, or one an administrator uploads.

-- ACME accounts, one per CA directory. The account key is sealed with the vault.
create table acme_accounts (
    id         bigserial primary key,
    directory  text not null unique,
    email      text not null default '',
    location   text not null default '', -- the account URL the CA returned
    key_enc    bytea not null,
    created_at timestamptz not null default now()
);

-- Certificates the server can serve. At most one is active; the private key is sealed with the vault.
create table tls_certificates (
    id              bigserial primary key,
    source          text not null check (source in ('acme', 'upload')),
    names           text[] not null,
    issuer          text not null default '',
    serial          text not null default '',
    not_before      timestamptz not null,
    not_after       timestamptz not null,
    chain_pem       text not null,
    key_enc         bytea not null,
    directory       text not null default '', -- the ACME CA that issued it
    -- ACME Renewal Information (RFC 9773): the CA's suggested window and the time chosen inside it.
    ari_start       timestamptz,
    ari_end         timestamptz,
    ari_selected    timestamptz,
    ari_retry_after timestamptz,
    ari_explanation text not null default '',
    active          boolean not null default false,
    created_by      bigint references users(id) on delete set null,
    created_at      timestamptz not null default now(),
    retired_at      timestamptz
);
create unique index tls_certificates_one_active on tls_certificates((true)) where active;

-- Certificate orders: the first order, renewals, and test runs against a staging CA, with the steps shown in
-- Administration > HTTPS.
create table tls_orders (
    id              bigserial primary key,
    kind            text not null check (kind in ('order', 'renew', 'test')),
    status          text not null default 'running' check (status in ('running', 'succeeded', 'failed', 'canceled')),
    names           text[] not null,
    challenge       text not null,
    directory       text not null,
    log             jsonb not null default '[]'::jsonb,
    error           text not null default '',
    certificate_id  bigint references tls_certificates(id) on delete set null,
    started_by      bigint references users(id) on delete set null,
    started_by_name text not null default '',
    created_at      timestamptz not null default now(),
    finished_at     timestamptz
);
create index tls_orders_created on tls_orders(created_at desc);
create unique index tls_orders_one_running on tls_orders((true)) where status = 'running';

-- Challenge answers while an order runs, so whichever server instance the CA reaches can answer. "probe" rows
-- are the reachability check run before an order.
create table acme_challenges (
    token      text primary key,
    type       text not null check (type in ('http-01', 'tls-alpn-01', 'probe')),
    name       text not null,
    key_auth   text not null,
    expires_at timestamptz not null
);
create index acme_challenges_name on acme_challenges(name);

-- The server address each agent was configured with at its last connection (hello.server_url, agent 0.1.26 and
-- later), so Administration > HTTPS can tell which agents still use plain http.
alter table devices add column agent_server_url text not null default '';
