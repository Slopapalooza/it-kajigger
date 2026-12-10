-- Signed publisher lists (section 10 of docs/agent-protocol.md). The server signs every publisher list it sends
-- agents with an Ed25519 key of its own. An agent pins that key the first time it receives a signed list (at
-- installation, or once after upgrading to an agent that knows about it) and from then on accepts only lists the
-- key signed, each with a higher sequence number than the one it holds.

-- The key that signs the lists. Exactly one is current; its private key is sealed with the vault and is never
-- returned or logged.
create table if not exists signing_list_keys (
    id         bigint generated always as identity primary key,
    public_key bytea not null unique,
    key_enc    bytea not null,
    current    boolean not null default false,
    created_at timestamptz not null default now()
);
create unique index if not exists signing_list_keys_current_idx on signing_list_keys (current) where current;

-- Each distinct list, numbered. A list that comes back after a change gets a new number, so an agent never
-- has to accept a lower number than the one it holds.
create table if not exists signing_lists (
    seq        bigint primary key,
    key_id     bigint not null references signing_list_keys(id),
    digest     text not null,  -- hex SHA-256 of the publishers as sent
    statement  bytea not null, -- the signed bytes (JSON)
    signature  bytea not null, -- Ed25519 over the context string and the statement
    created_at timestamptz not null default now()
);
