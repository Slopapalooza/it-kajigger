-- Code signing: each instance signs the Windows programs it distributes. See "Code signing" in
-- docs/remote-access.md and docs/api/rmm.md, and section 10 of docs/agent-protocol.md.
-- Everything here is additive: nothing is signed, and no certificate exists, until a build is published or an
-- administrator creates or uploads a certificate.

-- The instance's signing certificates. Exactly one is current (the one the server signs with); earlier ones
-- stay while a published build is signed with them, so agents can still be told to accept that publisher.
-- The private key of the current certificate is sealed in key_enc and cleared when the certificate is
-- replaced; it is never returned or logged.
create table if not exists signing_certificates (
    id            bigint generated always as identity primary key,
    sha256        text not null unique,              -- hex SHA-256 of the DER certificate (what agents pin)
    sha1          text not null,                     -- hex SHA-1 (the Windows thumbprint)
    subject       text not null,
    issuer        text not null,
    not_before    timestamptz not null,
    not_after     timestamptz not null,
    self_issued   boolean not null,
    key_algorithm text not null,                     -- for example "RSA 3072"
    source        text not null check (source in ('generated', 'uploaded')),
    certificate   bytea not null,                    -- DER
    chain         bytea[] not null default '{}',     -- issuing certificates that came with an upload (DER)
    key_enc       bytea,
    current       boolean not null default false,
    created_at    timestamptz not null default now(),
    created_by    bigint references users(id) on delete set null,
    retired_at    timestamptz
);
create unique index if not exists signing_certificates_current_idx on signing_certificates (current) where current;

-- What the server knows about a build's signature: {signed, source: "server" | "upload", subject, sha256,
-- subject_sha256, timestamped, signed_at}, or {signed: false}. sha256 is of the signer's certificate and
-- subject_sha256 of its subject as encoded in the certificate. Null on builds published before this migration.
alter table agent_releases add column if not exists signature jsonb;

-- Whether agents add the instance's self-issued signing certificate to the device's trusted stores so
-- Windows shows a verified publisher. Only policies without a parent get the key: children inherit it, and an
-- explicit copy in a child would hide later changes to its parent.
update policies
   set config = jsonb_set(config, '{agent}', coalesce(config -> 'agent', '{}'::jsonb) || jsonb_build_object('trust_signing_certificate', true)),
       version = version + 1
 where parent_id is null
   and (config -> 'agent' is null or jsonb_typeof(config -> 'agent') = 'object')
   and config -> 'agent' -> 'trust_signing_certificate' is null;
