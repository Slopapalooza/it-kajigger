-- PSA core: contacts, vendors, tickets, knowledge base, credentials, domains, certificates, software, files.
-- Data model adapted from ITFlow (https://github.com/itflow-org/itflow), AGPL-3.0.

create table contacts (
    id            bigint generated always as identity primary key,
    client_id     bigint not null references clients(id) on delete cascade,
    name          text not null,
    title         text,
    department    text,
    email         citext,
    phone         text,
    extension     text,
    mobile        text,
    is_primary    boolean not null default false,
    is_billing    boolean not null default false,
    is_technical  boolean not null default false,
    is_important  boolean not null default false,
    netbox_site_id bigint,                      -- optional link to the NetBox site the person works at
    notes         text,
    archived_at   timestamptz,
    created_at    timestamptz not null default now(),
    updated_at    timestamptz not null default now()
);
create index contacts_client_idx on contacts(client_id);
create index contacts_email_idx on contacts(email);

-- client_id null = a vendor shared across all clients (the MSP's own vendor list).
create table vendors (
    id             bigint generated always as identity primary key,
    client_id      bigint references clients(id) on delete cascade,
    name           text not null,
    description    text,
    contact_name   text,
    phone          text,
    email          text,
    website        text,
    account_number text,
    hours          text,
    sla            text,
    code           text,
    notes          text,
    archived_at    timestamptz,
    created_at     timestamptz not null default now(),
    updated_at     timestamptz not null default now()
);
create index vendors_client_idx on vendors(client_id);

-- ---------------------------------------------------------------- tickets
create sequence ticket_number_seq start 1001;

create table tickets (
    id                bigint generated always as identity primary key,
    number            bigint not null unique default nextval('ticket_number_seq'),
    client_id         bigint references clients(id) on delete set null,
    contact_id        bigint references contacts(id) on delete set null,
    subject           text not null,
    details           text not null default '',
    status            text not null default 'new' check (status in ('new', 'open', 'on_hold', 'resolved', 'closed')),
    priority          text not null default 'medium' check (priority in ('low', 'medium', 'high', 'critical')),
    category          text,
    source            text not null default 'technician' check (source in ('technician', 'portal', 'email', 'agent', 'alert', 'api')),
    assigned_to       bigint references users(id) on delete set null,
    created_by        bigint references users(id) on delete set null,
    device_id         bigint,                   -- rmm device (FK added in 0003)
    alert_id          bigint,                   -- rmm alert that opened the ticket
    requester_name    text,                     -- free-text requester when no contact matches (agent/email)
    requester_email   text,
    billable          boolean not null default false,
    due_at            timestamptz,
    first_response_at timestamptz,
    resolved_at       timestamptz,
    closed_at         timestamptz,
    created_at        timestamptz not null default now(),
    updated_at        timestamptz not null default now()
);
create index tickets_client_idx on tickets(client_id);
create index tickets_status_idx on tickets(status);
create index tickets_assigned_idx on tickets(assigned_to);
create index tickets_device_idx on tickets(device_id);
create index tickets_subject_trgm on tickets using gin (subject gin_trgm_ops);

create table ticket_replies (
    id                bigint generated always as identity primary key,
    ticket_id         bigint not null references tickets(id) on delete cascade,
    kind              text not null default 'public' check (kind in ('public', 'internal', 'system')),
    author_user_id    bigint references users(id) on delete set null,
    author_contact_id bigint references contacts(id) on delete set null,
    author_name       text,
    body              text not null,
    minutes_worked    integer not null default 0 check (minutes_worked >= 0),
    created_at        timestamptz not null default now()
);
create index ticket_replies_ticket_idx on ticket_replies(ticket_id, created_at);

create table ticket_watchers (
    ticket_id bigint not null references tickets(id) on delete cascade,
    email     citext not null,
    primary key (ticket_id, email)
);

-- ---------------------------------------------------------------- folders, documents, files
create table folders (
    id         bigint generated always as identity primary key,
    client_id  bigint references clients(id) on delete cascade,   -- null = global knowledge base
    parent_id  bigint references folders(id) on delete cascade,
    kind       text not null default 'document' check (kind in ('document', 'file')),
    name       text not null,
    created_at timestamptz not null default now()
);
create index folders_client_idx on folders(client_id, kind);

-- client_id null = global knowledge base article.
create table documents (
    id          bigint generated always as identity primary key,
    client_id   bigint references clients(id) on delete cascade,
    folder_id   bigint references folders(id) on delete set null,
    title       text not null,
    content     text not null default '',       -- Markdown
    is_template boolean not null default false,
    created_by  bigint references users(id) on delete set null,
    updated_by  bigint references users(id) on delete set null,
    archived_at timestamptz,
    created_at  timestamptz not null default now(),
    updated_at  timestamptz not null default now()
);
create index documents_client_idx on documents(client_id);
create index documents_title_trgm on documents using gin (title gin_trgm_ops);

create table document_versions (
    id          bigint generated always as identity primary key,
    document_id bigint not null references documents(id) on delete cascade,
    title       text not null,
    content     text not null,
    created_by  bigint references users(id) on delete set null,
    created_at  timestamptz not null default now()
);
create index document_versions_doc_idx on document_versions(document_id, created_at desc);

-- Uploaded files. entity_type/entity_id attach a file to a ticket, reply, document, device, and so on.
create table files (
    id          bigint generated always as identity primary key,
    client_id   bigint references clients(id) on delete cascade,
    folder_id   bigint references folders(id) on delete set null,
    entity_type text,
    entity_id   bigint,
    name        text not null,
    mime        text not null default 'application/octet-stream',
    size        bigint not null default 0,
    sha256      text not null,
    storage_key text not null,                  -- path under DATA_DIR/files
    description text,
    uploaded_by bigint references users(id) on delete set null,
    created_at  timestamptz not null default now()
);
create index files_client_idx on files(client_id);
create index files_entity_idx on files(entity_type, entity_id);

-- ---------------------------------------------------------------- credentials
-- Secret columns are sealed with the server master key (AES-256-GCM); the API never returns them in lists.
create table credentials (
    id                  bigint generated always as identity primary key,
    client_id           bigint not null references clients(id) on delete cascade,
    name                text not null,
    description         text,
    uri                 text,
    username_enc        bytea,
    password_enc        bytea,
    otp_secret_enc      bytea,
    notes_enc           bytea,
    contact_id          bigint references contacts(id) on delete set null,
    vendor_id           bigint references vendors(id) on delete set null,
    device_id           bigint,                 -- rmm device (FK added in 0003)
    netbox_object_type  text,                   -- e.g. dcim.device
    netbox_object_id    bigint,
    important           boolean not null default false,
    password_changed_at timestamptz,
    archived_at         timestamptz,
    created_at          timestamptz not null default now(),
    updated_at          timestamptz not null default now()
);
create index credentials_client_idx on credentials(client_id);

-- ---------------------------------------------------------------- domains and certificates
create table domains (
    id               bigint generated always as identity primary key,
    client_id        bigint not null references clients(id) on delete cascade,
    name             text not null,
    description      text,
    registrar_id     bigint references vendors(id) on delete set null,
    dns_host_id      bigint references vendors(id) on delete set null,
    web_host_id      bigint references vendors(id) on delete set null,
    mail_host_id     bigint references vendors(id) on delete set null,
    expires_at       date,
    ip               text,
    name_servers     text,
    mail_servers     text,
    txt_records      text,
    whois_raw        text,
    last_checked_at  timestamptz,
    notes            text,
    archived_at      timestamptz,
    created_at       timestamptz not null default now(),
    updated_at       timestamptz not null default now()
);
create index domains_client_idx on domains(client_id);

create table certificates (
    id              bigint generated always as identity primary key,
    client_id       bigint not null references clients(id) on delete cascade,
    name            text not null,
    domain          text,
    port            integer not null default 443,
    description     text,
    issued_by       text,
    subject         text,
    expires_at      timestamptz,
    public_key      text,
    domain_id       bigint references domains(id) on delete set null,
    last_checked_at timestamptz,
    last_error      text,
    notes           text,
    archived_at     timestamptz,
    created_at      timestamptz not null default now(),
    updated_at      timestamptz not null default now()
);
create index certificates_client_idx on certificates(client_id);

-- ---------------------------------------------------------------- software and licenses
create table software (
    id            bigint generated always as identity primary key,
    client_id     bigint not null references clients(id) on delete cascade,
    name          text not null,
    version       text,
    description   text,
    type          text,                         -- e.g. Operating System, SaaS, Security
    license_type  text,                         -- e.g. Device, User, Site, Subscription
    key_enc       bytea,
    seats         integer,
    purchase_date date,
    expires_at    date,
    vendor_id     bigint references vendors(id) on delete set null,
    notes         text,
    archived_at   timestamptz,
    created_at    timestamptz not null default now(),
    updated_at    timestamptz not null default now()
);
create index software_client_idx on software(client_id);

create table software_assignments (
    id          bigint generated always as identity primary key,
    software_id bigint not null references software(id) on delete cascade,
    contact_id  bigint references contacts(id) on delete cascade,
    device_id   bigint,                         -- rmm device (FK added in 0003)
    created_at  timestamptz not null default now(),
    check (contact_id is not null or device_id is not null)
);
create index software_assignments_sw_idx on software_assignments(software_id);
