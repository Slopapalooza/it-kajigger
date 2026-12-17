-- File library (docs/plans/file-library.md; the agent side is docs/agent-protocol.md section 15): files technicians
-- upload once, which devices of the chosen clients keep in their IT folder, and the IT folder each client's devices use.

create table library_files (
    id                 bigint generated always as identity primary key,
    name               text not null check (btrim(name) <> ''),
    file_name          text not null check (btrim(file_name) <> ''),   -- the name on the device
    description        text,
    all_clients        boolean not null default false,                 -- else library_file_clients lists them
    hidden             boolean not null default false,                 -- users cannot read it on devices
    unpack             text not null default 'none' check (unpack in ('none', 'library', 'folder')),
    unpack_path        text,                                           -- unpack = 'folder' only
    current_version_id bigint,
    created_by         bigint references users(id) on delete set null,
    created_at         timestamptz not null default now(),
    updated_by         bigint references users(id) on delete set null,
    updated_at         timestamptz not null default now(),
    check ((unpack = 'folder') = (unpack_path is not null))
);
create unique index library_files_file_name_uq on library_files (lower(file_name));
create unique index library_files_unpack_path_uq on library_files (lower(unpack_path)) where unpack_path is not null;

create table library_file_clients (
    file_id   bigint not null references library_files(id) on delete cascade,
    client_id bigint not null references clients(id) on delete cascade,
    primary key (file_id, client_id)
);
create index library_file_clients_client_idx on library_file_clients (client_id);

create table library_versions (
    id            bigint generated always as identity primary key,
    file_id       bigint not null references library_files(id) on delete cascade,
    version       integer not null check (version > 0),
    sha256        text not null check (sha256 ~ '^[0-9a-f]{64}$'),
    size          bigint not null check (size > 0),
    original_name text not null default '',
    note          text,
    is_zip        boolean not null default false,   -- the content reads as a zip archive
    zip_problem   text,                             -- why it may not be unpacked; null when it may
    zip_entries   integer,
    zip_unpacked  bigint,
    signature     jsonb,                            -- the first device's report (section 15.6)
    uploaded_by   bigint references users(id) on delete set null,
    created_at    timestamptz not null default now(),
    unique (file_id, version)
);
create index library_versions_sha_idx on library_versions (sha256);
alter table library_files add constraint library_files_current_version_fk
    foreign key (current_version_id) references library_versions(id) on delete set null;

-- Uploads in progress: chunks are appended to DATA_DIR/library/uploads/<id> until the file or version is created.
create table library_uploads (
    id              uuid primary key,
    user_id         bigint not null references users(id) on delete cascade,
    name            text not null,
    size            bigint not null check (size > 0),
    received        bigint not null default 0,
    expected_sha256 text check (expected_sha256 ~ '^[0-9a-f]{64}$'),
    created_at      timestamptz not null default now(),
    updated_at      timestamptz not null default now()
);

-- What each device's agent last reported per library file (inventory section "library").
create table device_library_files (
    device_id    bigint not null references devices(id) on delete cascade,
    file_id      bigint not null references library_files(id) on delete cascade,
    version_id   bigint,                            -- no reference: the version may have been cleaned up since
    path         text,
    state        text not null check (state in ('present', 'waiting', 'downloading', 'failed')),
    error        text,
    sources      text[] not null default '{}',
    checked_at   timestamptz,
    last_used_at timestamptz,
    updated_at   timestamptz not null default now(),
    primary key (device_id, file_id)
);
create index device_library_files_file_idx on device_library_files (file_id, state);

-- The rest of the device's report: the IT folder's state and items in Library the library did not put there.
alter table devices add column library_report jsonb;
alter table devices add column library_reported_at timestamptz;

-- A client's own IT folder; null uses the instance's setting ("it_folder").
alter table clients add column it_folder text;
