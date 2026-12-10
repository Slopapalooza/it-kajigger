-- Technician access control: roles are named permission sets (replacing the fixed users.role), each technician
-- works with all clients or only selected ones, and technicians can sign in through single sign-on (OpenID Connect).
-- The permission keys are defined in server/internal/auth/perms.go.

create table roles (
    id          bigint generated always as identity primary key,
    name        text not null,
    description text,
    permissions text[] not null default '{}',
    -- The three roles every installation has. The Administrator role always has every permission; the other two
    -- can be edited but not deleted.
    builtin     text unique check (builtin in ('admin', 'technician', 'readonly')),
    created_at  timestamptz not null default now(),
    updated_at  timestamptz not null default now()
);
create unique index roles_name_uq on roles (lower(name));

insert into roles (name, description, permissions, builtin) values
    ('Administrator', 'Everything, including technicians, roles, settings, and integrations.', '{admin}', 'admin'),
    ('Technician', 'Works with clients, tickets, documentation, billing, and devices. Cannot change administration settings or delete tickets.',
     '{tickets.view,tickets.edit,billing.view,billing.edit,clients.edit,docs.view,docs.edit,credentials.view,credentials.reveal,credentials.edit,devices.view,devices.manage,devices.run,devices.isolate,remote.control,ghost.use,recovery_keys.reveal,automation.edit,netbox.view,netbox.edit,reports.view}',
     'technician'),
    ('Read-only', 'Sees what a technician sees but cannot change anything, reveal secrets, or run anything on devices.',
     '{tickets.view,billing.view,docs.view,credentials.view,devices.view,netbox.view,reports.view}', 'readonly');

alter table users add column role_id bigint references roles(id) on delete restrict;
update users u set role_id = r.id from roles r where r.builtin = u.role;
alter table users alter column role_id set not null;
alter table users drop column role;
create index users_role_idx on users (role_id);

-- 'selected' limits a technician to the clients in user_clients. Administrators always have every client.
alter table users add column client_access text not null default 'all' check (client_access in ('all', 'selected'));
create table user_clients (
    user_id   bigint not null references users(id) on delete cascade,
    client_id bigint not null references clients(id) on delete cascade,
    primary key (user_id, client_id)
);
create index user_clients_client_idx on user_clients (client_id);

-- Single sign-on. A technician created by sign-on has no password; one with both can use either unless the
-- sign-on settings turn password sign-in off.
alter table users alter column password_hash drop not null;
alter table users add column sso_issuer text, add column sso_subject text;
create unique index users_sso_uq on users (sso_issuer, sso_subject) where sso_subject is not null;
