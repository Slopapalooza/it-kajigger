-- Canned replies: reusable text for ticket replies and internal notes. A shared reply (user_id null) is offered to
-- every technician and managed by those with canned_replies.manage; a personal one belongs to one technician. A
-- client scope limits where a reply is offered (null = every client). Placeholders such as {{ticket.number}} are
-- filled when a technician inserts the reply (server/internal/psa/canned_replies.go).

create table canned_replies (
    id           bigint generated always as identity primary key,
    name         text not null check (length(name) between 1 and 200),
    body         text not null,
    category     text,
    client_id    bigint references clients(id) on delete cascade,
    user_id      bigint references users(id) on delete cascade,
    created_by   bigint references users(id) on delete set null,
    use_count    integer not null default 0,
    last_used_at timestamptz,
    archived_at  timestamptz,
    created_at   timestamptz not null default now(),
    updated_at   timestamptz not null default now()
);
create index canned_replies_client_idx on canned_replies (client_id);
create index canned_replies_user_idx on canned_replies (user_id);

-- The built-in Technician role works on tickets, so it may also maintain the team's shared replies.
update roles set permissions = array_append(permissions, 'canned_replies.manage'), updated_at = now()
 where builtin = 'technician' and 'tickets.edit' = any(permissions) and not 'canned_replies.manage' = any(permissions);
