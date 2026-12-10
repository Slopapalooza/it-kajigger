-- Ticket email: mailboxes that turn incoming mail into tickets and replies, a queue of outgoing ticket email, and a
-- log of what each incoming message became. Notification choices are the "ticket_email" setting.

create table mailboxes (
    id               bigint generated always as identity primary key,
    name             text not null,
    kind             text not null check (kind in ('imap', 'graph')),
    -- The address people write to. Ticket email for tickets from this mailbox uses it as Reply-To.
    address          citext not null,
    -- IMAP
    imap_host        text,
    imap_port        integer,
    imap_security    text not null default 'tls' check (imap_security in ('tls', 'starttls', 'none')),
    imap_username    text,
    imap_password_enc bytea,
    imap_folder      text not null default 'INBOX',
    -- Microsoft 365 (Graph, application permissions)
    graph_tenant_id  text,
    graph_client_id  text,
    graph_secret_enc bytea,
    -- Send ticket email for this mailbox's tickets through Graph (Mail.Send) instead of SMTP.
    send_via_graph   boolean not null default false,
    -- Defaults for new tickets from this mailbox.
    default_client_id bigint references clients(id) on delete set null,
    default_priority text not null default 'medium' check (default_priority in ('low', 'medium', 'high', 'critical')),
    default_category text,
    enabled          boolean not null default true,
    last_checked_at  timestamptz,
    last_error       text,
    created_at       timestamptz not null default now(),
    updated_at       timestamptz not null default now()
);
create unique index mailboxes_address_uq on mailboxes (address);

alter table tickets add column mailbox_id bigint references mailboxes(id) on delete set null;
-- How a reply arrived: web (the technician UI), email, portal, or api.
alter table ticket_replies add column via text not null default 'web' check (via in ('web', 'email', 'portal', 'api'));

create table email_outbox (
    id              bigint generated always as identity primary key,
    ticket_id       bigint references tickets(id) on delete cascade,
    reply_id        bigint references ticket_replies(id) on delete set null,
    kind            text not null,     -- requester_created, requester_reply, requester_resolved, tech_assigned, tech_client_reply, tech_new_ticket, ...
    to_addrs        text[] not null,
    cc_addrs        text[] not null default '{}',
    reply_to        text,
    subject         text not null,
    body            text not null,
    message_id      text not null unique,
    in_reply_to     text,
    refs            text[] not null default '{}',
    mailbox_id      bigint references mailboxes(id) on delete set null,
    status          text not null default 'queued' check (status in ('queued', 'sent', 'failed')),
    attempts        integer not null default 0,
    last_error      text,
    next_attempt_at timestamptz not null default now(),
    created_at      timestamptz not null default now(),
    sent_at         timestamptz
);
create index email_outbox_queue_idx on email_outbox (next_attempt_at) where status = 'queued';
create index email_outbox_ticket_idx on email_outbox (ticket_id, created_at);

create table email_inbound (
    id          bigint generated always as identity primary key,
    mailbox_id  bigint references mailboxes(id) on delete set null,
    message_id  text,
    from_addr   text,
    subject     text,
    -- reply, new_ticket, ignored (auto-reply, bounce, our own mail), error
    outcome     text not null,
    note        text,
    ticket_id   bigint references tickets(id) on delete set null,
    reply_id    bigint references ticket_replies(id) on delete set null,
    created_at  timestamptz not null default now()
);
create unique index email_inbound_msgid_uq on email_inbound (mailbox_id, message_id) where message_id is not null and outcome <> 'error';
create index email_inbound_ticket_idx on email_inbound (ticket_id);
create index email_inbound_created_idx on email_inbound (created_at desc);
