-- Microsoft 365 ticket mailboxes can sign in with a certificate instead of a client secret. IT-Kajigger makes the key
-- pair; the certificate (public) is uploaded to the app registration and the private key stays sealed here. A new
-- certificate waits in graph_next_* until a test with it succeeds, so a renewal never stops mail.
alter table mailboxes
    add column graph_auth text not null default 'secret' check (graph_auth in ('secret', 'certificate')),
    add column graph_cert text,
    add column graph_key_enc bytea,
    add column graph_next_cert text,
    add column graph_next_key_enc bytea;
