-- Ticket attachments get a visibility. An internal attachment stays with the technicians: the client portal neither
-- lists nor serves it. Files attached with an internal note, and files that came with an email stored as an internal
-- note, are internal; files a client sends (portal, email, tray app) and files attached with a public reply are not.
alter table files add column internal boolean not null default false;

-- Existing attachments were never linked to the reply they came with, and the portal showed all of them. The safer
-- reading wins where the history cannot tell:
--
-- 1. A file a technician uploaded is internal unless that technician's next reply on the ticket, posted within 10
--    minutes of the upload, was a public reply. (The reply box uploads its files first and then posts the reply, so a
--    file sent with a public reply is followed by that reply within seconds.) Files attached on their own, or with an
--    internal note, become internal.
-- 2. A file with no uploading technician came from a client (portal, email, tray app) and stays visible, unless it
--    arrived with an email from a technician's address, which is stored as an internal note.
--
-- Technicians see every attachment as before and can change a file's visibility on the ticket.
update files f set internal = true
where f.entity_type = 'ticket' and f.uploaded_by is not null
  and coalesce((select r.kind from ticket_replies r
        where r.ticket_id = f.entity_id and r.author_user_id = f.uploaded_by and r.kind in ('public', 'internal')
          and r.created_at >= f.created_at and r.created_at < f.created_at + interval '10 minutes'
        order by r.created_at, r.id limit 1), 'internal') <> 'public';

update files f set internal = true
where f.entity_type = 'ticket' and f.uploaded_by is null and not f.internal
  and exists (select 1 from ticket_replies r
        where r.ticket_id = f.entity_id and r.kind = 'internal' and r.via = 'email' and r.author_user_id is not null
          and r.created_at <= f.created_at and r.created_at > f.created_at - interval '2 minutes');
