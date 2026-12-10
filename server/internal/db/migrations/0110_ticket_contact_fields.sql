-- Custom fields on tickets and contacts, and required fields (tickets and contacts only).

-- Drop the check constraints of 0084 that list the entities and owners, whatever PostgreSQL named them.
do $$
declare c record;
begin
    for c in select conname, conrelid::regclass::text as tbl from pg_constraint
        where contype = 'c' and (
            (conrelid = 'custom_fields'::regclass and pg_get_constraintdef(oid) like '%entity%') or
            (conrelid = 'custom_field_values'::regclass and pg_get_constraintdef(oid) like '%device_id%client_id%'))
    loop
        execute format('alter table %I drop constraint %I', c.tbl, c.conname);
    end loop;
end $$;

alter table custom_fields
    add constraint custom_fields_entity_check check (entity in ('device', 'client', 'ticket', 'contact')),
    -- A required field needs a value when a technician creates the record, and can't be cleared.
    add column required boolean not null default false,
    add constraint custom_fields_required_check check (not required or (entity in ('ticket', 'contact') and technicians = 'edit')),
    -- Tickets and contacts have no scripts.
    add constraint custom_fields_scripts_entity_check check (scripts = 'none' or entity in ('device', 'client'));

alter table custom_field_values
    add column ticket_id  bigint references tickets(id) on delete cascade,
    add column contact_id bigint references contacts(id) on delete cascade,
    add constraint custom_field_values_owner_check check (num_nonnulls(device_id, client_id, ticket_id, contact_id) = 1);

create unique index custom_field_values_ticket on custom_field_values(field_id, ticket_id) where ticket_id is not null;
create unique index custom_field_values_contact on custom_field_values(field_id, contact_id) where contact_id is not null;
create index custom_field_values_ticket_id on custom_field_values(ticket_id) where ticket_id is not null;
create index custom_field_values_contact_id on custom_field_values(contact_id) where contact_id is not null;
