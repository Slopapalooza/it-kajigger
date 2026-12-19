-- A portal contact's sign-in links go to the contact's email address. When the address changes, the portal sessions,
-- unused sign-in links, and portal password that belonged to the old address end, so whoever had the old mailbox
-- (or set the new address) cannot keep using the account.
create or replace function contacts_portal_email_changed() returns trigger language plpgsql as $$
begin
    if lower(coalesce(new.email::text, '')) <> lower(coalesce(old.email::text, '')) then
        new.portal_password_hash := null;
        delete from portal_sessions where contact_id = new.id;
        delete from portal_tokens where contact_id = new.id and used_at is null;
    end if;
    return new;
end $$;

create trigger contacts_portal_email_changed before update of email on contacts
    for each row execute function contacts_portal_email_changed();
