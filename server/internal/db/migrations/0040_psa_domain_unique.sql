-- A client cannot track the same domain twice (archived rows do not count).
create unique index domains_client_name_uq on domains (client_id, lower(name)) where archived_at is null;
