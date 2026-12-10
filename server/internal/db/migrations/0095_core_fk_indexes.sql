-- Code review pass 3 (foundations): indexes for foreign keys whose ON DELETE action had to scan a whole table.
-- Deleting an alert (the retention purge does it in batches, and deleting a device cascades its alerts) cleared
-- tickets.alert_id with a sequential scan of tickets per row; deleting a ticket did the same on alerts and, through
-- its replies, on both email tables. Partial indexes: most rows have no link, and the FK actions look up non-null ids.
create index if not exists tickets_alert_idx on tickets (alert_id) where alert_id is not null;
create index if not exists alerts_ticket_idx on alerts (ticket_id) where ticket_id is not null;
create index if not exists email_outbox_reply_idx on email_outbox (reply_id) where reply_id is not null;
create index if not exists email_inbound_reply_idx on email_inbound (reply_id) where reply_id is not null;
create index if not exists tickets_mailbox_idx on tickets (mailbox_id) where mailbox_id is not null;

-- Deleting a device cascades to its Ghost Shell workspaces and operations; the existing workspace indexes are
-- partial (open ones only), which the cascade cannot use.
create index if not exists ghost_operations_device_idx on ghost_operations (device_id);
create index if not exists ghost_workspaces_device_idx on ghost_workspaces (device_id);
