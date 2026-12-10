-- One open Ghost Shell workspace per technician and device (code review 2). Opening a workspace replaces the
-- technician's older one on the device; two opens at the same moment could both succeed. Duplicates such a race left
-- behind are closed first, keeping the newest.
update ghost_workspaces g set state = 'closed', closed_at = now(), close_reason = 'replaced by a new workspace'
where g.closed_at is null and exists (
    select 1 from ghost_workspaces n
    where n.device_id = g.device_id and n.user_id = g.user_id and n.closed_at is null and n.id > g.id);

create unique index ghost_workspaces_one_open on ghost_workspaces (device_id, user_id) where closed_at is null;
