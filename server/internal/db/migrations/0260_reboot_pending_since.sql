-- When a device first reported that a restart is pending (review D1-08). The "Restart pending for N hours" condition
-- counts from here, so a server restart no longer starts the count over. Devices already waiting count from now.
alter table devices add column if not exists reboot_pending_since timestamptz;
update devices set reboot_pending_since = now() where reboot_pending and reboot_pending_since is null;
