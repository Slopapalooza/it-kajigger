-- Turning BitLocker on from the console (job kind bitlocker_enable, permission devices.encrypt).

-- The built-in Technician role gets the new permission; custom roles keep what an administrator gave them.
update roles set permissions = array_append(permissions, 'devices.encrypt')
where builtin = 'technician' and not ('devices.encrypt' = any(permissions));

-- At most one bitlocker_enable job per device at a time: two would each add and store a recovery key.
create unique index jobs_one_bitlocker_enable on jobs (device_id)
    where kind = 'bitlocker_enable' and status in ('queued', 'sent', 'running');
