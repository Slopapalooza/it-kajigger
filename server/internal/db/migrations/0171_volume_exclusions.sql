-- Volumes a technician took out of monitoring on one device, such as a USB backup disk or a full archive volume:
-- disk space conditions skip them, and taking one out resolves its open alerts. The volume is the mount point the
-- agent reports in its heartbeat ("C:", "E:", "D:\Mounts\Archive", "/srv/backup"), matched without regard to case.
-- The mount point outlives a reformat or a swapped disk, so a rotating set of backup disks on one drive letter
-- needs one entry.
create table device_volume_exclusions (
    device_id   bigint not null references devices(id) on delete cascade,
    volume      text not null,
    label       text,                                         -- the volume's label when it was taken out, for display
    reason      text not null,
    excluded_by bigint references users(id) on delete set null, -- who last took it out (or changed the reason)
    excluded_at timestamptz not null default now()
);
create unique index device_volume_exclusions_uq on device_volume_exclusions (device_id, lower(volume));
