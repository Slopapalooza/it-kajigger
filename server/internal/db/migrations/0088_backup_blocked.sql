-- A backup monitor whose results cannot arrive (its SNMP relay cannot listen, cannot open its firewall, is too old,
-- or has been offline) is "blocked": shown as a problem and alerted like a missed backup.

alter table backup_monitors drop constraint if exists backup_monitors_health_check;
alter table backup_monitors add constraint backup_monitors_health_check
    check (health in ('pending', 'ok', 'warning', 'failed', 'missed', 'running', 'paused', 'blocked'));
