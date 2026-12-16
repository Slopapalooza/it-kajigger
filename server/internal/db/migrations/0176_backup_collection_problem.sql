-- What the agent's last collection for a backup monitor said when it stored no result (rmm/backup_ingest.go,
-- afterBackupCollection): the report script could not read the product's history, found nothing, or failed. Empty
-- once a collection stores a result.
alter table backup_monitors add column if not exists agent_problem text not null default '';
