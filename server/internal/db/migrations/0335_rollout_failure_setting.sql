-- Whether failures pause an agent rollout, and after how many devices, is a setting (agent_updates: pause_on_failures,
-- max_failures). A rollout has a number of its own only when someone chose one; null follows the setting. Until now
-- every rollout stored a number, 2 unless changed, which is also the setting's default: those follow the setting, so
-- nothing changes until someone changes it.
alter table agent_rollouts alter column max_failures drop not null, alter column max_failures drop default;
update agent_rollouts set max_failures = null where max_failures = 2;

-- A device that could not download the build does not count toward the pause: nothing was installed on it. This is when
-- an attempt last failed in any other way, null when it never did; it outlives later tries, so a device that rolled
-- back still counts when its next download fails. For attempts that failed before, the reason tells which it was
-- (downloadFailures in agentupdate.go has the same texts).
alter table agent_update_attempts add column install_failed_at timestamptz;
update agent_update_attempts set install_failed_at = coalesce(finished_at, offered_at)
    where status = 'rolled_back' or (status = 'failed' and (started_at is not null or coalesce(reason, '') !~
        '^(the tray helper could not be downloaded: )?(the download could not be started|the download was interrupted|the download returned )'));
