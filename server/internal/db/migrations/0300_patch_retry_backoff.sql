-- Failed updates keep trying without a technician approving them again (patch_failures.go): when the last install
-- failed, and the earliest time a scheduled install run tries it again (null: the next install window). Updates
-- already failed count as failed at their last change and try again at their next install window, including those
-- that had stopped after 3 failures in a row.
alter table device_patches add column last_failed_at timestamptz, add column retry_after timestamptz;
update device_patches set last_failed_at = updated_at where status = 'failed';
