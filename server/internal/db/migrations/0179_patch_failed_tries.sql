-- Failed updates try again (patch_failures.go): how many installs of an update failed in a row. A failed update goes
-- into the scheduled install runs again until this reaches maxFailedTries; a decision, an install, or a newer version
-- starts it over. Updates already failed count as one try, so they retry at their next install window.
alter table device_patches add column failed_tries int not null default 0;
update device_patches set failed_tries = 1 where status = 'failed';
