-- Clearing a failed Chocolatey install, uninstall, or replace from a device's Software list (software_failures.go):
-- the job stays in the job history, but the Software tab and Software inventory stop listing it as a failure.
alter table jobs add column failure_cleared_at timestamptz;
alter table jobs add column failure_cleared_by bigint references users(id) on delete set null;
