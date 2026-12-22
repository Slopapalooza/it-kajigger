-- When a device last reported its antivirus, and by when its next report is due (rmm/av_report.go). Past that time the
-- stored report no longer says how the device is protected. The due time follows the device's inventory interval; it is
-- set with every report, and on the first heartbeat of a device that has not reported yet.
--
-- Reports stored before this count from the upgrade, with the due time of the default interval (60 minutes), so nothing
-- is overdue while the devices connect again and report.
alter table devices add column av_reported_at timestamptz, add column av_report_due_at timestamptz;
update devices set av_reported_at = now(), av_report_due_at = now() + interval '4 hours' where av <> '{}';
