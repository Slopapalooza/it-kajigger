-- When a device last reported its antivirus, and by when its next report is due (rmm/av_report.go). Past that time the
-- stored report no longer says how the device is protected. The due time follows the device's inventory interval; it is
-- set with every report, and on the first heartbeat of a device that has not reported yet.
--
-- Reports stored before this count from the upgrade, with the due time of the default interval (60 minutes), so nothing
-- is overdue while the devices connect again and report.
alter table devices add column av_reported_at timestamptz, add column av_report_due_at timestamptz;
update devices set av_reported_at = now(), av_report_due_at = now() + interval '4 hours' where av <> '{}';

-- The antivirus product besides Microsoft Defender that the device's last software list has (null: none), and when that
-- list arrived. It stands in where the antivirus report cannot name the product: agents up to 0.1.43 send no report while
-- Defender is off, and Windows Server does not list antivirus products. Filled by the next software list.
alter table devices add column av_installed text, add column av_installed_at timestamptz;
