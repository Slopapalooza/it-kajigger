-- For the antivirus answer of a device that was away (internal/antivirus, LastOnlineSQL). Both are noted when the device
-- connects, if its antivirus report still counted at the last contact before that: when that contact was, and when the
-- device came back. The answer stays the one from that contact until the device has been connected long enough to report.
-- Later connections move av_back_at by the time the device was away in between, so only connected time counts.
alter table devices add column av_counted_at timestamptz, add column av_back_at timestamptz;
