-- Since when a device has lacked an update, for the compliance check. Usually the day it was first listed (detected_at).
-- Windows Update lists only the newest monthly update, under a new id each month: one that replaces an update the
-- device never installed takes over its date (passOnMissingSince in internal/rmm/patches.go).
alter table device_patches add column missing_since timestamptz not null default now();
update device_patches set missing_since = detected_at;
