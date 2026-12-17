-- When a pending update approves itself: the end of the deferral its policy or an Auto approve rule sets (patches.go,
-- decidePatchAt). Null for an update that waits for a technician, and for every update that is not pending. The
-- workers approve an update once this passes (approveWaitingPatches), so the date the Patching pages show holds even
-- when the device's next scan is hours away. Updates already waiting get their date at the device's next scan.
alter table device_patches add column if not exists auto_approve_at timestamptz;
create index if not exists device_patches_waiting on device_patches (auto_approve_at) where status = 'pending' and auto_approve_at is not null;
