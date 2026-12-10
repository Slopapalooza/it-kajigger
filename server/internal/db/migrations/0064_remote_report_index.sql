-- The lookups a report from the ITKJ Remote module makes: sessions by the module ID they were armed with, and
-- devices by the module ID their agent reported (the same expression as remoteModuleMatch in
-- server/internal/rmm/remote_public.go, so the planner can use it).
create index if not exists remote_sessions_module_idx on remote_sessions (module_id) where module_id is not null;
create index if not exists devices_remote_module_idx on devices ((regexp_replace(coalesce(remote ->> 'id', ''), '\D', '', 'g')))
    where remote ? 'id';
