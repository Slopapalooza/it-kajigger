-- JIT admin module: every complete build (all three programs of one version) ever published per platform. Deleting
-- a build from agent_releases does not remove it here, so the server knows when the newest build it still offers is
-- a step back and tells agents they may downgrade to it (docs/agent-protocol.md section 14.1).
create table if not exists jit_release_history (
    os           text not null,
    arch         text not null,
    version      text not null,
    published_at timestamptz not null default now(),
    primary key (os, arch, version)
);

insert into jit_release_history(os, arch, version)
select os, arch, version from agent_releases
where component in ('jit_broker', 'jit_ui', 'jit_credprov')
group by os, arch, version
having count(distinct component) = 3
on conflict do nothing;
