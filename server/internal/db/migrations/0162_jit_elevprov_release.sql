-- JIT admin module contract 2 (docs/agent-protocol.md section 14.5): the elevation provider is a fourth program,
-- published as release component jit_elevprov. From module version 0.1.26 a build is complete only with all four.
alter table agent_releases drop constraint if exists agent_releases_component_check;
alter table agent_releases add constraint agent_releases_component_check
    check (component in ('agent', 'tray', 'remote', 'viewer', 'jit_broker', 'jit_ui', 'jit_credprov', 'jit_elevprov'));

-- jit_release_history records versions, not programs, so it takes four-program builds as it is: recordJitRelease
-- decides per version how many programs make a build complete (four from 0.1.26, three before).
