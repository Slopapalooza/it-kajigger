-- SNMP trap relay: a backup monitor can receive its traps through an agent on the client's network instead of the
-- server's own receiver. The agent listens on the monitor's UDP port and forwards each trap over its connection
-- (docs/agent-protocol.md section 12).

alter table backup_monitors
    add column snmp_relay_device_id bigint references devices(id) on delete set null,
    add column snmp_relay_port      int not null default 162 check (snmp_relay_port between 1 and 65535);

create index backup_monitors_relay_idx on backup_monitors (snmp_relay_device_id) where snmp_relay_device_id is not null;

-- One row per device that relays (or was asked to): what it was told, what it reports, and what it forwarded.
create table snmp_relays (
    device_id           bigint primary key references devices(id) on delete cascade,
    desired             jsonb not null default '{}',  -- {ports, allow} as last sent
    sent_at             timestamptz,
    unsupported_version text,                         -- the agent's version when it connected without the capability
    state               jsonb,                        -- the agent's last snmp_relay_state frame
    state_at            timestamptz,
    traps               bigint not null default 0,    -- traps forwarded to the server
    last_trap_at        timestamptz,
    last_trap_from      text not null default ''
);
