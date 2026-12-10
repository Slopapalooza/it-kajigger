-- JIT design v2 (WS1, review B1): the capability report a held key registered with.
--
-- Like pending_proto (0166): a different key for a registered device is held until a technician accepts it, and the
-- record's capability report was the old installation's. Accepting the key adopts the report the new key registered
-- with, so routes are never certified, and a lab certification build never passes for a release build, on the old
-- installation's word. Each register of the held key refreshes it (stored canonical, as capabilities is). A key held
-- before this column existed, and not registered since, has none: accepting it stores a report that certifies nothing
-- until the accepted key registers again (at the broker's next start), which fails closed.

alter table jit_brokers add column if not exists pending_capabilities jsonb;
