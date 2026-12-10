-- JIT design v2 (WS1): the contract a held key registered with (D31, contract 1 removed from the server).
--
-- A different key for a registered device is held until a technician accepts it. The record's proto was the old
-- installation's; when the new key is accepted, the record takes the proto the new key registered with, so a bundle is
-- never sent, or withheld, on the old installation's word. Each register of the held key refreshes it, so it is the
-- contract the installation registered with last. A key held before this column existed, and not registered since, has
-- none: accepting it leaves the broker needing an update until the accepted key registers again (at the broker's next
-- start), which fails closed.

alter table jit_brokers add column if not exists pending_proto int;
