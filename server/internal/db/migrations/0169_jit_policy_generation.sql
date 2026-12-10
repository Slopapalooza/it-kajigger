-- JIT design v2 (WS1, Tier 3d-4): the generation of a device's policy configuration.
--
-- policy_dirty alone lost updates: a bundle pass loads the configuration, builds, and then cleared the flag, so a
-- change that marked the bundle dirty after the pass had loaded the configuration was cleared with a bundle built from
-- the configuration before the change, and the server counted that bundle as current until the next change, connect,
-- or re-sign (up to 8 hours). Every change now also bumps policy_gen. A pass records the generation it read before
-- loading the configuration (policy_gen_built) and clears policy_dirty only where policy_gen still equals it, in the
-- same statement; it never overwrites a bundle built from a newer generation. A bundle counts as current only when it
-- is not dirty and was built from the current generation (policy_gen_built = policy_gen).
--
-- Existing rows start with both at 0: the bundle each holds stays as current as policy_dirty says it is.

alter table jit_brokers add column if not exists policy_gen bigint not null default 0;
alter table jit_brokers add column if not exists policy_gen_built bigint not null default 0;
