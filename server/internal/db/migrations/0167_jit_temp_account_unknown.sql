-- JIT design v2 (WS1, review W1T3a-L1): a temporary account's state may be unknown.
--
-- The broker reports an account as unknown when it cannot vouch for it: a closure that could not confirm the account
-- was disabled, or a lease whose account has no SID yet. The server keeps that state as sent and turns any value
-- outside the list into it (C16), and an unverified closure with it raises a critical alert. The temporary accounts
-- table still refused it, so the device's account list kept showing the last state that could be written.

alter table jit_temp_accounts drop constraint if exists jit_temp_accounts_state_check;
alter table jit_temp_accounts add constraint jit_temp_accounts_state_check
    check (state in ('created', 'enabled', 'disabled', 'deleted', 'delete_failed', 'unknown'));
