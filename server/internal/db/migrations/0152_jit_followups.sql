-- JIT admin follow-ups (docs/api/jit.md): where a request came from on the endpoint, and when a lease closed.

alter table jit_requests add column if not exists source text
    check (source is null or source in ('context_menu', 'session_ui', 'techmode_palette', 'portal', 'catalog', 'credential_provider'));

alter table jit_leases add column if not exists closed_at timestamptz;
update jit_leases set closed_at = updated_at where state = 'closed' and closed_at is null;
