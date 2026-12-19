-- Certificate checks connect only to public addresses unless an administrator allows internal ones (setting
-- "certificates", internal_hosts; review A2-13). An install that already documents certificates on hosts that are
-- plainly internal (a private or shared address, a name without a dot, or a name under a local-only suffix) keeps
-- reading them.
insert into settings(key, value, updated_at)
select 'certificates', '{"internal_hosts": true}'::jsonb, now()
where exists (
    select 1 from certificates
    where coalesce(domain, '') <> '' and (
        domain ~ '^(10|127)\.'
        or domain ~ '^192\.168\.'
        or domain ~ '^172\.(1[6-9]|2[0-9]|3[01])\.'
        or domain ~ '^100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.'
        or domain ~* '^f[cd][0-9a-f]{0,2}:'
        or position('.' in domain) = 0
        or domain ~* '\.(local|lan|internal|intranet|corp|home|localdomain|home\.arpa)$'
    )
)
on conflict (key) do nothing;
