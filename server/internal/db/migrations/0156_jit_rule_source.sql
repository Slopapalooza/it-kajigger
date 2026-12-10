-- Where a rule came from: the request a draft was made from (POST /jit/requests/{id}/rule-draft). Kept across
-- revisions; never set by clients.
alter table jit_rules add column if not exists source_request_id bigint references jit_requests(id) on delete set null;
