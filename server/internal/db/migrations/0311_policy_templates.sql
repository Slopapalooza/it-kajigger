-- Group Policy settings in configurations (docs/api/rmm.md "Policy templates", docs/agent-protocol.md 16.39): the
-- administrative templates administrators imported.

create table policy_templates (
	id bigserial primary key,
	file_name text not null, -- of the .admx file, without a folder
	namespace text not null, -- the template's target namespace, which names its settings
	language text not null default '', -- of the texts, such as en-US; '' when the upload did not say
	-- The files as uploaded, gzip-compressed. The settings are not stored apart from them: every server parses them into
	-- memory, where they are searched, so a category another file defines resolves whenever that file is imported.
	admx bytea not null,
	adml bytea not null,
	size integer not null, -- of both files, uncompressed
	settings integer not null,
	problems jsonb not null default '[]'::jsonb, -- [{policy, reason}]: settings that cannot be used
	imported_by bigint references users(id) on delete set null,
	imported_at timestamptz not null default now()
);

-- Windows loads one file per name and one per namespace; a newer import replaces the row (with a new id, by which the
-- other servers notice the change).
create unique index policy_templates_file_name on policy_templates (lower(file_name));
create unique index policy_templates_namespace on policy_templates (lower(namespace));
