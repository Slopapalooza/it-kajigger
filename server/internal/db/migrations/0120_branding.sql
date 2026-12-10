-- Company branding and editable email templates.

-- Uploaded brand images. The logo is validated and re-encoded on upload (PNG or JPEG only; the browser converts SVG
-- to PNG first), so what is stored here is always a plain raster image.
create table brand_assets (
    name       text primary key check (name in ('logo')),
    mime       text not null check (mime in ('image/png', 'image/jpeg')),
    data       bytea not null,
    sha256     text not null,
    width      int not null,
    height     int not null,
    updated_at timestamptz not null default now(),
    updated_by bigint references users(id) on delete set null
);

-- Edited email templates. A template without a row here uses the built-in default (internal/mail/templates.go),
-- so resetting a template deletes its row.
create table email_templates (
    key        text primary key,
    subject    text not null,
    body       text not null,
    updated_at timestamptz not null default now(),
    updated_by bigint references users(id) on delete set null
);
