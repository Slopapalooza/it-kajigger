-- Certificates the server creates for itself (Administration > HTTPS > Create a self-signed certificate).
alter table tls_certificates drop constraint tls_certificates_source_check;
alter table tls_certificates add constraint tls_certificates_source_check check (source in ('acme', 'upload', 'self_signed'));
