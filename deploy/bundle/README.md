# Bundled builds

The release workflow (`.github/workflows/release.yml`) fills this folder before it builds the server image: the agent,
the tray, the four programs of the admin access module, the ITKJ Remote module and viewer, and ITKJ Remote Support,
all for Windows x64, with `bundle.json` listing each file's component, version, size, and SHA-256. The image carries
them in `/app/bundle`.

When the server starts, it registers every bundled build it has not registered before, through the same checks and
code signing as an upload (`server/internal/rmm/bundle.go`). Registering never starts a rollout.

A server built from source has only this file here, so it bundles nothing.
