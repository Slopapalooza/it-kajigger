package auth

// Permission is one thing a role can allow. Roles store the keys (migration 0077_access.sql); the route table in
// internal/access decides which permission each API route needs.
type Permission struct {
	Key   string `json:"key"`
	Group string `json:"group"`
	Label string `json:"label"`
	Help  string `json:"help"`
	// Write is true for permissions that change something. A role with none of them is read-only.
	Write bool `json:"write"`
	// AllClients is true for permissions that act on every client at once (policies, scripts). A technician
	// limited to selected clients does not get them, whatever the role says.
	AllClients bool `json:"all_clients,omitempty"`
}

// Admin is the permission of the Administrator role: everything, on every client.
const Admin = "admin"

// Permissions is the catalog, in the order the role editor shows it.
var Permissions = []Permission{
	{Key: "tickets.view", Group: "Service desk", Label: "View tickets", Help: "Tickets, replies, time, and attachments."},
	{Key: "tickets.edit", Group: "Service desk", Label: "Work on tickets", Help: "Create, reply, log time, assign, change status, and merge.", Write: true},
	{Key: "tickets.delete", Group: "Service desk", Label: "Delete tickets", Help: "Remove a ticket with its replies and attachments.", Write: true},
	{Key: "canned_replies.manage", Group: "Service desk", Label: "Manage shared canned replies", Help: "Create, change, and archive the canned replies every technician can insert. Anyone who works on tickets keeps personal ones.", Write: true},

	{Key: "billing.view", Group: "Billing", Label: "View billing", Help: "Invoices, payments, quotes, agreements, unbilled work, and purchases."},
	{Key: "billing.edit", Group: "Billing", Label: "Manage billing", Help: "Create and send invoices and quotes, record payments and refunds, manage agreements and purchases.", Write: true},

	{Key: "clients.edit", Group: "Clients", Label: "Manage clients", Help: "Create, edit, and archive clients, and give contacts access to the client portal. Creating clients needs access to all clients.", Write: true},
	{Key: "clients.export", Group: "Clients", Label: "Export clients", Help: "Make and download an encrypted file with everything stored for a client, for its hand-off to another provider. It holds every password, recovery key, document, and file of the client, also those the role does not show otherwise. Every export and download is in the audit log.", Write: true},

	{Key: "docs.view", Group: "Documentation", Label: "View documentation", Help: "Contacts, vendors, knowledge base, files, domains, certificates, and licenses."},
	{Key: "docs.edit", Group: "Documentation", Label: "Edit documentation", Help: "Change those records.", Write: true},
	{Key: "credentials.view", Group: "Documentation", Label: "See credentials", Help: "The list of stored credentials, without their secrets."},
	{Key: "credentials.reveal", Group: "Documentation", Label: "Reveal secrets", Help: "Show passwords, two-factor codes, notes, and license keys. Every reveal is in the audit log.", Write: true},
	{Key: "credentials.edit", Group: "Documentation", Label: "Edit credentials", Help: "Create, change, and archive stored credentials.", Write: true},

	{Key: "devices.view", Group: "Devices", Label: "View devices", Help: "Devices, alerts, patches, antivirus, software, jobs, backups, and activity."},
	{Key: "devices.manage", Group: "Devices", Label: "Manage devices", Help: "Device settings, approval, maintenance mode, alerts, patch approvals, enrollment, and agent updates.", Write: true},
	{Key: "devices.run", Group: "Devices", Label: "Run on devices", Help: "Run scripts and device actions: reboot, scans, software installs.", Write: true},
	{Key: "devices.isolate", Group: "Devices", Label: "Isolate devices", Help: "Lock a device down to IT-Kajigger and its allow list, and release it.", Write: true},
	{Key: "remote.control", Group: "Devices", Label: "Remote control", Help: "Start ITKJ Remote sessions to see and control a device's screen.", Write: true},
	{Key: "remote.guest", Group: "Devices", Label: "Invite guests to remote control", Help: "Make links that let someone outside the company see or control one device through ITKJ Remote until the link expires. Every link and every session is in the audit log.", Write: true},
	{Key: "remote.support", Group: "Devices", Label: "Give remote support with a code", Help: "Make support codes that let someone run ITKJ Remote Support on a computer IT-Kajigger does not manage, see who is waiting, and connect to them. Every code and every session is in the audit log.", Write: true},
	{Key: "ghost.use", Group: "Devices", Label: "Use Ghost Shell", Help: "Open Ghost Shell workspaces: host tools and the terminal.", Write: true},
	{Key: "desktop_preview.view", Group: "Devices", Label: "See desktop previews", Help: "Pictures of the signed-in user's screen on devices whose policy takes them, and Capture now. Viewing is in the audit log."},
	{Key: "recovery_keys.reveal", Group: "Devices", Label: "Reveal recovery keys", Help: "Show BitLocker recovery keys.", Write: true},
	{Key: "devices.encrypt", Group: "Devices", Label: "Turn on BitLocker", Help: "Turn on BitLocker drive encryption. The recovery key is stored here before encryption starts.", Write: true},
	{Key: "automation.edit", Group: "Devices", Label: "Edit automation", Help: "Scripts, policies, scheduled tasks, patch rules, and custom fields. These apply across clients.", Write: true, AllClients: true},
	{Key: "library.edit", Group: "Devices", Label: "Manage the file library", Help: "Upload files and new versions, choose which clients get them, and delete them. Scripts may run these files as SYSTEM on devices.", Write: true, AllClients: true},

	{Key: "netbox.view", Group: "Infrastructure", Label: "View infrastructure", Help: "Sites, racks, devices, IPAM, and the rest in NetBox."},
	{Key: "netbox.edit", Group: "Infrastructure", Label: "Edit infrastructure", Help: "Create, change, and delete NetBox records.", Write: true},

	{Key: "reports.view", Group: "Reports", Label: "Run reports", Help: "Run and export reports for the clients the technician can see."},

	// Admin access (JIT admin, docs/jit-admin.md D17). Approving and using it stay within the technician's clients.
	{Key: "jit.view", Group: "Admin access", Label: "View admin access", Help: "Requests, leases, rules, the catalog, the blocklist, and the admin access audit trail."},
	{Key: "jit.approve", Group: "Admin access", Label: "Approve admin access", Help: "Approve, deny, renew, and revoke administrator access on devices.", Write: true},
	{Key: "jit.technician", Group: "Admin access", Label: "Use Technician Mode and QR sign-in", Help: "Start Technician Mode on a device and approve temporary technician sign-ins.", Write: true},
	{Key: "jit.policy", Group: "Admin access", Label: "Author admin access rules", Help: "Draft and simulate rules and manage the task and application catalog.", Write: true},
	{Key: "jit.publish", Group: "Admin access", Label: "Publish admin access rules", Help: "Review and publish rules. Automatic approval for a whole client or every client needs a second person.", Write: true},
	{Key: "jit.security", Group: "Admin access", Label: "Manage admin access security", Help: "Blocklist, exceptions, guardrails, emergency controls, and accepting a changed device key.", Write: true},

	{Key: Admin, Group: "Administration", Label: "Administrator", Help: "Everything, including technicians, roles, settings, and integrations, on every client.", Write: true, AllClients: true},
}

var permByKey = func() map[string]Permission {
	m := make(map[string]Permission, len(Permissions))
	for _, p := range Permissions {
		m[p.Key] = p
	}
	return m
}()

// KnownPermission reports whether key is in the catalog.
func KnownPermission(key string) bool { _, ok := permByKey[key]; return ok }

// Level is the coarse access level shown in the UI and used by the read-only guard: admin, technician (has at
// least one write permission), or readonly.
func Level(perms map[string]bool) string {
	if perms[Admin] {
		return "admin"
	}
	for k := range perms {
		if permByKey[k].Write {
			return "technician"
		}
	}
	return "readonly"
}

// PermissionNeedsAllClients reports whether a permission only applies to technicians with every client.
func PermissionNeedsAllClients(key string) bool { return permByKey[key].AllClients }
