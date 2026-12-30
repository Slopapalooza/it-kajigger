// Package rmm implements remote monitoring and management: the agent gateway, devices, policies, scripts,
// jobs, patching, antivirus, alerts, and the scheduler. The agent contract is docs/agent-protocol.md.
package rmm

import (
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/fields"
	"kajigger/internal/httpx"
)

type module struct {
	a          *app.App
	started    time.Time // when this process started; offline time is not counted from before it
	hub        *hub
	claims     claimConns // agents that wait for a technician to confirm their computer (enroll_claims.go)
	policies   *policyCache
	remote     remoteState
	transfers  remoteTransfers // file transfer requests waiting for the agent (remote_transfer.go)
	signing    signingState
	reportAuth remoteReportAuthState
	ghost      *ghostState
	unsent     unsentJobs // jobs that have to go back in the queue (jobs.go)
	// guestLimits are the guest API's rate limits (remote_guest_public.go).
	guestLimits guestLimiter
	// supportLimits are remote support's limits on wrong codes (remote_support_public.go).
	supportLimits supportLimiter
	// sealer signs ITKJ Remote Support again when the support address changes (remote_support_seal.go).
	sealer supportSealer
	// bitlocker is what the sweep of bitlocker parts remembers between passes (configurations_bitlocker.go).
	bitlocker bitlockerSweep
	// bundling is true while the builds that came with the server are registered (bundle.go): no agent update is offered.
	bundling atomic.Bool
}

var (
	instance *module
	once     sync.Once
)

// get returns the one module instance shared by the technician API, the agent API, and the workers.
func get(a *app.App) *module {
	once.Do(func() {
		instance = &module{a: a, started: time.Now(), hub: newHub(), policies: &policyCache{m: map[int64]cachedPolicy{}}, ghost: newGhostState()}
	})
	return instance
}

// Mount registers technician-facing RMM routes.
func Mount(pub, priv chi.Router, a *app.App) {
	m := get(a)
	// Secret script variable values stored before they were sealed are sealed once at startup (on every server,
	// whether or not it runs the workers). Route-table tests mount without a database.
	if a.DB != nil {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()
			m.sealStoredScriptSecrets(ctx)
		}()
		go m.loadPolicyTemplates()
	}
	admin := priv.With(auth.RequireAdmin)
	h := httpx.H

	admin.Delete("/rmm/recovery-keys/{id}", h(m.deleteRecoveryKey))
	admin.Delete("/rmm/devices/{id}/admin-passwords/{pid}", h(m.deleteAdminPassword))
	admin.Delete("/rmm/admin-passwords/{pid}", h(m.deleteAdminPassword))
	m.mountRestoreRoutes(admin)
	admin.Put("/rmm/compliance/settings", h(m.putComplianceSettings))
	admin.Put("/rmm/choco/business", h(m.putChocoBusiness))
	admin.Put("/rmm/choco/business/license", h(m.putChocoLicense))
	admin.Delete("/rmm/choco/business/license", h(m.deleteChocoLicense))
	admin.Route("/rmm/choco/catalog", func(c chi.Router) {
		c.Post("/bulk", h(m.chocoCatalogBulk))
		chocoCatalog.Mount(c, a)
	})
	priv.Route("/rmm", func(r chi.Router) {
		// Devices
		r.Get("/devices", h(m.listDevices))
		r.Post("/devices/bulk", h(m.bulkDevices))
		r.Get("/devices/{id}", h(m.getDevice))
		r.Patch("/devices/{id}", h(m.updateDevice))
		r.Delete("/devices/{id}", h(m.deleteDevice))
		for _, verb := range []string{"approve", "reject", "isolate", "release", "maintenance", "actions", "netbox-sync"} {
			r.Post("/devices/{id}/"+verb, h(m.deviceVerb(verb)))
		}
		r.Delete("/devices/{id}/maintenance", h(m.deviceVerb("maintenance")))
		for _, decision := range []string{"accept", "reject", "separate"} {
			r.Post("/devices/{id}/claims/{cid}/"+decision, h(m.decideClaim(decision)))
		}
		r.Post("/devices/{id}/run", h(m.runOnDevice))
		r.Get("/devices/{id}/software", h(m.deviceSoftware))
		r.Post("/devices/{id}/software/replace", h(m.replaceSoftware))
		r.Post("/devices/{id}/software/failures/clear", h(m.clearSoftwareFailure))
		r.Get("/devices/{id}/encryption", h(m.deviceEncryption))
		r.Post("/devices/{id}/bitlocker", h(m.enableBitLocker))
		r.Get("/bitlocker/summary", h(m.bitlockerSummary))
		r.Get("/bitlocker/devices", h(m.listBitLockerDevices))
		r.Get("/recovery-keys", h(m.listRecoveryKeys))
		r.Post("/recovery-keys/{id}/reveal", h(m.revealRecoveryKey))
		r.Get("/devices/{id}/metrics", h(m.deviceMetrics))
		r.Get("/devices/{id}/threats", h(m.listThreats))
		r.Get("/devices/{id}/policy", h(m.devicePolicy))
		r.Get("/devices/{id}/volume-exclusions", h(m.listVolumeExclusions))
		r.Post("/devices/{id}/volume-exclusions", h(m.excludeVolume))
		r.Delete("/devices/{id}/volume-exclusions", h(m.includeVolume))
		fields.Owner{Entity: fields.Device, ClientOf: m.deviceClient, Changed: m.fieldsChanged}.Mount(r, a, "/devices/{id}")
		m.mountBackups(r, pub)
		r.Route("/groups", m.mountDeviceGroups)

		// Jobs
		r.Get("/jobs", h(m.listJobs))
		r.Get("/jobs/{id}", h(m.getJob))
		r.Post("/jobs/{id}/cancel", h(m.cancelJob))

		// Automation library
		r.Get("/scripts", h(m.listScripts))
		r.Post("/scripts", h(m.saveScript))
		r.Get("/scripts/{id}", h(m.getScript))
		r.Patch("/scripts/{id}", h(m.saveScript))
		r.Delete("/scripts/{id}", h(m.archiveScript(false)))
		r.Post("/scripts/{id}/restore", h(m.archiveScript(true)))
		r.Get("/scripts/{id}/versions", h(m.scriptVersions))
		r.Route("/tasks", func(t chi.Router) { m.scheduledTasks().Mount(t, a) })

		// File library and IT folder (filelib.go, filelib_agent.go)
		r.Route("/library", m.mountLibrary)
		r.Get("/devices/{id}/library", h(m.deviceLibrary))
		r.Get("/it-folder", h(m.getITFolder))

		// Configurations (configurations.go, configurations_agent.go, configurations_devices.go)
		r.With(m.withPolicyCatalog).Route("/configurations", m.mountConfigurations)
		r.Route("/policy-templates", m.mountPolicyTemplates)
		r.Get("/configuration-templates", h(m.listConfigurationTemplates))
		r.Get("/compliance/summary", h(m.complianceSummary))
		r.Get("/compliance/devices", h(m.complianceDevices))
		r.Get("/compliance/settings", h(m.getComplianceSettings))
		r.Get("/devices/{id}/compliance", h(m.deviceCompliance))
		r.Put("/devices/{id}/compliance/{check}/exception", h(m.putComplianceException))
		r.Delete("/devices/{id}/compliance/{check}/exception", h(m.deleteComplianceException))
		r.Get("/devices/{id}/configurations", h(m.deviceConfigurations))
		m.mountAdminPasswords(r)

		// Policies
		r.Get("/policies", h(m.listPolicies))
		r.Post("/policies", h(m.savePolicy))
		r.Get("/policies/{id}", h(m.getPolicy))
		r.Patch("/policies/{id}", h(m.savePolicy))
		r.Delete("/policies/{id}", h(m.deletePolicy))
		r.Post("/policies/{id}/duplicate", h(m.duplicatePolicy))
		r.Post("/policies/{id}/refresh", h(m.refreshPolicyDevices))
		m.mountFolders(r)

		// Monitoring
		r.Get("/alerts", h(m.listAlerts))
		for _, action := range []string{"ack", "resolve", "ticket"} {
			r.Post("/alerts/{id}/"+action, h(m.alertAction(action)))
		}

		// Patching, antivirus, software
		r.Get("/patches", h(m.listPatches))
		r.Get("/devices/{id}/update-failures", h(m.deviceUpdateFailures))
		r.Post("/devices/{id}/update-repairs", h(m.repairUpdate))
		r.Post("/patches/decide", h(m.decidePatches))
		r.Get("/patch-rules", h(m.listPatchRules))
		r.Post("/patch-rules", h(m.createPatchRule))
		r.Patch("/patch-rules/{id}", h(m.updatePatchRule))
		r.Delete("/patch-rules/{id}", h(m.deletePatchRule))
		r.Get("/antivirus", h(m.listAntivirus))
		r.Get("/asr-rules", h(m.listASRRules))
		r.Get("/threats", h(m.listThreats))
		r.Get("/software", h(m.listSoftwareInventory))
		r.Get("/software/duplicates", h(m.softwareDuplicates))
		r.Get("/software/failures", h(m.listSoftwareFailures))
		r.Get("/software/devices", h(m.softwareDevices))
		r.Get("/software-icons/{hash}", h(m.getSoftwareIcon))
		r.Get("/choco/packages", h(m.chocoPackages))
		r.Get("/choco/search", h(m.chocoSearch))
		r.Get("/choco/business", h(m.getChocoBusiness))

		// Enrollment
		r.Get("/enrollment-tokens", h(m.listTokens))
		r.Post("/enrollment-tokens", h(m.createToken))
		r.Delete("/enrollment-tokens/{id}", h(m.revokeToken))
		r.Get("/device-folders/{id}/install", h(m.folderInstall))
		r.Get("/agent-releases", h(m.listReleases))
		r.Get("/build-bundle", h(m.getBuildBundle))
		m.mountUpdates(r, admin)

		// Remote access (ITKJ Remote)
		r.Get("/remote/settings", h(m.getRemoteSettings))
		r.Get("/remote/viewer", h(m.getRemoteViewer))
		r.Post("/devices/{id}/remote", h(m.createRemoteSession))
		r.Get("/remote/sessions", h(m.listRemoteSessions))
		r.Get("/remote/sessions/{id}", h(m.getRemoteSession))
		r.Get("/remote/sessions/{id}/chat", h(m.getRemoteSessionChat))
		r.Post("/remote/sessions/{id}/launch", h(m.launchRemoteSession))
		r.Post("/remote/sessions/{id}/transfer", h(m.transferRemoteSession))
		r.Post("/remote/sessions/{id}/end", h(m.endRemoteSession))
		// Guest links (remote_guest.go)
		r.Post("/devices/{id}/guest-links", h(m.createGuestLink))
		r.Get("/remote/guest-links", h(m.listGuestLinks))
		r.Get("/remote/guest-links/{id}", h(m.getGuestLink))
		r.Post("/remote/guest-links/{id}/withdraw", h(m.withdrawGuestLink))
		r.Post("/remote/guest-links/{id}/extend", h(m.extendGuestLink))
		// Remote support with a code (remote_support.go)
		r.Post("/remote/support", h(m.createSupportCode))
		r.Get("/remote/support", h(m.listSupport))
		r.Get("/remote/support/{id}", h(m.getSupport))
		r.Post("/remote/support/{id}/cancel", h(m.cancelSupport))
		r.Post("/remote/support/{id}/connect", h(m.connectSupport))
		r.Post("/remote/support/{id}/launch", h(m.launchSupportRequest))

		// Ghost Shell (docs/ghost-shell.md)
		r.Get("/devices/{id}/ghost", h(m.ghostEligibility))
		r.Post("/devices/{id}/ghost", h(m.openGhost))
		r.Get("/ghost", h(m.listGhost))
		r.Get("/ghost/settings", h(m.getGhostSettings))
		r.Get("/ghost/{wid}", h(m.getGhost))
		r.Post("/ghost/{wid}/renew", h(m.renewGhost))
		r.Post("/ghost/{wid}/close", h(func(w http.ResponseWriter, r *http.Request) error { return m.endGhost(w, r, false) }))
		r.Post("/ghost/{wid}/call", h(m.callGhost))
		r.Get("/ghost/{wid}/operations", h(m.ghostOperations))
		r.Post("/ghost/{wid}/operations/{op}/check", h(m.checkGhostOperation))
		r.Get("/ghost/{wid}/registry/changes", h(m.registryChanges))
		r.Get("/ghost/{wid}/registry/changes/{op}", h(m.registryChangeExport))
		r.Post("/ghost/{wid}/registry/undo", h(m.undoRegistryChange))
		r.Post("/ghost/{wid}/files/downloads", h(m.startFileDownload))
		r.Get("/ghost/{wid}/files/downloads/{tid}", h(m.fileDownload))
		r.Post("/ghost/{wid}/files/uploads", h(m.startFileUpload))
		r.Put("/ghost/{wid}/files/uploads/{tid}", h(m.fileUpload))
		r.Post("/ghost/{wid}/terminals", h(m.openGhostTerm))
		r.Get("/ghost/{wid}/terminals/{tid}/output", h(m.ghostTermOutput))
		r.Post("/ghost/{wid}/terminals/{tid}/input", h(m.ghostTermInput))
		r.Post("/ghost/{wid}/terminals/{tid}/lease", h(m.ghostTermLease))
		r.Post("/ghost/{wid}/terminals/{tid}/resize", h(m.ghostTermResize))
		r.Post("/ghost/{wid}/terminals/{tid}/close", h(m.ghostTermClose))

		// Desktop previews (docs/agent-protocol.md section 13)
		r.Get("/devices/{id}/desktop-preview", h(m.getDesktopPreview))
		r.Get("/devices/{id}/desktop-preview/{pid}/image", h(m.desktopPreviewImage))
		r.Post("/devices/{id}/desktop-preview/capture", h(m.captureDesktopPreview))

		// Code signing
		r.Get("/signing", h(m.getSigning))
		r.Get("/signing/certificate", h(m.downloadSigningCertificate))
	})
	admin.Put("/rmm/remote/settings", h(m.putRemoteSettings))
	admin.Put("/rmm/it-folder", h(m.putITFolder))
	admin.Put("/rmm/clients/{id}/it-folder", h(m.putClientITFolder))
	admin.Put("/rmm/ghost/settings", h(m.putGhostSettings))
	admin.Post("/rmm/ghost/{wid}/revoke", h(func(w http.ResponseWriter, r *http.Request) error { return m.endGhost(w, r, true) }))
	admin.Put("/rmm/signing", h(m.putSigning))
	admin.Post("/rmm/signing/generate", h(m.generateSigning))
	admin.Post("/rmm/signing/upload", h(m.uploadSigning))
	admin.Post("/rmm/signing/list-key/replace", h(m.replaceSigningListKey))
	admin.Post("/rmm/signing/azure/test", h(m.testAzureSigning))
	admin.Post("/rmm/agent-releases", h(m.uploadReleaseIfAllowed))
	admin.Post("/rmm/agent-releases/{id}/sign", h(m.signRelease))
	admin.Delete("/rmm/agent-releases/{id}", h(m.deleteRelease))
	admin.Get("/rmm/notification-channels", h(m.listChannels))
	admin.Post("/rmm/notification-channels", h(m.saveChannel))
	admin.Patch("/rmm/notification-channels/{id}", h(m.saveChannel))
	admin.Delete("/rmm/notification-channels/{id}", h(m.deleteChannel))
	admin.Post("/rmm/notification-channels/{id}/test", h(m.testChannel))

}

// MountAgent registers the endpoint agent API (mounted at /agent/v1).
func MountAgent(r chi.Router, a *app.App) {
	m := get(a)
	m.installJITHooks()
	m.installHTTPSHooks()
	m.installRestoreHooks()
	// Maintenance mode holds agents off (the server answers 503 to new sessions): close the open ones. Agents keep
	// final job results on disk and send them after reconnecting.
	a.Maint.OnChange(func(on bool) {
		if on {
			for _, c := range m.hub.all() {
				c.close()
			}
			m.claims.closeWhere(func(*claimConn) bool { return true })
		}
	})
	r.Post("/enroll", httpx.H(m.enroll))
	r.Get("/ws", m.agentSocket)
	r.Get("/whoami", httpx.H(m.agentWhoami))
	r.Post("/uninstalled", httpx.H(m.agentUninstalled))
	r.Post("/tickets", httpx.H(m.agentTicket))
	r.Get("/download/{component}", httpx.H(m.agentDownload))
	r.Get("/library/{version}", httpx.H(m.agentLibraryDownload))
	r.Get("/install.ps1", m.installPS1)
}

// MountRemote registers what the ITKJ Remote module and the rendezvous server call (mounted at /remote/v1).
// Nothing here needs a sign-in. The module's reports go to the device's own report address, whose credential
// is checked before a report is acted on (remote_reports_auth.go); they are hints for the audit trail, never
// authorization.
func MountRemote(r chi.Router, a *app.App) {
	m := get(a)
	r.Get("/token-key", httpx.H(m.remoteTokenKeyEndpoint))
	r.Route("/d/{credential}/api", func(d chi.Router) {
		d.Post("/heartbeat", m.withRemoteReportCredential(m.remoteHeartbeat, func(w http.ResponseWriter) { httpx.OK(w, map[string]any{}) }))
		d.Post("/sysinfo", remoteSysinfo)
		d.Post("/audit/conn", m.withRemoteReportCredential(m.remoteAuditConn, remoteReportStored))
		d.Post("/audit/file", m.withRemoteReportCredential(m.remoteAuditFile, remoteReportStored))
		d.Post("/audit/chat", m.withRemoteReportCredential(m.remoteAuditChat, remoteReportStored))
	})
	// The address without a credential, used by modules configured before report addresses existed.
	r.Post("/api/sysinfo", remoteSysinfo)
	r.Post("/api/heartbeat", m.remoteReportWithoutCredential)
	r.Post("/api/audit/conn", m.remoteReportWithoutCredential)
	r.Post("/api/audit/file", m.remoteReportWithoutCredential)
	r.Post("/api/audit/chat", m.remoteReportWithoutCredential)
}

// StartWorkers launches the scheduler and monitors.
func StartWorkers(ctx context.Context, a *app.App) {
	m := get(a)
	go m.runWorkers(ctx)
	go func() {
		m.registerBundle(ctx)
		// ITKJ Remote Support carries the support address; a build sealed with another one is signed again.
		m.resealSupport()
		// A build the update brought starts its rollout now when agents update automatically (agent_autoupdate.go),
		// and the builds it replaces are cleaned up (agent_builds.go).
		m.autoRollout(ctx)
		m.pruneOldBuilds(ctx)
	}()
	if a.Cfg.SNMPListen != "" {
		go m.runTrapReceiver(ctx, a.Cfg.SNMPListen)
	}
}

// GET /rmm/devices/{id}/policy: the merged policy that applies to a device.
func (m *module) devicePolicy(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	ep, err := m.resolvePolicy(r.Context(), id)
	if err != nil {
		return err
	}
	policyOnly, overrides := ep.Raw, map[string]any{}
	if ep.Overrides != nil {
		policyOnly, overrides = ep.PolicyRaw, ep.Overrides
	}
	// Secret script variable values are never returned; the placeholder shows that one is set.
	masked := m.maskConfigs(r.Context(), ep.Raw, policyOnly)
	httpx.OK(w, map[string]any{"policy_id": nilIfZero(ep.PolicyID), "policy_name": ep.PolicyName, "config": masked[0],
		// Where each setting comes from: every policy on the device's folder path (strongest first, applied or not and
		// why), and for each setting path the index of the layer that supplied it.
		"layers": ep.Layers, "sources": ep.Sources,
		"policy_config": masked[1], "overrides": overrides, "agent_version": ep.AgentVer,
		// Protections the policy keeps off (when it manages Defender); the antivirus tab warns before turning them on.
		"antivirus_turns_off": avTurnsOff(ep.Raw),
		// Sections whose defaults live on the server, filled in so the device's Settings tab can show what applies.
		"resolved": map[string]any{"ghost": ep.Cfg.Ghost.resolved(), "desktop_preview": ep.Cfg.DesktopPreview.resolved()}})
	return nil
}
