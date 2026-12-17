package rmm

import (
	"context"
	"sync/atomic"

	"kajigger/internal/jit"
	"kajigger/internal/tlscert"
)

// The JIT admin package (internal/jit) cannot import rmm; it gets the agent hub, alerts, and notifications
// through these hooks, installed when the agent API is mounted.
func (m *module) installJITHooks() {
	jit.SetHooks(jit.Hooks{
		Send: func(deviceID int64, payload any) bool {
			return m.hub.sendTo(deviceID, map[string]any{"type": "jit_down", "payload": payload})
		},
		Online: m.hub.online,
		RaiseAlert: func(ctx context.Context, a jit.Alert) bool {
			return m.raiseAlert(ctx, alertInput{DeviceID: a.DeviceID, Key: a.Key, Kind: a.Kind, Severity: a.Severity, Title: a.Title,
				Message: a.Message, Data: a.Data, Notify: a.Notify, Escalate: true})
		},
		ResolveAlert: m.resolveAlert,
		PolicyJIT: func(ctx context.Context, deviceID int64) (jit.JITPolicy, error) {
			ep, err := m.resolvePolicy(ctx, deviceID)
			if err != nil {
				return jit.JITPolicy{}, err
			}
			return jit.JITPolicy{Enabled: ep.Cfg.Jit.Enabled, QRLogin: ep.Cfg.Jit.QRLogin, NativeUAC: ep.Cfg.Jit.NativeUAC}, nil
		},
		Notify: func(n jit.Notice) {
			m.notify(notification{Severity: n.Severity, Title: n.Title, Message: n.Message, Device: n.Device, ClientID: n.ClientID,
				DeviceID: n.DeviceID, Link: n.Link})
		},
	})
}

// installHTTPSHooks lets the HTTPS certificate package (internal/tlscert) warn through the alert channels when a
// certificate is about to expire or a renewal fails, and tell connected agents when the server address moves to https.
func (m *module) installHTTPSHooks() {
	tlscert.SetHooks(tlscert.Hooks{
		Notify: func(severity, title, message, link string) {
			m.notify(notification{Severity: severity, Title: title, Message: message, Link: link})
		},
		AddressChanged: m.offerAddressToAll,
	})
	systemNotify.Store(m)
}

// systemNotify is the module whose alert channels NotifySystem uses (set when the agent API is mounted).
var systemNotify atomic.Pointer[module]

// NotifySystem sends a notification about the server itself (not a device or client) through the alert channels,
// such as a failed server backup. link is the page to open. It returns at once; delivery runs in the background.
func NotifySystem(severity, title, message, link string) {
	if m := systemNotify.Load(); m != nil {
		go m.notify(notification{Severity: severity, Title: title, Message: message, Link: link})
	}
}
