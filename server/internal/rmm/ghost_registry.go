package rmm

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// Registry panel (docs/ghost-shell.md, agent protocol 11.2). The agent does the work and holds the rules: HKLM\SAM and
// HKLM\SECURITY are never read, values that hold secrets are masked, and every write names what it expects to replace
// and exports it first. The server describes each change for the record, refuses to record the data of a write that
// would store a secret, audits what each change replaced and wrote, and lists, exports, and undoes the registry
// changes made on a device.

// registryTypes are the value types by number, as the agent names them.
var registryTypes = []string{"REG_NONE", "REG_SZ", "REG_EXPAND_SZ", "REG_BINARY", "REG_DWORD", "REG_DWORD_BIG_ENDIAN",
	"REG_LINK", "REG_MULTI_SZ", "REG_RESOURCE_LIST", "REG_FULL_RESOURCE_DESCRIPTOR", "REG_RESOURCE_REQUIREMENTS_LIST", "REG_QWORD"}

// registrySecretWords mark a text or binary value that holds a secret in plain text (the agent's rule).
var registrySecretWords = []string{"password", "passwd", "pwd", "passphrase", "secret"}

// registryUndoOps are the changes an agent may name as the undo of a change.
var registryUndoOps = []string{"registry.set_value", "registry.delete_value", "registry.rename_value", "registry.delete_key",
	"registry.restore_key"}

func registryTypeCode(s string) (uint32, bool) {
	for i, t := range registryTypes {
		if strings.EqualFold(t, s) {
			return uint32(i), true
		}
	}
	if h, ok := strings.CutPrefix(strings.ToLower(s), "0x"); ok {
		n, err := strconv.ParseUint(h, 16, 32)
		return uint32(n), err == nil
	}
	return 0, false
}

// registrySecret mirrors the agent's rule: a text or binary value named like a password or secret, or the default
// value of a key named so. Numbers are never secrets.
func registrySecret(keyName, valueName, typ string) bool {
	ty, ok := registryTypeCode(typ)
	if !ok || !slices.Contains([]uint32{0, 1, 2, 3, 7}, ty) {
		return false
	}
	name := valueName
	if name == "" {
		name = keyName
	}
	name = strings.ToLower(name)
	for _, w := range registrySecretWords {
		if strings.Contains(name, w) {
			return true
		}
	}
	return false
}

func registryLeaf(path string) string {
	path = strings.Trim(path, `\`)
	if i := strings.LastIndex(path, `\`); i >= 0 {
		return path[i+1:]
	}
	return path
}

type registryKeyValues struct {
	Path   string `json:"path"`
	Values []struct {
		Name string `json:"name"`
		Type string `json:"type"`
	} `json:"values"`
}

// registryWritesSecret reports whether a change would write data into a value that holds a secret. The agent refuses
// such a write too; the server refuses it first so the data never reaches the change record or the audit log.
func registryWritesSecret(operation string, params json.RawMessage) bool {
	var p struct {
		Path string              `json:"path"`
		Name string              `json:"name"`
		Type string              `json:"type"`
		Keys []registryKeyValues `json:"keys"`
	}
	if json.Unmarshal(params, &p) != nil {
		return false // the agent refuses parameters it cannot read
	}
	switch operation {
	case "registry.set_value":
		return registrySecret(registryLeaf(p.Path), p.Name, p.Type)
	case "registry.restore_key":
		for _, k := range p.Keys {
			leaf := registryLeaf(p.Path)
			if strings.Trim(k.Path, `\`) != "" {
				leaf = registryLeaf(k.Path)
			}
			for _, v := range k.Values {
				if registrySecret(leaf, v.Name, v.Type) {
					return true
				}
			}
		}
	}
	return false
}

// registryCall checks a registry operation sent from the browser before anything is recorded.
func registryCall(operation string, params json.RawMessage) error {
	if operation == "registry.restore_key" {
		return httpx.Forbidden("a deleted key is put back with Undo, from the change that deleted it")
	}
	if registryWritesSecret(operation, params) {
		return httpx.Forbidden("values named like a password or secret hold secrets in plain text; Ghost Shell does not write them")
	}
	return nil
}

func registryStr(m map[string]any, k string) string { s, _ := m[k].(string); return s }

// registryKey names the key a change works on, as the technician picked it.
func registryKey(params map[string]any) string {
	key := strings.ToUpper(registryStr(params, "root"))
	if path := strings.Trim(registryStr(params, "path"), `\`); path != "" {
		key += `\` + path
	}
	if registryStr(params, "view") == "32" {
		key += " (32-bit view)"
	}
	return key
}

func registryValueName(name string) string {
	if name == "" {
		return "(Default)"
	}
	return `"` + name + `"`
}

func quoteClipped(s string, n int) string {
	if r := []rune(s); len(r) > n {
		s = string(r[:n]) + "…"
	}
	return `"` + s + `"`
}

func registryNumber(n uint64) string { return fmt.Sprintf("%d (0x%x)", n, n) }

// registryHexData reads hex as the agent writes it (two digits a byte; spaces and commas between bytes are allowed).
func registryHexData(s string) ([]byte, bool) {
	s = strings.NewReplacer(" ", "", ",", "", "\r", "", "\n", "", "\t", "").Replace(s)
	b, err := hex.DecodeString(s)
	return b, err == nil
}

func registryText(b []byte) string {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		u = append(u, binary.LittleEndian.Uint16(b[i:]))
	}
	return string(utf16.Decode(u))
}

func registryLines(lines []string) string {
	shown := []string{}
	for i, l := range lines {
		if i == 2 {
			shown = append(shown, fmt.Sprintf("and %d more", len(lines)-2))
			break
		}
		shown = append(shown, quoteClipped(l, 40))
	}
	if len(shown) == 0 {
		return "no lines"
	}
	return strings.Join(shown, ", ")
}

// registryWrite says briefly what a registry.set_value writes.
func registryWrite(typ string, data any, hexData string) string {
	ty, _ := registryTypeCode(typ)
	if hexData != "" {
		b, ok := registryHexData(hexData)
		switch {
		case !ok:
			return "hex data"
		case (ty == 1 || ty == 2) && len(b)%2 == 0:
			return quoteClipped(strings.TrimRight(registryText(b), "\x00"), 60)
		case ty == 7 && len(b)%2 == 0:
			lines := strings.Split(strings.TrimRight(registryText(b), "\x00"), "\x00")
			if len(lines) == 1 && lines[0] == "" {
				lines = nil
			}
			return registryLines(lines)
		case ty == 4 && len(b) == 4:
			return registryNumber(uint64(binary.LittleEndian.Uint32(b)))
		case ty == 5 && len(b) == 4:
			return registryNumber(uint64(binary.BigEndian.Uint32(b)))
		case ty == 11 && len(b) == 8:
			return registryNumber(binary.LittleEndian.Uint64(b))
		case len(b) == 1:
			return "1 byte"
		}
		return fmt.Sprintf("%d bytes", len(b))
	}
	switch v := data.(type) {
	case nil:
		return "nothing"
	case float64:
		if v >= 0 && v == float64(uint64(v)) {
			return registryNumber(uint64(v))
		}
		return strconv.FormatFloat(v, 'f', -1, 64)
	case string:
		if ty == 4 || ty == 5 || ty == 11 {
			return v
		}
		return quoteClipped(v, 60)
	case []any:
		lines := make([]string, 0, len(v))
		for _, l := range v {
			s, _ := l.(string)
			lines = append(lines, s)
		}
		return registryLines(lines)
	}
	return "data"
}

// describeRegistryChange is the line that names a registry change in the change record and the audit log. It never
// holds a secret: writes that would store one are refused before anything is recorded.
func describeRegistryChange(op string, params, expect map[string]any) string {
	key := registryKey(params)
	name := registryStr(params, "name")
	switch op {
	case "registry.set_value":
		verb := "Set"
		if exists, ok := expect["exists"].(bool); ok && !exists {
			verb = "Create"
		}
		typ := registryStr(params, "type")
		return fmt.Sprintf("%s value %s (%s) in %s to %s", verb, registryValueName(name), typ, key,
			registryWrite(typ, params["data"], registryStr(params, "hex")))
	case "registry.delete_value":
		return fmt.Sprintf("Delete value %s in %s", registryValueName(name), key)
	case "registry.rename_value":
		return fmt.Sprintf("Rename value %s to %s in %s", registryValueName(name), registryValueName(registryStr(params, "new_name")), key)
	case "registry.create_key":
		return "Create key " + strings.TrimSuffix(key, " (32-bit view)") + `\` + name + viewSuffix(params)
	case "registry.delete_key":
		s := "Delete key " + key
		subkeys, ok1 := expect["subkeys"].(float64)
		values, ok2 := expect["values"].(float64)
		if ok1 && ok2 {
			s += fmt.Sprintf(" with its %s and %s", plural(int(subkeys), "subkey"), plural(int(values), "value"))
		}
		return s
	case "registry.restore_key":
		keys, _ := params["keys"].([]any)
		return fmt.Sprintf("Restore key %s (%s)", key, plural(len(keys), "key"))
	}
	return op
}

func viewSuffix(params map[string]any) string {
	if registryStr(params, "view") == "32" {
		return " (32-bit view)"
	}
	return ""
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return strconv.Itoa(n) + " " + word + "s"
}

// registryCallMeta is the audit detail of a registry change as it is sent: the key, the value, what it writes, and
// what it expects to replace (a fingerprint, never data). What it replaced is audited when the device answers.
func registryCallMeta(operation string, rawParams, rawExpect json.RawMessage) map[string]any {
	var params, expect map[string]any
	_ = json.Unmarshal(rawParams, &params)
	_ = json.Unmarshal(rawExpect, &expect)
	meta := map[string]any{"operation": operation, "key": registryKey(params)}
	for _, k := range []string{"name", "new_name", "type"} {
		if v, ok := params[k]; ok {
			meta[k] = v
		}
	}
	if operation == "registry.set_value" {
		if len(rawParams) <= 4096 {
			if v, ok := params["data"]; ok {
				meta["data"] = v
			}
			if v, ok := params["hex"]; ok {
				meta["hex"] = v
			}
		} else {
			meta["write"] = registryWrite(registryStr(params, "type"), params["data"], registryStr(params, "hex"))
		}
	}
	if keys, ok := params["keys"].([]any); ok {
		meta["keys"] = len(keys)
	}
	if expect != nil {
		meta["expect"] = expect
	}
	return meta
}

// describeRegistryState says briefly what a value or key was before or after a change, from the agent's report.
func describeRegistryState(state map[string]any) string {
	if state == nil {
		return "unknown"
	}
	if exists, _ := state["exists"].(bool); !exists {
		return "absent"
	}
	if _, isKey := state["subkeys"]; isKey {
		subkeys, _ := state["subkeys"].(float64)
		values, _ := state["values"].(float64)
		return fmt.Sprintf("a key with %s and %s", plural(int(subkeys), "subkey"), plural(int(values), "value"))
	}
	typ := registryStr(state, "type")
	if masked, _ := state["masked"].(bool); masked {
		return "hidden, it holds a secret (" + typ + ")"
	}
	var shown string
	switch registryStr(state, "format") {
	case "string":
		shown = quoteClipped(registryStr(state, "data"), 60)
	case "multi":
		lines, _ := state["data"].([]any)
		texts := make([]string, 0, len(lines))
		for _, l := range lines {
			s, _ := l.(string)
			texts = append(texts, s)
		}
		shown = registryLines(texts)
	case "dword":
		n, _ := state["data"].(float64)
		shown = registryNumber(uint64(n))
	case "qword":
		n, err := strconv.ParseUint(registryStr(state, "data"), 10, 64)
		if err != nil {
			shown = registryStr(state, "data")
		} else {
			shown = registryNumber(n)
		}
	default:
		size, _ := state["size"].(float64)
		shown = plural(int(size), "byte")
	}
	return shown + " (" + typ + ")"
}

// auditRegistryOutcome records what a registry change replaced and wrote once the device answers, so the audit log
// holds the change's before and after next to the entry that sent it. Other operations are left alone.
func (m *module) auditRegistryOutcome(ctx context.Context, deviceID int64, opID, status, errText string, result json.RawMessage) {
	var operation, summary, technician string
	var userID *int64
	var clientID int64
	err := m.a.DB.QueryRow(ctx, `select o.operation, o.summary, o.user_id, coalesce(u.name, ''), w.client_id
		from ghost_operations o join ghost_workspaces w on w.id = o.workspace_id left join users u on u.id = o.user_id
		where o.op_id = $1 and o.device_id = $2 and o.operation like 'registry.%'`, opID, deviceID).
		Scan(&operation, &summary, &userID, &technician, &clientID)
	if err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			slog.Warn("read registry change for the audit log", "op", opID, "err", err)
		}
		return
	}
	var res map[string]any
	_ = json.Unmarshal(result, &res)
	meta := map[string]any{"op_id": opID, "operation": operation, "status": status}
	text := "Registry change " + opID + " "
	switch status {
	case "ok":
		before, _ := res["before"].(map[string]any)
		after, _ := res["after"].(map[string]any)
		meta["key"], meta["before"], meta["after"] = res["key"], before, after
		_, canUndo := res["undo"].(map[string]any)
		meta["can_undo"] = canUndo
		if n, ok := res["masked_not_exported"]; ok {
			meta["masked_not_exported"] = n
		}
		text += "done: " + summary + ". Before: " + describeRegistryState(before) + ". After: " + describeRegistryState(after) + "."
		if !canUndo {
			text += " It cannot be undone from Ghost Shell."
		}
	case "stale":
		found, _ := res["actual"].(map[string]any)
		meta["found"] = found
		text += "not made: " + summary + ". The device found " + describeRegistryState(found) + ", not what the change expected."
	default:
		words := map[string]string{"refused": "refused", "failed": "failed", "outcome_unknown": "has an unknown outcome"}[status]
		text += words + ": " + summary + "."
	}
	if errText != "" && status != "ok" {
		meta["error"] = truncate(errText, 500)
		text += " " + truncate(errText, 200)
	}
	var uid int64
	if userID != nil {
		uid = *userID
	}
	m.a.AuditMetaAs(ctx, uid, technician, clientID, "ghost_change_outcome", "device", deviceID, text, meta)
}

// registryWorkspace is ownWorkspace for the registry routes: the workspace must include the Registry panel.
func (m *module) registryWorkspace(r *http.Request, write bool) (*ghostWorkspace, *auth.User, error) {
	ws, u, err := m.ownWorkspace(r)
	if err != nil {
		return nil, nil, err
	}
	if !slices.Contains(ws.Read, "registry") {
		return nil, nil, &httpx.Error{Status: http.StatusForbidden, Code: "PolicyDenied", Message: "the registry panel is not allowed in this workspace"}
	}
	if write && !slices.Contains(ws.Write, "registry") {
		return nil, nil, &httpx.Error{Status: http.StatusForbidden, Code: "PolicyDenied", Message: "the registry panel is read-only in this workspace"}
	}
	return ws, u, nil
}

// GET /rmm/ghost/{wid}/registry/changes: the registry changes made on the workspace's device from any workspace, newest
// first, without their exports.
func (m *module) registryChanges(w http.ResponseWriter, r *http.Request) error {
	ws, _, err := m.registryWorkspace(r, false)
	if err != nil {
		return err
	}
	rows, err := m.a.QueryMaps(r.Context(), `select o.op_id, o.workspace_id, o.operation, o.summary, o.status, o.error,
		o.result - 'reg' - 'undo' as result, coalesce(o.status = 'ok' and jsonb_typeof(o.result->'undo') = 'object', false) as can_undo,
		coalesce(o.status = 'ok' and o.result ? 'reg', false) as has_export, o.created_at, o.finished_at, u.name as technician
		from ghost_operations o left join users u on u.id = o.user_id
		where o.device_id = $1 and o.operation like 'registry.%' order by o.created_at desc limit 100`, ws.DeviceID)
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: rows, Total: int64(len(rows))})
	return nil
}

// GET /rmm/ghost/{wid}/registry/changes/{op}: what a registry change on the device replaced, as a .reg file's text.
func (m *module) registryChangeExport(w http.ResponseWriter, r *http.Request) error {
	ws, _, err := m.registryWorkspace(r, false)
	if err != nil {
		return err
	}
	row, err := m.a.QueryMap(r.Context(), `select o.op_id, o.summary, o.result->>'key' as key, o.result->>'reg' as reg
		from ghost_operations o where o.op_id = $1 and o.device_id = $2 and o.operation like 'registry.%' and o.status = 'ok'`,
		chi.URLParam(r, "op"), ws.DeviceID)
	if err != nil {
		return err
	}
	if row == nil || row["reg"] == nil {
		return httpx.NotFound("export")
	}
	httpx.OK(w, row)
	return nil
}

// POST /rmm/ghost/{wid}/registry/undo {op_id}: puts back what a registry change on the device replaced. The undo is a
// change of its own, recorded and audited like any other, and the device makes it only if the key or value is still as
// the change left it.
func (m *module) undoRegistryChange(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		OpID string `json:"op_id"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	ws, u, err := m.registryWorkspace(r, true)
	if err != nil {
		return err
	}
	var operation, status string
	var undo []byte
	err = m.a.DB.QueryRow(r.Context(), `select operation, status, result->'undo' from ghost_operations where op_id = $1 and device_id = $2`,
		in.OpID, ws.DeviceID).Scan(&operation, &status, &undo)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("change")
	}
	if err != nil {
		return err
	}
	if !strings.HasPrefix(operation, "registry.") {
		return httpx.BadRequest("only registry changes are undone here")
	}
	if status != "ok" {
		return httpx.Conflict("only a change the device made can be undone")
	}
	var plan struct {
		Operation string          `json:"operation"`
		Params    json.RawMessage `json:"params"`
		Expect    json.RawMessage `json:"expect"`
	}
	if len(undo) == 0 || string(undo) == "null" || json.Unmarshal(undo, &plan) != nil {
		return httpx.Conflict("this change cannot be undone: what it replaced held a secret, so it was never exported")
	}
	if !slices.Contains(registryUndoOps, plan.Operation) {
		return httpx.Conflict("this change cannot be undone from Ghost Shell")
	}
	if registryWritesSecret(plan.Operation, plan.Params) {
		return httpx.Forbidden("values named like a password or secret hold secrets in plain text; Ghost Shell does not write them")
	}
	var params, expect map[string]any
	_ = json.Unmarshal(plan.Params, &params)
	_ = json.Unmarshal(plan.Expect, &expect)
	meta := registryCallMeta(plan.Operation, plan.Params, plan.Expect)
	meta["undo_of"] = in.OpID
	return m.sendGhost(w, r, ws, u, ghostSend{
		operation: plan.Operation, params: plan.Params, expect: plan.Expect, meta: meta,
		summary: "Undo " + in.OpID + ": " + describeRegistryChange(plan.Operation, params, expect),
	})
}
