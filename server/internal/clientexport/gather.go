package clientexport

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/app"
	"kajigger/internal/devices"
	"kajigger/internal/kdbx"
	"kajigger/internal/netbox"
)

// source is everything an export holds about a client, read before anything is written.
type source struct {
	client   string
	provider string // the name of the company that runs this server
	notes    bool

	overview, contacts, vendors, domains, certificates, licenses, devices *sheet
	infrastructure                                                        []netbox.ExportTable
	articles                                                              []article
	files                                                                 []file
	groups                                                                []kdbx.Group

	counts   map[string]int
	warnings []string
}

type article struct {
	id             int64
	folder         []string
	title, content string
	modified       time.Time
}

type file struct {
	id          int64
	dir         []string
	of          string // the ticket or article it belongs to; "" for a file in a folder of the client's
	name, sha   string
	description string
	size        int64
	created     time.Time
}

type customField struct {
	id, owner int64
	label     string
	value     string
	secret    []byte // sealed; nil unless the field is a secret
}

// errGone means the client was deleted while its export waited.
var errGone = errors.New("the client was deleted")

type gatherer struct {
	ctx      context.Context
	a        *app.App
	tx       pgx.Tx
	clientID int64
	out      *source
}

// gather reads the client's records in one snapshot of the database, then its infrastructure from NetBox.
func gather(ctx context.Context, a *app.App, clientID int64, notes bool) (*source, error) {
	g := &gatherer{ctx: ctx, a: a, clientID: clientID, out: &source{notes: notes, counts: map[string]int{}}}
	company := map[string]any{}
	if _, err := a.GetSetting(ctx, "company", &company); err != nil {
		return nil, err
	}
	g.out.provider, _ = company["name"].(string)

	err := pgx.BeginTxFunc(ctx, a.DB, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		g.tx = tx
		if err := tx.QueryRow(ctx, `select name from clients where id = $1`, clientID).Scan(&g.out.client); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return errGone
			}
			return err
		}
		for _, step := range []func() error{g.records, g.knowledgeBase, g.storedFiles, g.credentials, g.recoveryKeys, g.adminPasswords, g.licenseKeys} {
			if err := step(); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := g.infrastructure(); err != nil {
		return nil, err
	}
	return g.out, nil
}

// open opens a sealed value. One that does not open (it was sealed with another master key) is named in the warnings,
// so that nothing is missing without a word.
func (g *gatherer) open(sealed []byte, what string) string {
	s, err := g.a.Vault.Open(sealed)
	if err != nil {
		g.out.warnings = append(g.out.warnings, fmt.Sprintf("%s could not be decrypted and is missing.", what))
		return ""
	}
	return s
}

func (g *gatherer) addGroup(name, count string, entries []kdbx.Entry) {
	g.out.counts[count] = len(entries)
	for i := range entries {
		if entries[i].Clean() {
			g.out.warnings = append(g.out.warnings, fmt.Sprintf("%s: %s held characters that a KeePass vault cannot. They were left out.", name, entries[i].Title))
		}
	}
	if len(entries) > 0 {
		g.out.groups = append(g.out.groups, kdbx.Group{Name: name, Entries: entries})
	}
}

// ---------------------------------------------------------------- documentation

// A technicians' note is included only when the export asks for notes ($2).
const notesCol = `case when $2::bool then t.notes end as "Notes"`

func (g *gatherer) records() error {
	o := g.out
	for _, q := range []struct {
		dst   **sheet
		count string
		sql   string
	}{
		{&o.overview, "", `select t.id, t.name as "Name", t.abbreviation as "Abbreviation", t.type as "Type", t.website as "Website", t.phone as "Phone",
			t.email as "Email", concat_ws(E'\n', t.address, nullif(concat_ws(' ', concat_ws(', ', nullif(t.city, ''), nullif(t.state, '')), t.postal_code), ''),
			nullif(t.country, '')) as "Address", ` + notesCol + ` from clients t where t.id = $1`},
		{&o.contacts, "contacts", `select t.id, t.name as "Name", t.title as "Title", t.department as "Department", t.email::text as "Email", t.phone as "Phone",
			t.extension as "Extension", t.mobile as "Mobile",
			concat_ws(', ', case when t.is_primary then 'Primary' end, case when t.is_billing then 'Billing' end, case when t.is_technical then 'Technical' end) as "Contact for",
			` + notesCol + ` from contacts t where t.client_id = $1 and t.archived_at is null order by t.name, t.id`},
		{&o.vendors, "vendors", `select t.id, t.name as "Name", t.description as "Description", t.contact_name as "Contact", t.phone as "Phone", t.email as "Email",
			t.website as "Website", t.account_number as "Account number", t.hours as "Hours", t.sla as "SLA", t.code as "Code", ` + notesCol + `
			from vendors t where t.client_id = $1 and t.archived_at is null order by t.name, t.id`},
		{&o.domains, "domains", `select t.id, t.name as "Name", t.description as "Description", to_char(t.expires_at, 'YYYY-MM-DD') as "Expires",
			(select name from vendors where id = t.registrar_id) as "Registrar", (select name from vendors where id = t.dns_host_id) as "DNS host",
			(select name from vendors where id = t.web_host_id) as "Web host", (select name from vendors where id = t.mail_host_id) as "Mail host",
			t.ip as "IP address", t.name_servers as "Name servers", t.mail_servers as "Mail servers", t.txt_records as "TXT records", ` + notesCol + `
			from domains t where t.client_id = $1 and t.archived_at is null order by t.name, t.id`},
		{&o.certificates, "certificates", `select t.id, t.name as "Name", t.domain as "Domain", t.port::text as "Port", t.description as "Description",
			t.issued_by as "Issued by", t.subject as "Subject", to_char(t.expires_at, 'YYYY-MM-DD') as "Expires", t.public_key as "Certificate", ` + notesCol + `
			from certificates t where t.client_id = $1 and t.archived_at is null order by t.name, t.id`},
		{&o.licenses, "licenses", `select t.id, t.name as "Name", t.version as "Version", t.description as "Description", t.type as "Type",
			t.license_type as "Licensed per", t.seats::text as "Seats", to_char(t.purchase_date, 'YYYY-MM-DD') as "Purchased",
			to_char(t.expires_at, 'YYYY-MM-DD') as "Expires", (select name from vendors where id = t.vendor_id) as "Vendor",
			(select string_agg(n, ', ' order by n) from (
				select coalesce(c.name, d.display_name, d.hostname) as n from software_assignments sa
				left join contacts c on c.id = sa.contact_id left join devices d on d.id = sa.device_id where sa.software_id = t.id) x) as "Assigned to",
			case when t.key_enc is not null then 'In Passwords.kdbx' end as "License key", ` + notesCol + `
			from software t where t.client_id = $1 and t.archived_at is null order by t.name, t.id`},
		{&o.devices, "devices", `select d.id, coalesce(nullif(d.display_name, ''), d.hostname) as "Name", d.hostname as "Computer name", d.description as "Description",
			case ` + devices.TypeSQL + ` when 'vm' then 'Virtual machine' else initcap(` + devices.TypeSQL + `) end as "Type",
			concat_ws(' ', d.os_name, d.os_version) as "Operating system", d.manufacturer as "Manufacturer", d.model as "Model", d.serial as "Serial number",
			array_to_string(d.local_ips, ', ') as "IP addresses", d.domain as "Domain", d.last_user as "Last user",
			to_char(d.last_seen_at, 'YYYY-MM-DD') as "Last online", case when $2::bool then d.notes end as "Notes"
			from devices d where d.client_id = $1 and d.approval = 'approved' order by 2, d.id`},
	} {
		s, err := loadSheet(g.ctx, g.tx, q.sql, g.clientID, g.out.notes)
		if err != nil {
			return fmt.Errorf("%s: %w", q.count, err)
		}
		*q.dst = s
		if q.count != "" {
			o.counts[q.count] = len(s.rows)
		}
	}

	// Custom fields go next to the record's own values, and secret ones into the password vault. Fields hidden from
	// technicians hold values for the provider's scripts.
	var secrets []kdbx.Entry
	for _, e := range []struct {
		entity, column string
		sheet          *sheet
	}{{"client", "client_id", o.overview}, {"contact", "contact_id", o.contacts}, {"device", "device_id", o.devices}} {
		ids := make([]int64, 0, len(e.sheet.rows))
		names := map[int64]string{}
		for _, r := range e.sheet.rows {
			ids = append(ids, r.id)
			names[r.id] = r.cells[0]
		}
		fields, err := g.customFields(e.entity, e.column, ids)
		if err != nil {
			return err
		}
		e.sheet.addColumns(fields)
		for _, f := range fields {
			if f.secret != nil {
				title := names[f.owner] + ": " + f.label
				secrets = append(secrets, kdbx.Entry{Title: title, Password: g.open(f.secret, "The field "+title)})
			}
		}
	}
	g.addGroup("Custom fields", "secret_fields", secrets)
	return nil
}

// customFields reads the values that owners (devices, contacts, or the client) have. column is one of the owner
// columns of custom_field_values, never input.
func (g *gatherer) customFields(entity, column string, owners []int64) ([]customField, error) {
	rows, err := g.tx.Query(g.ctx, `select f.id, v.`+column+`, f.label,
			case when f.type = 'checkbox' then case when v.value = 'true' then 'Yes' else 'No' end else coalesce(v.value, '') end, v.value_enc
		from custom_field_values v join custom_fields f on f.id = v.field_id
		where f.entity = $1 and f.technicians <> 'hidden' and v.`+column+` = any($2) and (v.value <> '' or v.value_enc is not null)
		order by f.sort_order, f.label, f.id, v.`+column, entity, owners)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (customField, error) {
		var f customField
		err := r.Scan(&f.id, &f.owner, &f.label, &f.value, &f.secret)
		return f, err
	})
}

// folderPaths returns the names from the top folder down to each of the client's folders of a kind.
func (g *gatherer) folderPaths(kind string) (map[int64][]string, error) {
	rows, err := g.tx.Query(g.ctx, `with recursive tree as (
			select id, array[name] as path, array[id] as seen from folders where client_id = $1 and kind = $2 and parent_id is null
			union all
			select f.id, t.path || f.name, t.seen || f.id from folders f join tree t on f.parent_id = t.id
			where f.client_id = $1 and f.kind = $2 and not f.id = any(t.seen))
		select id, path from tree`, g.clientID, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][]string{}
	for rows.Next() {
		var id int64
		var path []string
		if err := rows.Scan(&id, &path); err != nil {
			return nil, err
		}
		out[id] = path
	}
	return out, rows.Err()
}

func (g *gatherer) knowledgeBase() error {
	folders, err := g.folderPaths("document")
	if err != nil {
		return err
	}
	rows, err := g.tx.Query(g.ctx, `select id, coalesce(folder_id, 0), title, content, updated_at from documents
		where client_id = $1 and archived_at is null order by title, id`, g.clientID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var d article
		var folder int64
		if err := rows.Scan(&d.id, &folder, &d.title, &d.content, &d.modified); err != nil {
			return err
		}
		d.folder = folders[folder]
		g.out.articles = append(g.out.articles, d)
	}
	g.out.counts["articles"] = len(g.out.articles)
	return rows.Err()
}

// storedFiles lists the client's files: those in folders, those of its articles, and those on its tickets that the
// client can already see in the portal (not the internal ones). Purchase receipts are the provider's.
func (g *gatherer) storedFiles() error {
	folders, err := g.folderPaths("file")
	if err != nil {
		return err
	}
	rows, err := g.tx.Query(g.ctx, `select f.id, coalesce(f.folder_id, 0), f.name, f.sha256, coalesce(f.description, ''), f.size, f.created_at,
			coalesce(d.title, ''), coalesce(t.number, 0), coalesce(t.subject, '')
		from files f
		left join documents d on f.entity_type = 'document' and d.id = f.entity_id
		left join tickets t on f.entity_type = 'ticket' and t.id = f.entity_id
		where (f.entity_type is null and f.client_id = $1)
			or (d.client_id = $1 and d.archived_at is null)
			or (t.client_id = $1 and not f.internal)
		order by t.number nulls first, d.title nulls first, f.name, f.id`, g.clientID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var f file
		var folder, ticket int64
		var title, subject string
		if err := rows.Scan(&f.id, &folder, &f.name, &f.sha, &f.description, &f.size, &f.created, &title, &ticket, &subject); err != nil {
			return err
		}
		switch {
		case ticket != 0:
			// Not the subject: names can be read without the key.
			f.dir, f.of = []string{"Tickets", strconv.FormatInt(ticket, 10)}, fmt.Sprintf("Ticket %d: %s", ticket, subject)
		case title != "":
			f.dir, f.of = []string{"Articles", title}, "Article: "+title
		default:
			f.dir = folders[folder]
		}
		g.out.files = append(g.out.files, f)
	}
	return rows.Err()
}

func (g *gatherer) infrastructure() error {
	res, err := netbox.Export(g.ctx, g.a, g.clientID, g.out.notes)
	if err != nil {
		return err
	}
	g.out.infrastructure = res.Tables
	g.out.warnings = append(g.out.warnings, res.Warnings...)
	n := 0
	for _, t := range res.Tables {
		n += len(t.Rows)
	}
	g.out.counts["infrastructure"] = n
	var entries []kdbx.Entry
	for _, k := range res.Wireless {
		entries = append(entries, kdbx.Entry{Title: k.SSID, Password: k.Key, Notes: k.Description, Fields: fields("Authentication", k.Auth)})
	}
	g.addGroup("Wi-Fi keys", "wifi_keys", entries)
	return nil
}

// ---------------------------------------------------------------- secrets

// fields builds an entry's additional values from name, value pairs, without the empty ones.
func fields(pairs ...string) []kdbx.Field {
	var out []kdbx.Field
	for i := 0; i+1 < len(pairs); i += 2 {
		if pairs[i+1] != "" {
			out = append(out, kdbx.Field{Name: pairs[i], Value: pairs[i+1]})
		}
	}
	return out
}

func (g *gatherer) credentials() error {
	rows, err := g.tx.Query(g.ctx, `select t.name, coalesce(t.description, ''), coalesce(t.uri, ''), t.username_enc, t.password_enc, t.otp_secret_enc, t.notes_enc,
			coalesce(c.name, ''), coalesce(v.name, ''), coalesce(nullif(d.display_name, ''), d.hostname, ''), t.updated_at,
			coalesce(to_char(t.password_changed_at, 'YYYY-MM-DD'), '')
		from credentials t left join contacts c on c.id = t.contact_id left join vendors v on v.id = t.vendor_id left join devices d on d.id = t.device_id
		where t.client_id = $1 and t.archived_at is null order by t.name, t.id`, g.clientID)
	if err != nil {
		return err
	}
	defer rows.Close()
	var out []kdbx.Entry
	for rows.Next() {
		var name, description, uri, contact, vendor, device, changed string
		var username, password, otp, notes []byte
		var updated time.Time
		if err := rows.Scan(&name, &description, &uri, &username, &password, &otp, &notes, &contact, &vendor, &device, &updated, &changed); err != nil {
			return err
		}
		out = append(out, kdbx.Entry{
			Title: name, URL: uri, Modified: updated,
			Username: g.open(username, "The user name of "+name), Password: g.open(password, "The password of "+name),
			OTPSecret: g.open(otp, "The one-time code seed of "+name), Notes: g.open(notes, "The notes of "+name),
			Fields: fields("Description", description, "Contact", contact, "Vendor", vendor, "Device", device, "Password changed", changed),
		})
	}
	g.addGroup("Credentials", "credentials", out)
	return rows.Err()
}

// recoveryKeys includes keys that are no longer on a volume: an old disk or an image of one may still need them. A
// device that moved to another client has taken its keys along.
func (g *gatherer) recoveryKeys() error {
	rows, err := g.tx.Query(g.ctx, `select coalesce(nullif(d.display_name, ''), d.hostname, k.device_name), k.mount_point, k.protector_id, k.password_enc,
			coalesce(k.serial, ''), coalesce(k.volume_label, ''), k.active, k.last_seen_at
		from recovery_keys k left join devices d on d.id = k.device_id
		where coalesce(d.client_id, k.client_id) = $1 order by 1, k.mount_point, k.active desc, k.id`, g.clientID)
	if err != nil {
		return err
	}
	defer rows.Close()
	var out []kdbx.Entry
	for rows.Next() {
		var device, mount, id, serial, label string
		var sealed []byte
		var active bool
		var seen time.Time
		if err := rows.Scan(&device, &mount, &id, &sealed, &serial, &label, &active, &seen); err != nil {
			return err
		}
		inUse := "Yes"
		if !active {
			inUse = "No"
		}
		out = append(out, kdbx.Entry{Title: device + " " + mount, Username: id, Password: g.open(sealed, "The recovery key of "+device+" "+mount), Modified: seen,
			Fields: fields("Key ID", id, "Serial number", serial, "Volume label", label, "In use", inUse)})
	}
	g.addGroup("BitLocker recovery keys", "recovery_keys", out)
	return rows.Err()
}

func (g *gatherer) adminPasswords() error {
	rows, err := g.tx.Query(g.ctx, `select coalesce(nullif(d.display_name, ''), d.hostname, p.device_name), p.account_name, p.password_enc, p.state,
			coalesce(p.serial, ''), coalesce(p.set_at, p.escrowed_at), exists(select 1 from device_configurations dc
				where dc.device_id = p.device_id and dc.part_id = p.part_id and dc.type = 'admin_password')
		from admin_passwords p left join devices d on d.id = p.device_id
		where coalesce(d.client_id, p.client_id) = $1 and p.state <> 'replaced' order by 1, p.account_name, p.escrowed_at desc`, g.clientID)
	if err != nil {
		return err
	}
	defer rows.Close()
	var out []kdbx.Entry
	rotating := false
	for rows.Next() {
		var device, account, state, serial string
		var sealed []byte
		var at time.Time
		var rotated bool
		if err := rows.Scan(&device, &account, &sealed, &state, &serial, &at, &rotated); err != nil {
			return err
		}
		rotating = rotating || rotated
		note := ""
		if state != "current" {
			note = "The device did not confirm that this password is set. If it does not work, try the other entries of this device."
		}
		out = append(out, kdbx.Entry{Title: device, Username: account, Password: g.open(sealed, "The administrator password of "+device), Notes: note,
			Modified: at, Fields: fields("Serial number", serial)})
	}
	if rotating {
		g.out.warnings = append(g.out.warnings,
			"Local administrator passwords still change on their schedule. Turn that off in the configuration before the hand-off, then make a new export.")
	}
	g.addGroup("Local administrator passwords", "admin_passwords", out)
	return rows.Err()
}

func (g *gatherer) licenseKeys() error {
	rows, err := g.tx.Query(g.ctx, `select name, coalesce(version, ''), coalesce(license_type, ''), coalesce(seats::text, ''),
			coalesce(to_char(expires_at, 'YYYY-MM-DD'), ''), key_enc, updated_at
		from software where client_id = $1 and archived_at is null and key_enc is not null order by name, id`, g.clientID)
	if err != nil {
		return err
	}
	defer rows.Close()
	var out []kdbx.Entry
	for rows.Next() {
		var name, version, per, seats, expires string
		var sealed []byte
		var updated time.Time
		if err := rows.Scan(&name, &version, &per, &seats, &expires, &sealed, &updated); err != nil {
			return err
		}
		out = append(out, kdbx.Entry{Title: name, Password: g.open(sealed, "The license key of "+name), Modified: updated,
			Fields: fields("Version", version, "Licensed per", per, "Seats", seats, "Expires", expires)})
	}
	g.addGroup("License keys", "license_keys", out)
	return rows.Err()
}
