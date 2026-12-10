package jit

// A fake PostgreSQL server for the cross-side wire tests (cross_*_test.go). It speaks the simple query protocol over
// an in-memory pipe and answers each statement from rules the test sets, so the server's real grant builders and
// envelope handlers run unchanged without a database. A statement no rule answers fails with an error that names it;
// only plain writes (insert, update, delete without returning) and transaction control succeed by default.

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

// crossResult is a fake statement's answer: columns ("name type", type one of crossTypes), rows of Go values (nil is
// NULL), and the command tag. err makes the statement fail with that message.
type crossResult struct {
	cols []string
	rows [][]any
	tag  string
	err  string
}

type crossRule struct {
	match  string // a substring of the whitespace-normalized statement
	answer func(sql string) crossResult
}

type crossPG struct {
	mu     sync.Mutex
	rules  []crossRule // later rules win
	seen   []string
	misses []string
	types  *pgtype.Map
}

var crossTypes = map[string]uint32{
	"int8": pgtype.Int8OID, "int4": pgtype.Int4OID, "text": pgtype.TextOID, "bool": pgtype.BoolOID,
	"timestamptz": pgtype.TimestamptzOID, "jsonb": pgtype.JSONBOID, "bytea": pgtype.ByteaOID, "text[]": pgtype.TextArrayOID,
	"int8[]": pgtype.Int8ArrayOID, "float8": pgtype.Float8OID, "date": pgtype.DateOID, "uuid": pgtype.UUIDOID,
}

var crossSpace = regexp.MustCompile(`\s+`)

func crossNorm(sql string) string { return strings.TrimSpace(crossSpace.ReplaceAllString(sql, " ")) }

// on answers statements containing match with fixed rows. cols is "name type, name type, ...".
func (f *crossPG) on(match, cols string, rows ...[]any) {
	var c []string
	if cols != "" {
		for _, s := range strings.Split(cols, ",") {
			c = append(c, strings.TrimSpace(s))
		}
	}
	f.onFn(match, func(string) crossResult { return crossResult{cols: c, rows: rows} })
}

// onFn answers statements containing match with fn's result.
func (f *crossPG) onFn(match string, fn func(sql string) crossResult) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rules = append(f.rules, crossRule{match: crossNorm(match), answer: fn})
}

// fail makes statements containing match fail (the sentinel that ends a handler after its validation).
func (f *crossPG) fail(match, msg string) {
	f.onFn(match, func(string) crossResult { return crossResult{err: msg} })
}

// log returns the statements seen so far and clears the list.
func (f *crossPG) log() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.seen
	f.seen = nil
	return s
}

func (f *crossPG) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rules, f.seen, f.misses = nil, nil, nil
}

func (f *crossPG) answer(sql string) crossResult {
	n := crossNorm(sql)
	f.mu.Lock()
	f.seen = append(f.seen, n)
	var rule *crossRule
	for i := len(f.rules) - 1; i >= 0; i-- {
		if crossMatches(n, f.rules[i].match) {
			rule = &f.rules[i]
			break
		}
	}
	f.mu.Unlock()
	if rule != nil {
		return rule.answer(sql)
	}
	low := strings.ToLower(n)
	first, _, _ := strings.Cut(low, " ")
	switch {
	case low == "" || strings.HasPrefix(low, "-- ping"):
		return crossResult{tag: "EMPTY"}
	case first == "begin" || first == "savepoint" || first == "release" || first == "set":
		return crossResult{tag: strings.ToUpper(first)}
	case first == "commit" || first == "rollback":
		return crossResult{tag: strings.ToUpper(first)}
	case (first == "insert" || first == "update" || first == "delete") && !strings.Contains(low, " returning "):
		if first == "insert" {
			return crossResult{tag: "INSERT 0 1"}
		}
		return crossResult{tag: strings.ToUpper(first) + " 1"}
	case strings.HasPrefix(low, "select pg_advisory"):
		return crossResult{cols: []string{"pg_advisory_xact_lock text"}, rows: [][]any{{""}}}
	}
	f.mu.Lock()
	f.misses = append(f.misses, n)
	f.mu.Unlock()
	return crossResult{err: "cross fake postgres has no answer for: " + n}
}

// crossMatches reports whether a normalized statement contains every part of match (parts separated by " ... ").
func crossMatches(sql, match string) bool {
	for _, part := range strings.Split(match, " ... ") {
		if !strings.Contains(sql, part) {
			return false
		}
	}
	return true
}

// pool starts a pgx pool whose connections reach this fake through in-memory pipes. Close it before the test ends.
func (f *crossPG) pool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	f.types = pgtype.NewMap()
	cfg, err := pgxpool.ParseConfig("postgres://cross@fake.invalid/cross?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	cfg.MaxConns = 4
	cfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	cfg.ConnConfig.LookupFunc = func(context.Context, string) ([]string, error) { return []string{"127.0.0.1"}, nil }
	cfg.ConnConfig.DialFunc = func(context.Context, string, string) (net.Conn, error) {
		client, server := net.Pipe()
		go f.serve(server)
		return client, nil
	}
	p, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func (f *crossPG) serve(conn net.Conn) {
	defer conn.Close()
	be := pgproto3.NewBackend(conn, conn)
	for {
		msg, err := be.ReceiveStartupMessage()
		if err != nil {
			return
		}
		if _, ok := msg.(*pgproto3.StartupMessage); ok {
			break
		}
		if _, err := conn.Write([]byte("N")); err != nil { // SSL or GSS encryption request: refused
			return
		}
	}
	be.Send(&pgproto3.AuthenticationOk{})
	for _, kv := range [][2]string{{"server_version", "17.0"}, {"server_encoding", "UTF8"}, {"client_encoding", "UTF8"},
		{"DateStyle", "ISO, MDY"}, {"integer_datetimes", "on"}, {"standard_conforming_strings", "on"}, {"TimeZone", "UTC"}} {
		be.Send(&pgproto3.ParameterStatus{Name: kv[0], Value: kv[1]})
	}
	be.Send(&pgproto3.BackendKeyData{ProcessID: 1, SecretKey: []byte{0, 0, 0, 1}})
	tx := byte('I')
	be.Send(&pgproto3.ReadyForQuery{TxStatus: tx})
	if be.Flush() != nil {
		return
	}
	for {
		msg, err := be.Receive()
		if err != nil {
			return
		}
		switch q := msg.(type) {
		case *pgproto3.Query:
			tx = f.respond(be, q.String, tx)
		case *pgproto3.Terminate:
			return
		default:
			be.Send(&pgproto3.ErrorResponse{Severity: "ERROR", Code: "0A000", Message: fmt.Sprintf("cross fake postgres: unsupported message %T", msg)})
			be.Send(&pgproto3.ReadyForQuery{TxStatus: tx})
		}
		if be.Flush() != nil {
			return
		}
	}
}

func (f *crossPG) respond(be *pgproto3.Backend, sql string, tx byte) byte {
	res := f.answer(sql)
	first, _, _ := strings.Cut(strings.ToLower(crossNorm(sql)), " ")
	if res.err == "" {
		switch {
		case first == "begin":
			tx = 'T'
		case first == "commit" && tx == 'E':
			res.tag, tx = "ROLLBACK", 'I'
		case first == "commit" || first == "rollback":
			tx = 'I'
		}
	}
	if res.err != "" {
		be.Send(&pgproto3.ErrorResponse{Severity: "ERROR", Code: "XX000", Message: res.err})
		if tx == 'T' {
			tx = 'E'
		}
		be.Send(&pgproto3.ReadyForQuery{TxStatus: tx})
		return tx
	}
	if res.tag == "EMPTY" {
		be.Send(&pgproto3.EmptyQueryResponse{})
		be.Send(&pgproto3.ReadyForQuery{TxStatus: tx})
		return tx
	}
	if res.cols != nil || res.rows != nil {
		fields := make([]pgproto3.FieldDescription, len(res.cols))
		oids := make([]uint32, len(res.cols))
		for i, c := range res.cols {
			name, typ, _ := strings.Cut(c, " ")
			oid, ok := crossTypes[typ]
			if !ok {
				panic("cross fake postgres: unknown column type " + c)
			}
			fields[i] = pgproto3.FieldDescription{Name: []byte(name), DataTypeOID: oid, DataTypeSize: -1, TypeModifier: -1}
			oids[i] = oid
		}
		be.Send(&pgproto3.RowDescription{Fields: fields})
		for _, row := range res.rows {
			if len(row) != len(oids) {
				panic(fmt.Sprintf("cross fake postgres: %d values for %d columns in the answer to %s", len(row), len(oids), crossNorm(sql)))
			}
			vals := make([][]byte, len(row))
			for i, v := range row {
				if v == nil {
					continue
				}
				if raw, ok := v.(json.RawMessage); ok && oids[i] == pgtype.JSONBOID {
					vals[i] = append([]byte{}, raw...)
					continue
				}
				buf, err := f.types.Encode(oids[i], pgtype.TextFormatCode, v, nil)
				if err != nil {
					panic(fmt.Sprintf("cross fake postgres: encode %v as %s: %v", v, res.cols[i], err))
				}
				vals[i] = append([]byte{}, buf...) // never nil: an empty value is not NULL
			}
			be.Send(&pgproto3.DataRow{Values: vals})
		}
		if res.tag == "" {
			res.tag = fmt.Sprintf("SELECT %d", len(res.rows))
		}
	}
	if res.tag == "" {
		res.tag = "SELECT 0"
	}
	be.Send(&pgproto3.CommandComplete{CommandTag: []byte(res.tag)})
	be.Send(&pgproto3.ReadyForQuery{TxStatus: tx})
	return tx
}

// crossLiterals returns the quoted string literals of a statement the simple protocol built, in order, unescaped.
func crossLiterals(sql string) []string {
	var out []string
	for i := 0; i < len(sql); i++ {
		if sql[i] != '\'' {
			continue
		}
		var b strings.Builder
		j := i + 1
		for ; j < len(sql); j++ {
			if sql[j] == '\'' {
				if j+1 < len(sql) && sql[j+1] == '\'' {
					b.WriteByte('\'')
					j++
					continue
				}
				break
			}
			b.WriteByte(sql[j])
		}
		out = append(out, b.String())
		i = j
	}
	return out
}
