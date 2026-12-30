package clientexport

import (
	"context"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"
)

// sheet is a list of records as text: the source of one Markdown document.
type sheet struct {
	heads []string
	rows  []row
}

type row struct {
	id    int64
	cells []string
}

// loadSheet runs a query whose first column is the record's id and whose others are text, named by their headings.
func loadSheet(ctx context.Context, tx pgx.Tx, sql string, args ...any) (*sheet, error) {
	rows, err := tx.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	s := &sheet{}
	for _, f := range rows.FieldDescriptions()[1:] {
		s.heads = append(s.heads, f.Name)
	}
	for rows.Next() {
		r := row{cells: make([]string, len(s.heads))}
		values := make([]*string, len(s.heads))
		dst := []any{&r.id}
		for i := range values {
			dst = append(dst, &values[i])
		}
		if err := rows.Scan(dst...); err != nil {
			return nil, err
		}
		for i, v := range values {
			if v != nil {
				r.cells[i] = strings.TrimSpace(strings.ReplaceAll(*v, "\r\n", "\n"))
			}
		}
		s.rows = append(s.rows, r)
	}
	return s, rows.Err()
}

// addColumns appends the records' custom fields, which every record may or may not have.
func (s *sheet) addColumns(fields []customField) {
	at := map[int64]int{}
	for i, r := range s.rows {
		at[r.id] = i
	}
	column := map[int64]int{}
	for _, f := range fields {
		i, ok := at[f.owner]
		if !ok || f.secret != nil {
			continue
		}
		c, ok := column[f.id]
		if !ok {
			c = len(s.heads)
			column[f.id] = c
			s.heads = append(s.heads, f.label)
			for j := range s.rows {
				s.rows[j].cells = append(s.rows[j].cells, "")
			}
		}
		s.rows[i].cells[c] = f.value
	}
}

// filled returns the columns that at least one record has a value for.
func (s *sheet) filled() []int {
	var out []int
	for c := range s.heads {
		for _, r := range s.rows {
			if r.cells[c] != "" {
				out = append(out, c)
				break
			}
		}
	}
	return out
}

// table writes the records as one Markdown table.
func (s *sheet) table() string {
	cols := s.filled()
	var b strings.Builder
	line := func(cell func(c int) string) {
		for _, c := range cols {
			b.WriteString("| ")
			b.WriteString(cell(c))
			b.WriteByte(' ')
		}
		b.WriteString("|\n")
	}
	line(func(c int) string { return mdText(s.heads[c]) })
	line(func(int) string { return "---" })
	for _, r := range s.rows {
		line(func(c int) string { return mdText(r.cells[c]) })
	}
	return b.String()
}

// sections writes each record under a heading of its own, named by its first column.
func (s *sheet) sections() string {
	var b strings.Builder
	for i, r := range s.rows {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString("## " + mdText(strings.ReplaceAll(r.cells[0], "\n", " ")) + "\n\n")
		b.WriteString(s.facts(r, 1))
	}
	return b.String()
}

// facts lists a record's values from column first on. A value of several lines is quoted as it is, in a code block.
func (s *sheet) facts(r row, first int) string {
	var b strings.Builder
	for c := first; c < len(s.heads); c++ {
		v := r.cells[c]
		switch {
		case v == "":
		case strings.Contains(v, "\n"):
			fence := "```"
			for strings.Contains(v, fence) {
				fence += "`"
			}
			b.WriteString("- **" + mdText(s.heads[c]) + ":**\n\n  " + fence + "\n")
			for _, l := range strings.Split(v, "\n") {
				b.WriteString(strings.TrimRight("  "+l, " ") + "\n")
			}
			b.WriteString("  " + fence + "\n\n")
		default:
			b.WriteString("- **" + mdText(s.heads[c]) + ":** " + mdText(v) + "\n")
		}
	}
	return b.String()
}

// entity is what Markdown shows as another character, such as "&lt;".
var entity = regexp.MustCompile(`^&(#[0-9]+|#[xX][0-9a-fA-F]+|[A-Za-z][A-Za-z0-9]*);`)

func wordByte(s string, i int) bool {
	return i >= 0 && i < len(s) && (s[i] >= 0x80 || s[i] >= '0' && s[i] <= '9' || s[i]|0x20 >= 'a' && s[i]|0x20 <= 'z')
}

// mdText escapes a value for Markdown text and table cells, so that it shows as it is and brings in no link, picture,
// or HTML. It escapes no more than needed: the files are also read as they are, in a plain text editor.
func mdText(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '\\':
			// Only a backslash before punctuation means something, as in \\server\share.
			b.WriteByte(c)
			if i+1 < len(s) && (s[i+1] == '\n' || strings.IndexByte("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~", s[i+1]) >= 0) {
				b.WriteByte(c)
			}
		case '|', '*', '`', '~', '[', ']':
			b.WriteByte('\\')
			b.WriteByte(c)
		case '_':
			if !wordByte(s, i-1) || !wordByte(s, i+1) { // inside a word it means nothing, as in DESKTOP_1
				b.WriteByte('\\')
			}
			b.WriteByte(c)
		case '&':
			b.WriteByte(c)
			if entity.MatchString(s[i:]) {
				b.WriteString("amp;")
			}
		case '<':
			b.WriteString("&lt;")
		case '\n':
			b.WriteString("<br>")
		case '\r', 0:
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}
