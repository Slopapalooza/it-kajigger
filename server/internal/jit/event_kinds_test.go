package jit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// TestEventKindsAreAreaAction: every event kind this package writes is area.action, with a one-word area
// (native.attempt_conflict, not native_attempt.conflict). It reads the package's source: the kind argument of every
// call to the event writers, and every string assigned to a variable named kind or kindEv. A kind built at run time
// ("native." + code) must start with a literal area and a dot.
func TestEventKindsAreAreaAction(t *testing.T) {
	full := regexp.MustCompile(`^[a-z]+\.[a-z][a-z_]*$`)
	prefix := regexp.MustCompile(`^[a-z]+\.$`)
	// The index of the kind argument for each writer.
	writers := map[string]int{"event": 4, "eventLease": 5, "appendEvent": 6, "refuseUpdateRequired": 3, "afterExpiry": 2}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	seen := 0
	check := func(pos token.Pos, e ast.Expr, isKind bool) {
		switch x := e.(type) {
		case *ast.BasicLit:
			if x.Kind != token.STRING {
				return
			}
			s, _ := strconv.Unquote(x.Value)
			if !isKind && !strings.Contains(s, ".") {
				return
			}
			seen++
			if !full.MatchString(s) {
				t.Errorf("%s: event kind %q is not area.action", fset.Position(pos), s)
			}
		case *ast.BinaryExpr:
			if l, ok := x.X.(*ast.BasicLit); ok && l.Kind == token.STRING {
				s, _ := strconv.Unquote(l.Value)
				seen++
				if !prefix.MatchString(s) {
					t.Errorf("%s: event kind prefix %q is not \"area.\"", fset.Position(pos), s)
				}
			}
		}
	}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CallExpr:
				fn := ""
				switch c := x.Fun.(type) {
				case *ast.SelectorExpr:
					fn = c.Sel.Name
				case *ast.Ident:
					fn = c.Name
				}
				if i, ok := writers[fn]; ok && i < len(x.Args) {
					check(x.Pos(), x.Args[i], true)
				}
			case *ast.AssignStmt:
				for i, l := range x.Lhs {
					id, ok := l.(*ast.Ident)
					if !ok || (id.Name != "kind" && id.Name != "kindEv") || i >= len(x.Rhs) && len(x.Rhs) != 1 {
						continue
					}
					rhs := x.Rhs[0]
					if len(x.Rhs) == len(x.Lhs) {
						rhs = x.Rhs[i]
					}
					ast.Inspect(rhs, func(n ast.Node) bool {
						if kv, ok := n.(*ast.KeyValueExpr); ok {
							check(kv.Pos(), kv.Value, false)
							return false
						}
						if e, ok := n.(ast.Expr); ok && n == rhs {
							check(x.Pos(), e, false)
						}
						return true
					})
				}
			}
			return true
		})
	}
	if seen < 80 {
		t.Fatalf("only %d event kinds found; the scan no longer sees the writers", seen)
	}
}
