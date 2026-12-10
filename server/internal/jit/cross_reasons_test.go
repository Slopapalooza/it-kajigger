package jit

// The reason codes a decision frame can carry, collected from the package's code (not from a hand-kept list): what
// endDecisionTx and endDecision are given, every issuer refusal (afterApproval ends a decision with the refusal's
// code), the evaluation's deny codes those refusals pass on, every offScope's code (cancelOffTx ends decisions with
// scope.code), and reason codes SQL writes into jit_decisions.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

var crossSQLReason = regexp.MustCompile(`jit_decisions[^;]*reason_code = '([a-z_]+)'`)

// crossDecisionReasons returns the codes and the call sites whose code is not a literal here (file: expression).
func crossDecisionReasons(t *testing.T) (codes, dynamic []string) {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	set := map[string]bool{}
	dyn := map[string]bool{}
	fset := token.NewFileSet()
	lit := func(e ast.Expr) (string, bool) {
		if b, ok := e.(*ast.BasicLit); ok && b.Kind == token.STRING {
			s, err := strconv.Unquote(b.Value)
			return s, err == nil
		}
		return "", false
	}
	text := func(e ast.Expr) string {
		var b strings.Builder
		ast.Inspect(e, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.Ident:
				if b.Len() > 0 {
					b.WriteByte('.')
				}
				b.WriteString(x.Name)
			case *ast.BasicLit:
				b.WriteString(x.Value)
			}
			return true
		})
		return b.String()
	}
	// code adds a reason expression: a literal, nonEmpty(x, "literal") (both), a refusal's code (every refusal), an
	// offScope's code (every offScope), or something else (dynamic).
	var refusalCodes, scopeCodes bool
	var code func(file string, e ast.Expr)
	code = func(file string, e ast.Expr) {
		if s, ok := lit(e); ok {
			if s != "" {
				set[s] = true
			}
			return
		}
		if c, ok := e.(*ast.CallExpr); ok {
			if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "nonEmpty" && len(c.Args) == 2 {
				code(file, c.Args[0])
				code(file, c.Args[1])
				return
			}
		}
		if s, ok := e.(*ast.SelectorExpr); ok && s.Sel.Name == "Code" {
			refusalCodes = true // ref.Code: any refusal, collected below
			return
		}
		if s, ok := e.(*ast.SelectorExpr); ok && s.Sel.Name == "ReasonCode" {
			return // an evaluation's reason code: its deny codes are collected below
		}
		if s, ok := e.(*ast.SelectorExpr); ok && s.Sel.Name == "code" {
			if x, ok := s.X.(*ast.Ident); ok && x.Name == "scope" {
				scopeCodes = true // scope.code: any offScope, collected below
				return
			}
		}
		dyn[file+": "+text(e)] = true
	}
	type site struct {
		file string
		e    ast.Expr
	}
	var refusals, evalCodes, scopes []site
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(af, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CallExpr:
				name := ""
				switch fn := x.Fun.(type) {
				case *ast.SelectorExpr:
					name = fn.Sel.Name
				case *ast.Ident:
					name = fn.Name
				}
				switch {
				case name == "endDecisionTx" && len(x.Args) == 6:
					code(f, x.Args[4])
				case name == "endDecision" && len(x.Args) == 6:
					code(f, x.Args[3])
				case name == "refuse" && len(x.Args) >= 2: // issuer.go's refuse(code, format, ...), not optout.go's refuse(why)
					refusals = append(refusals, site{f, x.Args[0]})
				case name == "denyWith" && len(x.Args) > 0:
					evalCodes = append(evalCodes, site{f, x.Args[0]})
				}
			case *ast.CompositeLit:
				for _, el := range x.Elts {
					kv, ok := el.(*ast.KeyValueExpr)
					if !ok {
						continue
					}
					if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "Code" {
						if id, ok := x.Type.(*ast.Ident); ok && id.Name == "refusal" {
							refusals = append(refusals, site{f, kv.Value})
						}
					}
					if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "code" {
						if id, ok := x.Type.(*ast.Ident); ok && id.Name == "offScope" {
							scopes = append(scopes, site{f, kv.Value})
						}
					}
					if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "ReasonCode" {
						if _, ok := lit(kv.Value); ok {
							evalCodes = append(evalCodes, site{f, kv.Value})
						}
					}
				}
			case *ast.AssignStmt:
				for i, l := range x.Lhs {
					if s, ok := l.(*ast.SelectorExpr); ok && s.Sel.Name == "ReasonCode" && i < len(x.Rhs) {
						if _, ok := lit(x.Rhs[i]); ok {
							evalCodes = append(evalCodes, site{f, x.Rhs[i]})
						}
					}
				}
			case *ast.BasicLit:
				if s, ok := lit(x); ok {
					for _, m := range crossSQLReason.FindAllStringSubmatch(s, -1) {
						set[m[1]] = true
					}
				}
			}
			return true
		})
	}
	if refusalCodes {
		for _, s := range refusals {
			code(s.file, s.e)
		}
		for _, s := range evalCodes {
			code(s.file, s.e)
		}
	}
	if scopeCodes {
		for _, s := range scopes {
			code(s.file, s.e)
		}
	}
	for c := range set {
		codes = append(codes, c)
	}
	for d := range dyn {
		dynamic = append(dynamic, d)
	}
	slices.Sort(codes)
	slices.Sort(dynamic)
	return codes, dynamic
}
