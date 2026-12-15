package api

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

// countRouteCalls counts the a.route( calls in the package's non-test files.
func countRouteCalls(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	n := 0
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "route" {
				return true
			}
			if recv, ok := sel.X.(*ast.Ident); ok && recv.Name == "a" {
				n++
			}
			return true
		})
	}
	return n
}

func TestRoutesListsEveryPattern(t *testing.T) {
	a := New(Config{SetupCode: "setup-code-123456", InsecureCookies: true})
	a.Handler()
	routes := a.Routes()

	if want := countRouteCalls(t); len(routes) != want {
		t.Fatalf("Routes() has %d patterns, want %d (one per a.route call)", len(routes), want)
	}
	for _, p := range []string{"GET /api/hosts", "POST /api/login", "/api/"} {
		found := false
		for _, r := range routes {
			if r == p {
				found = true
			}
		}
		if !found {
			t.Errorf("Routes() is missing %q", p)
		}
	}
}
