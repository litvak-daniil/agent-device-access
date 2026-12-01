// Package archdoc keeps ARCHITECTURE.md tied to the code: every relative link in it names a file that exists, and
// every code reference, a link [`X.Y`](file.go) or [`module.function`](file.ts), names a function of that file.
package archdoc

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	link      = regexp.MustCompile(`\[([^\]]+)\]\(([^)\s#]+)[^)\s]*\)`)
	reference = regexp.MustCompile("^`(\\w+\\.\\w+)`$")
	function  = regexp.MustCompile(`\bfunction\s+(\w+)\(`)
)

func TestArchitectureNamesWhatExists(t *testing.T) {
	checked := 0
	for _, m := range link.FindAllStringSubmatch(string(read(t, "ARCHITECTURE.md")), -1) {
		ref, ext := reference.FindStringSubmatch(m[1]), filepath.Ext(m[2])
		if _, err := os.Stat(filepath.Join("../..", m[2])); strings.Contains(m[2], "://") {
			continue
		} else if err != nil {
			t.Errorf("ARCHITECTURE.md links %s, which does not exist", m[2])
		} else if ref != nil && (ext == ".go" || ext == ".ts") {
			checked++
			if !declared(t, m[2])[ref[1]] {
				t.Errorf("ARCHITECTURE.md names %s in %s, which declares no such function or method", ref[1], m[2])
			}
		}
	}
	if checked == 0 {
		t.Fatal("ARCHITECTURE.md holds no code reference [`X.Y`](file.go): the format changed, and this test checks nothing")
	}
}

// declared is every X.Y the file declares: in Go, package.Function and Type.Method (on T or *T); in TypeScript,
// module.function, the module being the file's base name.
func declared(t *testing.T, path string) map[string]bool {
	names := map[string]bool{}
	if module, ok := strings.CutSuffix(filepath.Base(path), ".ts"); ok {
		for _, m := range function.FindAllStringSubmatch(string(read(t, path)), -1) {
			names[module+"."+m[1]] = true
		}
		return names
	}
	file, err := parser.ParseFile(token.NewFileSet(), path, read(t, path), parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok {
			owner := file.Name.Name
			if fn.Recv != nil {
				recv := fn.Recv.List[0].Type
				if star, ok := recv.(*ast.StarExpr); ok {
					recv = star.X
				}
				ident, ok := recv.(*ast.Ident)
				if !ok {
					t.Fatalf("%s: a receiver of a kind this test does not read: %T", path, recv)
				}
				owner = ident.Name
			}
			names[owner+"."+fn.Name.Name] = true
		}
	}
	return names
}

func read(t *testing.T, path string) []byte {
	data, err := os.ReadFile(filepath.Join("../..", path))
	if err != nil {
		t.Fatal(err)
	}
	return data
}
