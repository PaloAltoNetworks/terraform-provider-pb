// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
)

// attribute is one top-level attribute of a generated resource schema, carrying
// the two things the ModifyPlan scaffolding needs: where it sits on the model,
// and how to write its type.
type attribute struct {
	Name  string // scope, as the schema spells it
	Field string // Scope, the model field
	Type  string // gen.ScopeValue, or types.String — ready to paste
}

// planAttributes reports the attributes ModifyPlan should settle.
//
// Optional+Computed means the practitioner may set it and the server fills in
// the rest, so an unconfigured one can be held at the value it already has.
// Computed alone means the server owns it outright — an id, or a priority
// reassigned whenever the rule moves — and pinning one of those plans a stale
// value that the apply then contradicts. Those are skipped, and stay unknown.
//
// Only the top level is read. A nested attribute needs to know what the API
// does with it, which is the resource author's job and not something the schema
// says.
func planAttributes(genDir, prefix string) ([]attribute, error) {
	files, err := parseDir(genDir)
	if err != nil {
		return nil, err
	}

	owners := schemaOwnership(files, prefix+"ResourceSchema")
	fields := modelFields(files, prefix+"Model")

	var out []attribute
	for name, o := range owners {
		if !o.optional || !o.computed {
			continue
		}
		f, ok := fields[name]
		if !ok || f.typ == "" {
			continue
		}
		out = append(out, attribute{Name: name, Field: f.name, Type: f.typ})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func parseDir(dir string) ([]*ast.File, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", dir, err)
	}
	fset := token.NewFileSet()
	var out []*ast.File
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, e.Name()), nil, 0)
		if err != nil {
			return nil, fmt.Errorf("parsing %s: %w", e.Name(), err)
		}
		out = append(out, f)
	}
	return out, nil
}

type ownership struct{ optional, computed bool }

// schemaOwnership reads Optional and Computed off every top-level attribute of
// the generated schema function.
func schemaOwnership(files []*ast.File, fn string) map[string]ownership {
	out := map[string]ownership{}
	for _, f := range files {
		for _, decl := range f.Decls {
			d, ok := decl.(*ast.FuncDecl)
			if !ok || d.Name.Name != fn {
				continue
			}
			for _, kv := range attributeEntries(d) {
				name, ok := stringLit(kv.Key)
				if !ok {
					continue
				}
				lit, ok := kv.Value.(*ast.CompositeLit)
				if !ok {
					continue
				}
				out[name] = ownership{
					optional: isTrue(lit, "Optional"),
					computed: isTrue(lit, "Computed"),
				}
			}
		}
	}
	return out
}

// attributeEntries returns the entries of the Attributes map in the function's
// "return schema.Schema{Attributes: map[string]schema.Attribute{...}}".
func attributeEntries(fn *ast.FuncDecl) []*ast.KeyValueExpr {
	var returned *ast.CompositeLit
	ast.Inspect(fn, func(n ast.Node) bool {
		if returned != nil {
			return false
		}
		r, ok := n.(*ast.ReturnStmt)
		if !ok || len(r.Results) != 1 {
			return true
		}
		returned, _ = r.Results[0].(*ast.CompositeLit)
		return false
	})
	if returned == nil {
		return nil
	}

	for _, elt := range returned.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if key, ok := kv.Key.(*ast.Ident); !ok || key.Name != "Attributes" {
			continue
		}
		m, ok := kv.Value.(*ast.CompositeLit)
		if !ok {
			return nil
		}
		var out []*ast.KeyValueExpr
		for _, e := range m.Elts {
			if entry, ok := e.(*ast.KeyValueExpr); ok {
				out = append(out, entry)
			}
		}
		return out
	}
	return nil
}

func isTrue(lit *ast.CompositeLit, field string) bool {
	for _, elt := range lit.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if key, ok := kv.Key.(*ast.Ident); !ok || key.Name != field {
			continue
		}
		value, ok := kv.Value.(*ast.Ident)
		return ok && value.Name == "true"
	}
	return false
}

type modelField struct{ name, typ string }

// modelFields pairs each tfsdk tag on the generated model with its field name
// and its type.
func modelFields(files []*ast.File, name string) map[string]modelField {
	out := map[string]modelField{}
	for _, f := range files {
		for _, decl := range f.Decls {
			d, ok := decl.(*ast.GenDecl)
			if !ok || d.Tok != token.TYPE {
				continue
			}
			for _, spec := range d.Specs {
				ts, ok := spec.(*ast.TypeSpec)
				if !ok || ts.Name.Name != name {
					continue
				}
				st, ok := ts.Type.(*ast.StructType)
				if !ok {
					continue
				}
				for _, field := range st.Fields.List {
					if field.Tag == nil || len(field.Names) != 1 {
						continue
					}
					tag, err := strconv.Unquote(field.Tag.Value)
					if err != nil {
						continue
					}
					key := reflect.StructTag(tag).Get("tfsdk")
					if key == "" {
						continue
					}
					out[key] = modelField{name: field.Names[0].Name, typ: qualify(field.Type)}
				}
			}
		}
	}
	return out
}

// qualify writes a model field's type the way the scaffold imports it. A bare
// identifier is declared in the generated package and takes the gen alias; a
// selector such as types.String already names its package.
//
// Anything else returns "", and the attribute is dropped: a scaffold that does
// not compile is worse than one that leaves an attribute out.
func qualify(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.Ident:
		return "gen." + t.Name
	case *ast.SelectorExpr:
		pkg, ok := t.X.(*ast.Ident)
		if !ok || pkg.Name != "types" {
			return ""
		}
		return "types." + t.Sel.Name
	}
	return ""
}

func stringLit(e ast.Expr) (string, bool) {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	s, err := strconv.Unquote(lit.Value)
	return s, err == nil
}
