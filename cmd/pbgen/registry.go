// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Registering a scaffolded package is the one edit that falls outside its own
// directory, so pbgen makes it rather than leaving a step to remember.
//
// The file is located by parsing and edited by splicing text at the offsets the
// parse reports. Rewriting it from the AST would reflow the whole file and move
// the comments; this leaves every byte alone except the lines being inserted.
// gofmt runs afterwards, so alignment and import grouping come out right.

type registration struct {
	Import     string // full import path
	Package    string // signinrule
	Resource   bool   // add to the resources slice
	DataSource bool   // add to the dataSources slice
}

func registryPath(root string) string {
	return filepath.Join(root, "internal", "provider", "registry.go")
}

// register adds the constructors to internal/provider/registry.go, in order. It
// is a no-op for anything already present, so re-running with --force does not
// duplicate entries.
func register(root string, r registration) ([]string, error) {
	path := registryPath(root)
	src, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading registry: %w", err)
	}

	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, src, parser.ParseComments)
	if err != nil {
		return nil, fmt.Errorf("parsing registry: %w", err)
	}

	offset := func(p token.Pos) int { return fset.Position(p).Offset }

	var edits []edit
	var added []string

	if ins, ok := importEdit(file, offset, r.Import); ok {
		edits = append(edits, ins)
	}
	if r.Resource {
		entry := r.Package + ".NewResource"
		if ins, ok := sliceEdit(file, offset, "resources", entry); ok {
			edits = append(edits, ins)
			added = append(added, entry)
		}
	}
	if r.DataSource {
		entry := r.Package + ".NewDataSource"
		if ins, ok := sliceEdit(file, offset, "dataSources", entry); ok {
			edits = append(edits, ins)
			added = append(added, entry)
		}
	}
	if len(edits) == 0 {
		return nil, nil
	}

	out := apply(src, edits)
	formatted, err := format.Source(out)
	if err != nil {
		return nil, fmt.Errorf("registry did not parse after editing: %w", err)
	}
	if err := os.WriteFile(path, formatted, 0o644); err != nil {
		return nil, fmt.Errorf("writing registry: %w", err)
	}
	return added, nil
}

type edit struct {
	at   int
	text string
}

// apply splices the edits in, working backwards so earlier offsets stay valid.
func apply(src []byte, edits []edit) []byte {
	sort.Slice(edits, func(i, j int) bool { return edits[i].at > edits[j].at })
	out := src
	for _, e := range edits {
		out = append(out[:e.at:e.at], append([]byte(e.text), out[e.at:]...)...)
	}
	return out
}

// importEdit inserts an import among the project's own, in sorted order. The
// project imports are the group whose paths start with the module path; the
// third-party group above them is left alone.
func importEdit(file *ast.File, offset func(token.Pos) int, path string) (edit, bool) {
	var (
		local []*ast.ImportSpec
		block *ast.GenDecl
	)
	for _, d := range file.Decls {
		gen, ok := d.(*ast.GenDecl)
		if !ok || gen.Tok != token.IMPORT {
			continue
		}
		block = gen
		for _, s := range gen.Specs {
			spec, ok := s.(*ast.ImportSpec)
			if !ok {
				continue
			}
			value, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				continue
			}
			if value == path {
				return edit{}, false // already imported
			}
			if strings.HasPrefix(value, module+"/") {
				local = append(local, spec)
			}
		}
	}
	if block == nil {
		return edit{}, false
	}

	line := "\t" + strconv.Quote(path) + "\n"

	for _, spec := range local {
		value, _ := strconv.Unquote(spec.Path.Value)
		if value > path {
			// Back up over the one tab every spec in a grouped block carries,
			// so the insertion lands at the start of the line.
			return edit{at: offset(spec.Pos()) - 1, text: line}, true
		}
	}
	if len(local) > 0 {
		// After the last project import.
		last := local[len(local)-1]
		return edit{at: offset(last.End()) + 1, text: line}, true
	}
	// No project imports yet: open a group before the closing paren.
	return edit{at: offset(block.Rparen), text: "\n" + line}, true
}

// sliceEdit inserts an entry into a top-level slice literal, keeping it sorted.
func sliceEdit(file *ast.File, offset func(token.Pos) int, varName, entry string) (edit, bool) {
	lit := sliceLiteral(file, varName)
	if lit == nil {
		return edit{}, false
	}

	line := "\t" + entry + ",\n"

	for _, el := range lit.Elts {
		if selectorName(el) == entry {
			return edit{}, false // already registered
		}
	}
	for _, el := range lit.Elts {
		if selectorName(el) > entry {
			return edit{at: offset(el.Pos()) - 1, text: line}, true
		}
	}
	if len(lit.Elts) > 0 {
		last := lit.Elts[len(lit.Elts)-1]
		// Past the trailing comma and newline of the last element.
		return edit{at: offset(last.End()) + 2, text: line}, true
	}
	return edit{at: offset(lit.Lbrace) + 1, text: "\n" + line}, true
}

func sliceLiteral(file *ast.File, varName string) *ast.CompositeLit {
	for _, d := range file.Decls {
		gen, ok := d.(*ast.GenDecl)
		if !ok || gen.Tok != token.VAR {
			continue
		}
		for _, s := range gen.Specs {
			spec, ok := s.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, name := range spec.Names {
				if name.Name != varName || i >= len(spec.Values) {
					continue
				}
				if lit, ok := spec.Values[i].(*ast.CompositeLit); ok {
					return lit
				}
			}
		}
	}
	return nil
}

// selectorName prints a selector expression as pkg.Name.
func selectorName(e ast.Expr) string {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	ident, ok := sel.X.(*ast.Ident)
	if !ok {
		return ""
	}
	return ident.Name + "." + sel.Sel.Name
}
