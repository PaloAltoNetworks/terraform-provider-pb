// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"go/format"
	"strings"
	"testing"
)

// The naming derivations are the part of pbgen that silently produces something
// that does not compile if it is wrong: a package name, a Go type prefix and a
// generated-package path all come from one snake_case argument.
func TestBuildNaming(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name                               string
		in                                 string
		pkg, prefix, label, tfType, genPkg string
	}{
		{
			name: "multi word",
			in:   "sign_in_rule",
			pkg:  "signinrule", prefix: "SignInRule", label: "Sign In Rule",
			tfType: "prismabrowser_sign_in_rule", genPkg: "resource_sign_in_rule",
		},
		{
			name: "single word",
			in:   "device",
			pkg:  "device", prefix: "Device", label: "Device",
			tfType: "prismabrowser_device", genPkg: "resource_device",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			d, err := build(spec{Name: tc.in, Dir: "internal/provider/resources"}, "resource_"+tc.in, "datasource_"+tc.in)
			if err != nil {
				t.Fatalf("build: %v", err)
			}
			for _, got := range []struct{ what, got, want string }{
				{"package", d.Package, tc.pkg},
				{"prefix", d.Prefix, tc.prefix},
				{"label", d.Label, tc.label},
				{"type name", d.TypeName, tc.tfType},
				{"generated package", d.GenPackage, tc.genPkg},
			} {
				if got.got != got.want {
					t.Errorf("%s = %q, want %q", got.what, got.got, got.want)
				}
			}
		})
	}
}

// An explicit label wins: "Sign In Rule" is not what the diagnostics should say.
func TestBuildLabelOverride(t *testing.T) {
	t.Parallel()

	d, err := build(spec{Name: "sign_in_rule", Label: "Sign-In Rule"}, "resource_sign_in_rule", "")
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if d.Label != "Sign-In Rule" {
		t.Errorf("label = %q, want Sign-In Rule", d.Label)
	}
}

// writeAll writes a template's output even when it does not parse, on the
// grounds that seeing the broken file is how the template gets fixed. That makes
// this the only thing standing between a bad template and a scaffold that does
// not compile.
func TestTemplatesParse(t *testing.T) {
	t.Parallel()

	for _, dir := range []string{"templates/resource", "templates/listdatasource"} {
		entries, err := templates.ReadDir(dir)
		if err != nil {
			t.Fatalf("reading %s: %v", dir, err)
		}
		for _, e := range entries {
			name := e.Name()
			if !strings.HasSuffix(name, ".go.tmpl") {
				continue
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				d, err := build(spec{
					Name: "sign_in_rule",
					Dir:  "internal/provider/resources",
				}, "resource_sign_in_rule", "datasource_sign_in_rule")
				if err != nil {
					t.Fatalf("build: %v", err)
				}
				d.DataSource = true

				rendered, err := render(dir+"/"+name, d)
				if err != nil {
					t.Fatalf("rendering %s: %v", name, err)
				}
				if _, err := format.Source(rendered); err != nil {
					t.Errorf("%s does not parse: %v\n\n%s", name, err, rendered)
				}
			})
		}
	}
}

// A name in the wrong case would produce a package that does not match the
// generated one, so it is rejected rather than silently mangled.
func TestBuildRejectsBadNames(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"SignInRule", "sign-in-rule", "sign in rule", ""} {
		if _, err := build(spec{Name: name}, "x", ""); err == nil {
			t.Errorf("build(%q) succeeded, want an error", name)
		}
	}
}
