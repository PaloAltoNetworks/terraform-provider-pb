// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package main

import "testing"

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
			tfType: "pb_sign_in_rule", genPkg: "resource_sign_in_rule",
		},
		{
			name: "single word",
			in:   "device",
			pkg:  "device", prefix: "Device", label: "Device",
			tfType: "pb_device", genPkg: "resource_device",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			d, err := build(options{Name: tc.in, Dir: "internal/resources"}, "resource_"+tc.in, "datasource_"+tc.in)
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

	d, err := build(options{Name: "sign_in_rule", Label: "Sign-In Rule"}, "resource_sign_in_rule", "")
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if d.Label != "Sign-In Rule" {
		t.Errorf("label = %q, want Sign-In Rule", d.Label)
	}
}

// A name in the wrong case would produce a package that does not match the
// generated one, so it is rejected rather than silently mangled.
func TestBuildRejectsBadNames(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"SignInRule", "sign-in-rule", "sign in rule", ""} {
		if _, err := build(options{Name: name}, "x", ""); err == nil {
			t.Errorf("build(%q) succeeded, want an error", name)
		}
	}
}
