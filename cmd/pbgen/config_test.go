// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"os"
	"path/filepath"
	"testing"
)

const testConfig = `
resources:
  user_group:
    create:
      path: /v1/user-groups
      method: POST
    read:
      path: /v1/user-groups/{id}
      method: GET
  sign_in_rule:
    create:
      path: /v1/policy/sign-in/rules
      method: POST
  no_schema_yet:
    create:
      path: /v1/nope
      method: POST
  read_only_thing:
    read:
      path: /v1/read-only/{id}
      method: GET

data_sources:
  user_group:
    read:
      path: /v1/user-groups/{id}
      method: GET
  user_groups:
    read:
      path: /v1/user-groups
      method: GET
  sign_in_rules:
    read:
      path: /v1/policy/sign-in
      method: GET
`

// fakeTree builds a repository layout: which generated packages exist, and which
// packages are already implemented.
func fakeTree(t *testing.T, generated, resources, datasources []string) string {
	t.Helper()
	root := t.TempDir()

	if err := os.WriteFile(filepath.Join(root, "generator_config.yml"), []byte(testConfig), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, group := range []struct {
		under string
		names []string
	}{
		{filepath.Join("internal", "generated"), generated},
		{filepath.Join("internal", "provider", "resources"), resources},
		{filepath.Join("internal", "provider", "datasources"), datasources},
	} {
		for _, name := range group.names {
			if err := os.MkdirAll(filepath.Join(root, group.under, name), 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	return root
}

func TestTakeSurvey(t *testing.T) {
	t.Parallel()

	root := fakeTree(t,
		[]string{
			"resource_user_group", "resource_sign_in_rule", "resource_read_only_thing",
			"datasource_user_group", "datasource_user_groups", "datasource_sign_in_rules",
		},
		[]string{"signinrule"},  // sign_in_rule is already migrated
		[]string{"signinrules"}, // and so is its listing
	)

	cfg, err := loadGeneratorConfig(root)
	if err != nil {
		t.Fatalf("loading config: %v", err)
	}
	s := takeSurvey(root, cfg)

	// Offered: has a generated schema, has no package yet.
	if got := names(s.Resources); !equal(got, []string{"read_only_thing", "user_group"}) {
		t.Errorf("resources = %v, want [read_only_thing user_group]", got)
	}
	if got := names(s.Lists); !equal(got, []string{"user_groups"}) {
		t.Errorf("lists = %v, want [user_groups]", got)
	}

	// Already scaffolded, so absent from the menu.
	if !contains(s.Done, "sign_in_rule") || !contains(s.Done, "sign_in_rules") {
		t.Errorf("done = %v, want it to hold sign_in_rule and sign_in_rules", s.Done)
	}

	// In the config with no generated package: almost always a dropped resource.
	if !contains(s.Missing, "resource_no_schema_yet") {
		t.Errorf("missing = %v, want it to hold resource_no_schema_yet", s.Missing)
	}

	// A singular data source is scaffolded inside its resource's package, so it
	// must never be offered as a standalone listing.
	if contains(names(s.Lists), "user_group") {
		t.Error("user_group offered as a listing: an item endpoint is not a listing")
	}
	// It pairs with a resource, so it is not standalone either.
	if contains(s.Standalone, "user_group") {
		t.Error("user_group reported as standalone: it is scaffolded with its resource")
	}
}

// A singular data source with no matching resource has no template. It must be
// reported rather than dropped: a menu that silently omits work reads as
// "nothing left to do".
func TestSurveyReportsStandaloneDataSources(t *testing.T) {
	t.Parallel()

	const cfgWithOrphan = testConfig + `
  device:
    read:
      path: /v1/devices/{id}
      method: GET
`
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "generator_config.yml"), []byte(cfgWithOrphan), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg, err := loadGeneratorConfig(root)
	if err != nil {
		t.Fatalf("loading config: %v", err)
	}
	s := takeSurvey(root, cfg)

	if !contains(s.Standalone, "device") {
		t.Errorf("standalone = %v, want it to hold device", s.Standalone)
	}
	if contains(names(s.Lists), "device") {
		t.Error("device offered as a listing: /v1/devices/{id} is an item endpoint")
	}

	if err := os.MkdirAll(filepath.Join(root, "internal", "provider", "datasources", "device"), 0o755); err != nil {
		t.Fatal(err)
	}
	s = takeSurvey(root, cfg)
	if contains(s.Standalone, "device") || !contains(s.Done, "device") {
		t.Errorf("standalone = %v, done = %v, want device done once its package exists", s.Standalone, s.Done)
	}
}

func TestSurveyEndpoints(t *testing.T) {
	t.Parallel()

	root := fakeTree(t,
		[]string{"resource_user_group", "resource_read_only_thing", "datasource_user_groups"},
		nil, nil)
	cfg, err := loadGeneratorConfig(root)
	if err != nil {
		t.Fatalf("loading config: %v", err)
	}
	s := takeSurvey(root, cfg)

	want := map[string]string{
		// The create path: the collection, with no path parameter.
		"user_group": "/v1/user-groups",
		// No create in the config, so the read path with its parameter trimmed.
		"read_only_thing": "/v1/read-only",
	}
	for _, c := range s.Resources {
		if w, ok := want[c.Name]; ok && c.Endpoint != w {
			t.Errorf("%s endpoint = %q, want %q", c.Name, c.Endpoint, w)
		}
	}

	// HasDataSource drives whether the singular data source is offered at all.
	for _, c := range s.Resources {
		if c.Name == "user_group" && c.HasDataSource {
			t.Error("user_group reports a data source, but datasource_user_group was not created")
		}
	}
}

func names(cs []candidate) []string {
	out := make([]string, 0, len(cs))
	for _, c := range cs {
		out = append(out, c.Name)
	}
	return out
}

func contains(haystack []string, needle string) bool {
	for _, h := range haystack {
		if h == needle {
			return true
		}
	}
	return false
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
