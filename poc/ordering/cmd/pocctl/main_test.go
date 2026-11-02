// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"example.com/terraform-provider-orderpoc/internal/mockapi"
)

// pocctl runs one command against a data file and returns what it printed.
func pocctl(t *testing.T, file string, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := run(append([]string{"-data", file}, args...), &out)
	return strings.TrimSpace(out.String()), err
}

func must(t *testing.T, file string, args ...string) string {
	t.Helper()
	out, err := pocctl(t, file, args...)
	if err != nil {
		t.Fatalf("pocctl %v: %v", args, err)
	}
	return out
}

func TestPocctlBuildsReordersAndPrints(t *testing.T) {
	file := filepath.Join(t.TempDir(), "data.json")
	a := must(t, file, "create-rule", "web", "-description", "allow admins", "-action", "allow")
	s := must(t, file, "create-section", "web", "-description", "engineering")
	x := must(t, file, "create-rule", "web", "-description", "github", "-action", "allow", "-section", s)
	b := must(t, file, "create-rule", "web", "-description", "default deny", "-action", "block", "-disabled")

	list := must(t, file, "list", "web")
	for _, want := range []string{
		"0  rule     allow admins", "1  section  engineering", "2    rule   github", "3  rule     default deny  block (disabled)",
	} {
		if !strings.Contains(strings.Join(strings.Fields(list), " "), strings.Join(strings.Fields(want), " ")) {
			t.Errorf("list is missing %q:\n%s", want, list)
		}
	}

	// The section first, then both rules at the top level.
	must(t, file, "reorder-policy", "web", "section:"+s, "rule:"+x+"@"+s, "rule:"+b, "rule:"+a)
	c, _ := mockapi.New(mockapi.Options{DataFile: file})
	p, _ := c.Snapshot("web")
	var got []string
	for _, it := range p.Items {
		got = append(got, it.Description)
	}
	if strings.Join(got, ",") != "engineering,github,default deny,allow admins" {
		t.Errorf("got %v", got)
	}

	// A rule from the top level moves into the section.
	must(t, file, "reorder-section", "web", s, a, x)
	p, _ = c.Snapshot("web")
	if p.Items[1].Description != "allow admins" || p.Items[1].SectionID != s {
		t.Errorf("the rule did not move into the section: %+v", p.Items)
	}

	if err := run([]string{"-data", file, "reorder-policy", "web", "rule:" + a}, &bytes.Buffer{}); err == nil {
		t.Error("a reorder that leaves items out must fail")
	}
	if _, err := pocctl(t, file, "reorder-policy", "web", "nonsense"); err == nil {
		t.Error("a malformed entry must fail")
	}
	if got := must(t, file, "policies"); got != "web" {
		t.Errorf("policies: got %q", got)
	}
	must(t, file, "delete", "web", a)
	if _, err := pocctl(t, file, "delete", "web", s); err == nil {
		t.Error("a section that still has rules must not delete")
	}
}

func TestParseEntry(t *testing.T) {
	for in, want := range map[string]mockapi.PositionEntry{
		"section:S":  {Type: mockapi.TypeSection, ID: "S"},
		"rule:R":     {Type: mockapi.TypeRule, ID: "R"},
		"rule:R@S":   {Type: mockapi.TypeRule, ID: "R", SectionID: "S"},
		"rule:R@S@T": {Type: mockapi.TypeRule, ID: "R", SectionID: "S@T"},
	} {
		got, err := parseEntry(in)
		if err != nil || got != want {
			t.Errorf("%s: got %+v, %v, want %+v", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "rule", "rule:", "section:S@T", "thing:X"} {
		if _, err := parseEntry(bad); err == nil {
			t.Errorf("%q must be rejected", bad)
		}
	}
}
