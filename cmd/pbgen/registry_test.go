// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const registryFixture = `// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/resource"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/datasources/signinrules"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/resources/signinrule"
)

// A comment that must survive the edit.

var resources = []func() resource.Resource{
	signinrule.NewResource,
}

var dataSources = []func() datasource.DataSource{
	signinrule.NewDataSource,
	signinrules.NewDataSource,
}
`

func fakeRegistry(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "internal", "provider")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "registry.go"), []byte(registryFixture), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func readRegistry(t *testing.T, root string) string {
	t.Helper()
	b, err := os.ReadFile(registryPath(root))
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	// Whatever the edit did, the result has to be a valid Go file.
	if _, err := parser.ParseFile(token.NewFileSet(), "registry.go", src, parser.ParseComments); err != nil {
		t.Fatalf("registry no longer parses: %v\n\n%s", err, src)
	}
	return src
}

// A name that sorts before the existing entries has to land above them, not
// simply get appended. "Correct line" is the whole point of doing this with a
// parser rather than an echo >>.
func TestRegisterSortsIntoPlace(t *testing.T) {
	t.Parallel()
	root := fakeRegistry(t)

	added, err := register(root, registration{
		Import:     module + "/internal/resources/accessanddatarule",
		Package:    "accessanddatarule",
		Resource:   true,
		DataSource: true,
	})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if len(added) != 2 {
		t.Errorf("added = %v, want two entries", added)
	}

	src := readRegistry(t, root)
	assertOrder(t, src, "var resources", []string{"accessanddatarule.NewResource", "signinrule.NewResource"})
	assertOrder(t, src, "var dataSources", []string{
		"accessanddatarule.NewDataSource", "signinrule.NewDataSource", "signinrules.NewDataSource",
	})
	assertOrder(t, src, "import (", []string{
		"internal/datasources/signinrules",
		"internal/resources/accessanddatarule",
		"internal/resources/signinrule",
	})

	if !strings.Contains(src, "// A comment that must survive the edit.") {
		t.Error("the edit dropped a comment; splicing text should leave the rest of the file alone")
	}
}

// A name that sorts last is appended, which is the other end of the same code
// path and the one that gets the offset arithmetic wrong.
func TestRegisterAppendsLast(t *testing.T) {
	t.Parallel()
	root := fakeRegistry(t)

	if _, err := register(root, registration{
		Import:   module + "/internal/resources/usergroup",
		Package:  "usergroup",
		Resource: true,
	}); err != nil {
		t.Fatalf("register: %v", err)
	}

	src := readRegistry(t, root)
	assertOrder(t, src, "var resources", []string{"signinrule.NewResource", "usergroup.NewResource"})
}

// Re-running with --force must not duplicate anything.
func TestRegisterIsIdempotent(t *testing.T) {
	t.Parallel()
	root := fakeRegistry(t)

	r := registration{
		Import:     module + "/internal/resources/usergroup",
		Package:    "usergroup",
		Resource:   true,
		DataSource: true,
	}
	if _, err := register(root, r); err != nil {
		t.Fatalf("first register: %v", err)
	}
	added, err := register(root, r)
	if err != nil {
		t.Fatalf("second register: %v", err)
	}
	if len(added) != 0 {
		t.Errorf("second run added %v, want nothing", added)
	}

	src := readRegistry(t, root)
	if got := strings.Count(src, "usergroup.NewResource"); got != 1 {
		t.Errorf("usergroup.NewResource appears %d times, want 1", got)
	}
	if got := strings.Count(src, "internal/resources/usergroup"); got != 1 {
		t.Errorf("the import appears %d times, want 1", got)
	}
}

// A listing registers only as a data source.
func TestRegisterDataSourceOnly(t *testing.T) {
	t.Parallel()
	root := fakeRegistry(t)

	if _, err := register(root, registration{
		Import:     module + "/internal/datasources/usergroups",
		Package:    "usergroups",
		DataSource: true,
	}); err != nil {
		t.Fatalf("register: %v", err)
	}

	src := readRegistry(t, root)
	if !strings.Contains(src, "usergroups.NewDataSource") {
		t.Error("the data source was not registered")
	}
	if strings.Contains(src, "usergroups.NewResource") {
		t.Error("a listing must not be registered as a resource")
	}
}

// assertOrder checks the given strings appear after `section`, in order.
func assertOrder(t *testing.T, src, section string, want []string) {
	t.Helper()

	at := strings.Index(src, section)
	if at < 0 {
		t.Fatalf("no %q in:\n%s", section, src)
	}
	rest := src[at:]

	prev := 0
	for _, w := range want {
		i := strings.Index(rest, w)
		if i < 0 {
			t.Errorf("%q missing after %q:\n%s", w, section, src)
			return
		}
		if i < prev {
			t.Errorf("%q is out of order after %q:\n%s", w, section, src)
			return
		}
		prev = i
	}
}
