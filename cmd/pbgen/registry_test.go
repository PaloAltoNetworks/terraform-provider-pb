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

// pbgen only touches the marked regions; everything else in the fixture is here
// to prove it survives.

const registryFixture = `// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/resource"

	// pbgen:begin imports
	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/datasources/signinrules"
	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/resources/signinrule"
	// pbgen:end imports
)

// A comment that must survive the edit.

var resources = []func() resource.Resource{
	// pbgen:begin resources
	signinrule.NewResource,
	// pbgen:end resources
}

var dataSources = []func() datasource.DataSource{
	// pbgen:begin dataSources
	signinrule.NewDataSource,
	signinrules.NewDataSource,
	// pbgen:end dataSources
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
// simply get appended — "in the correct line" is the point.
func TestRegisterSortsIntoPlace(t *testing.T) {
	t.Parallel()
	root := fakeRegistry(t)

	added, err := register(root, registration{
		Import:     module + "/internal/provider/resources/accessanddatarule",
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
		"internal/provider/datasources/signinrules",
		"internal/provider/resources/accessanddatarule",
		"internal/provider/resources/signinrule",
	})

	if !strings.Contains(src, "// A comment that must survive the edit.") {
		t.Error("the edit dropped a comment; only the marked regions should change")
	}
	for _, marker := range []string{
		"// pbgen:begin imports", "// pbgen:end imports",
		"// pbgen:begin resources", "// pbgen:end resources",
		"// pbgen:begin dataSources", "// pbgen:end dataSources",
	} {
		if strings.Count(src, marker) != 1 {
			t.Errorf("marker %q appears %d times, want 1", marker, strings.Count(src, marker))
		}
	}
}

// A missing marker is a clear error naming what to add, not a silent no-op.
func TestRegisterWithoutMarkers(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	dir := filepath.Join(root, "internal", "provider")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	unmarked := strings.ReplaceAll(registryFixture, "\t// pbgen:begin resources\n", "")
	if err := os.WriteFile(filepath.Join(dir, "registry.go"), []byte(unmarked), 0o644); err != nil {
		t.Fatal(err)
	}

	_, err := register(root, registration{
		Import:   module + "/internal/provider/resources/usergroup",
		Package:  "usergroup",
		Resource: true,
	})
	if err == nil {
		t.Fatal("expected an error when the resources marker is missing")
	}
	if !strings.Contains(err.Error(), "pbgen:begin resources") {
		t.Errorf("error does not name the missing marker: %v", err)
	}
}

// A name that sorts last is appended: the other end of the same code path.
func TestRegisterAppendsLast(t *testing.T) {
	t.Parallel()
	root := fakeRegistry(t)

	if _, err := register(root, registration{
		Import:   module + "/internal/provider/resources/usergroup",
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
		Import:     module + "/internal/provider/resources/usergroup",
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
	if got := strings.Count(src, "internal/provider/resources/usergroup"); got != 1 {
		t.Errorf("the import appears %d times, want 1", got)
	}
}

// A listing registers only as a data source.
func TestRegisterDataSourceOnly(t *testing.T) {
	t.Parallel()
	root := fakeRegistry(t)

	if _, err := register(root, registration{
		Import:     module + "/internal/provider/datasources/usergroups",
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
