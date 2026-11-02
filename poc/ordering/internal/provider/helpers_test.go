// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider_test

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"example.com/terraform-provider-orderpoc/internal/mockapi"
	"example.com/terraform-provider-orderpoc/internal/provider"
)

var factories = map[string]func() (tfprotov6.ProviderServer, error){
	"orderpoc": providerserver.NewProtocol6WithError(provider.New("test")()),
}

func readFile(p string) (string, error) {
	b, err := os.ReadFile(p)
	return string(b), err
}

// The extension switch is removed with the mock API's extensions.
var positionsExt = []mockapi.Extension{mockapi.ExtPositions}

// actionFor is the action a test rule gets, by its name.
func actionFor(name string) string {
	if strings.HasPrefix(name, "block_") || strings.HasSuffix(name, "_deny") {
		return "block"
	}
	return "allow"
}

// env is one test's private mock API: a data file, the provider block that
// points at it, and a client for asserting on and tampering with it directly.
type env struct {
	file, callLog string
	client        *mockapi.Client
	// Extra provider block lines, e.g. "  page_size_cap = 2\n".
	extraProvider string
}

func newEnv(t *testing.T, ext ...mockapi.Extension) env {
	t.Helper()
	dir := t.TempDir()
	e := env{file: filepath.Join(dir, "data.json"), callLog: filepath.Join(dir, "calls.log")}
	c, err := mockapi.New(mockapi.Options{DataFile: e.file, Extensions: ext})
	if err != nil {
		t.Fatal(err)
	}
	e.client = c
	return e
}

func (e env) provider(ext ...mockapi.Extension) string {
	var quoted []string
	for _, x := range ext {
		quoted = append(quoted, fmt.Sprintf("%q", x))
	}
	return fmt.Sprintf("provider \"orderpoc\" {\n  data_file  = %q\n  call_log   = %q\n  extensions = [%s]\n%s}\n",
		e.file, e.callLog, strings.Join(quoted, ", "), e.extraProvider)
}

// order renders a live policy as "a,b,[S:x,y],c".
func (e env) order(policy string) (string, error) {
	p, err := e.client.Snapshot(policy)
	if err != nil {
		return "", err
	}
	var parts []string
	for _, it := range p.Items {
		if it.Section == nil {
			parts = append(parts, it.Rule.Name)
			continue
		}
		var rs []string
		for _, r := range it.Section.Rules {
			rs = append(rs, r.Name)
		}
		parts = append(parts, "["+it.Section.Name+":"+strings.Join(rs, ",")+"]")
	}
	return strings.Join(parts, ","), nil
}

func (e env) checkOrder(policy, want string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		got, err := e.order(policy)
		if err != nil {
			return err
		}
		if got != want {
			return fmt.Errorf("live order:\n  got  %s\n  want %s", got, want)
		}
		return nil
	}
}

// idOf finds a live item's id by name, anywhere in the policy.
func (e env) idOf(policy, name string) string {
	p, _ := e.client.Snapshot(policy)
	for _, it := range p.Items {
		if it.Name() == name {
			return it.ID()
		}
		if it.Section != nil {
			for _, r := range it.Section.Rules {
				if r.Name == name {
					return r.ID
				}
			}
		}
	}
	return ""
}

// keepsID records an item's id on its first call and fails if a later step
// gives the same name a different id: identity must survive edits and moves.
func (e env) keepsID(policy, name string, seen map[string]string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		id := e.idOf(policy, name)
		if id == "" {
			return fmt.Errorf("%s is not in the policy", name)
		}
		if prev, ok := seen[name]; ok && prev != id {
			return fmt.Errorf("%s changed id from %s to %s", name, prev, id)
		}
		seen[name] = id
		return nil
	}
}

// writes returns the write calls made since the log was last truncated.
func (e env) writes(t *testing.T) []string {
	t.Helper()
	raw, _ := readFile(e.callLog)
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(raw), "\n") {
		if l == "" || strings.Contains(l, `"op":"Get`) || strings.Contains(l, `"op":"List`) {
			continue
		}
		op := regexp.MustCompile(`"op":"(\w+)"`).FindStringSubmatch(l)[1]
		tier := regexp.MustCompile(`"tier":"(\w+)"`).FindStringSubmatch(l)[1]
		// A write the API rejected as concurrent changed nothing; it is the
		// cost of parallel applies.
		if strings.Contains(l, "another write to this policy is in progress") {
			continue
		}
		out = append(out, op+"/"+tier)
	}
	return out
}

// truncate is a PreConfig: each step's writes are then exactly what that
// step's apply did.
func (e env) truncate() func() { return func() { _ = os.WriteFile(e.callLog, nil, 0o644) } }

func (e env) checkWrites(t *testing.T, want ...string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		if got := e.writes(t); !reflect.DeepEqual(got, want) {
			return fmt.Errorf("API writes:\n  got  %v\n  want %v", got, want)
		}
		return nil
	}
}

func destroyLeavesEmpty(e env) resource.TestCheckFunc {
	return func(*terraform.State) error {
		if got, _ := e.order("web"); got != "" {
			return fmt.Errorf("destroy left %s", got)
		}
		return nil
	}
}
