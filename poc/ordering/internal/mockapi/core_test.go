// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package mockapi_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"example.com/terraform-provider-orderpoc/internal/mockapi"
)

const pol = "web-access"

func newClient(t *testing.T, ext ...mockapi.Extension) *mockapi.Client {
	t.Helper()
	c, err := mockapi.New(mockapi.Options{DataFile: filepath.Join(t.TempDir(), "data.json"), Extensions: ext})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func mustRule(t *testing.T, c *mockapi.Client, name string, at *mockapi.Placement) string {
	t.Helper()
	r, err := c.CreateRule(pol, mockapi.RuleInput{Name: name, Action: "allow", Enabled: true}, at)
	if err != nil {
		t.Fatalf("create rule %s: %v", name, err)
	}
	return r.ID
}

func mustSection(t *testing.T, c *mockapi.Client, name string, at *mockapi.Placement) string {
	t.Helper()
	s, err := c.CreateSection(pol, mockapi.SectionInput{Name: name}, at)
	if err != nil {
		t.Fatalf("create section %s: %v", name, err)
	}
	return s.ID
}

// order renders the policy as "a,b,[S:x,y],c" so tests read as the tree.
func order(t *testing.T, c *mockapi.Client) string {
	t.Helper()
	p, err := c.Snapshot(pol)
	if err != nil {
		t.Fatal(err)
	}
	var parts []string
	for _, it := range p.Items {
		if it.Section == nil {
			parts = append(parts, it.Rule.Name)
			continue
		}
		var rules []string
		for _, r := range it.Section.Rules {
			rules = append(rules, r.Name)
		}
		parts = append(parts, "["+it.Section.Name+":"+strings.Join(rules, ",")+"]")
	}
	return strings.Join(parts, ",")
}

func bottom() *mockapi.Placement { return &mockapi.Placement{Where: mockapi.Bottom} }

func TestCreateLandsAtTopByDefault(t *testing.T) {
	c := newClient(t)
	mustRule(t, c, "a", nil)
	mustRule(t, c, "b", nil)
	if got := order(t, c); got != "b,a" {
		t.Errorf("a create without placement lands at the top, as on the real API: got %s", got)
	}
}

func TestCreatePlacementDirective(t *testing.T) {
	c := newClient(t)
	a := mustRule(t, c, "a", bottom())
	mustRule(t, c, "c", bottom())
	mustRule(t, c, "b", &mockapi.Placement{Where: mockapi.After, Anchor: a})
	s := mustSection(t, c, "S", bottom())
	mustRule(t, c, "x", &mockapi.Placement{Where: mockapi.Bottom, SectionID: s})
	if got := order(t, c); got != "a,b,c,[S:x]" {
		t.Errorf("got %s", got)
	}
}

func TestIDsAreOpaqueAndTyped(t *testing.T) {
	c := newClient(t)
	r := mustRule(t, c, "a", nil)
	s := mustSection(t, c, "S", nil)
	if !strings.HasPrefix(r, "0RL") || !strings.HasPrefix(s, "0SR") || len(r) != 29 {
		t.Errorf("unexpected id shapes %q %q", r, s)
	}
}

func TestMoveBatchAppliesSequentially(t *testing.T) {
	c := newClient(t)
	a := mustRule(t, c, "a", bottom())
	b := mustRule(t, c, "b", bottom())
	s := mustSection(t, c, "S", bottom())

	// The second move anchors on a, which the first move just put in S.
	err := c.Move(pol, []mockapi.Move{
		{Subject: a, Target: mockapi.Placement{Where: mockapi.Top, SectionID: s}},
		{Subject: b, Target: mockapi.Placement{Where: mockapi.After, Anchor: a, SectionID: s}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := order(t, c); got != "[S:a,b]" {
		t.Errorf("got %s", got)
	}
}

func TestMoveBatchIsAtomic(t *testing.T) {
	c := newClient(t)
	a := mustRule(t, c, "a", bottom())
	mustRule(t, c, "b", bottom())
	before := order(t, c)

	err := c.Move(pol, []mockapi.Move{
		{Subject: a, Target: mockapi.Placement{Where: mockapi.Bottom}},
		{Subject: "0RLDOESNOTEXIST", Target: mockapi.Placement{Where: mockapi.Top}},
	})
	if !errors.Is(err, mockapi.ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
	if got := order(t, c); got != before {
		t.Errorf("a failed batch must change nothing: %s became %s", before, got)
	}
}

func TestMoveLimit(t *testing.T) {
	c := newClient(t)
	a := mustRule(t, c, "a", nil)
	moves := make([]mockapi.Move, mockapi.MaxMoves+1)
	for i := range moves {
		moves[i] = mockapi.Move{Subject: a, Target: mockapi.Placement{Where: mockapi.Top}}
	}
	if err := c.Move(pol, moves); !errors.Is(err, mockapi.ErrInvalid) {
		t.Errorf("want ErrInvalid past %d moves, got %v", mockapi.MaxMoves, err)
	}
}

func TestMovingSectionCarriesRules(t *testing.T) {
	c := newClient(t)
	mustRule(t, c, "a", bottom())
	s := mustSection(t, c, "S", bottom())
	mustRule(t, c, "x", &mockapi.Placement{Where: mockapi.Bottom, SectionID: s})
	if err := c.Move(pol, []mockapi.Move{{Subject: s, Target: mockapi.Placement{Where: mockapi.Top}}}); err != nil {
		t.Fatal(err)
	}
	if got := order(t, c); got != "[S:x],a" {
		t.Errorf("got %s", got)
	}
}

func TestSectionsCannotNest(t *testing.T) {
	c := newClient(t)
	s := mustSection(t, c, "S", nil)
	t2 := mustSection(t, c, "T", nil)
	err := c.Move(pol, []mockapi.Move{{Subject: t2, Target: mockapi.Placement{Where: mockapi.Top, SectionID: s}}})
	if !errors.Is(err, mockapi.ErrInvalid) {
		t.Errorf("want ErrInvalid, got %v", err)
	}
}

func TestAnchorMustBeInTargetContainer(t *testing.T) {
	c := newClient(t)
	a := mustRule(t, c, "a", bottom())
	s := mustSection(t, c, "S", bottom())
	b := mustRule(t, c, "b", bottom())
	err := c.Move(pol, []mockapi.Move{{Subject: b, Target: mockapi.Placement{Where: mockapi.After, Anchor: a, SectionID: s}}})
	if !errors.Is(err, mockapi.ErrInvalid) {
		t.Errorf("an anchor outside the target section must be rejected, got %v", err)
	}
}

func TestDeleteNonEmptySectionRejected(t *testing.T) {
	c := newClient(t)
	s := mustSection(t, c, "S", nil)
	mustRule(t, c, "x", &mockapi.Placement{Where: mockapi.Bottom, SectionID: s})
	if err := c.DeleteSection(pol, s); !errors.Is(err, mockapi.ErrSectionNotEmpty) {
		t.Fatalf("want ErrSectionNotEmpty, got %v", err)
	}
	if got := order(t, c); got != "[S:x]" {
		t.Errorf("a rejected delete must change nothing, got %s", got)
	}
}

func TestDeleteSectionReleasingRules(t *testing.T) {
	c := newClient(t, mockapi.ExtReleaseSectionRules)
	mustRule(t, c, "a", bottom())
	s := mustSection(t, c, "S", bottom())
	mustRule(t, c, "x", &mockapi.Placement{Where: mockapi.Bottom, SectionID: s})
	mustRule(t, c, "y", &mockapi.Placement{Where: mockapi.Bottom, SectionID: s})
	mustRule(t, c, "b", bottom())
	if err := c.DeleteSection(pol, s); err != nil {
		t.Fatal(err)
	}
	if got := order(t, c); got != "a,x,y,b" {
		t.Errorf("released rules take the section's place: got %s", got)
	}
}

func TestUpdateKeepsPlace(t *testing.T) {
	c := newClient(t)
	mustRule(t, c, "a", bottom())
	b := mustRule(t, c, "b", bottom())
	if _, err := c.UpdateRule(pol, b, mockapi.RuleInput{Name: "b2", Action: "block"}); err != nil {
		t.Fatal(err)
	}
	r, err := c.GetRule(pol, b)
	if err != nil {
		t.Fatal(err)
	}
	if r.Name != "b2" || r.Action != "block" || r.Enabled || r.Index != 2 {
		t.Errorf("got %+v", r)
	}
}

func TestValidation(t *testing.T) {
	c := newClient(t)
	if _, err := c.CreateRule(pol, mockapi.RuleInput{Name: "a", Action: "maybe"}, nil); !errors.Is(err, mockapi.ErrInvalid) {
		t.Errorf("bad action: %v", err)
	}
	if _, err := c.CreateRule(pol, mockapi.RuleInput{Action: "allow"}, nil); !errors.Is(err, mockapi.ErrInvalid) {
		t.Errorf("missing name: %v", err)
	}
	if _, err := mockapi.New(mockapi.Options{DataFile: "x", Extensions: []mockapi.Extension{"teleport"}}); !errors.Is(err, mockapi.ErrInvalid) {
		t.Errorf("unknown extension: %v", err)
	}
}

// rows pages through ListPolicy and returns every row.
func rows(t *testing.T, c *mockapi.Client) []mockapi.OrderEntry {
	t.Helper()
	var out []mockapi.OrderEntry
	cursor := ""
	for {
		page, err := c.ListPolicy(pol, cursor, mockapi.MaxPageSize)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, page.Items...)
		if !page.HasNextPage {
			return out
		}
		cursor = page.Cursor
	}
}

func TestListPolicyIsFlatWithSectionRefs(t *testing.T) {
	c := newClient(t)
	mustRule(t, c, "a", bottom())
	s := mustSection(t, c, "S", bottom())
	mustRule(t, c, "x", &mockapi.Placement{Where: mockapi.Bottom, SectionID: s})
	mustRule(t, c, "b", bottom())
	got := rows(t, c)
	want := []struct {
		name, typ string
		idx       int
		inSection bool
	}{{"a", "Rule", 1, false}, {"S", "Section", 2, false}, {"x", "Rule", 3, true}, {"b", "Rule", 4, false}}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i, w := range want {
		g := got[i]
		if g.Name != w.name || g.Type != w.typ || g.Index != w.idx || (g.SectionID != "") != w.inSection {
			t.Errorf("row %d: got %+v, want %+v", i, g, w)
		}
		if (g.Type == mockapi.TypeRule) != (g.Enabled != nil) {
			t.Errorf("row %d: only rules carry enabled, got %+v", i, g)
		}
	}
}

func TestListPolicyPages(t *testing.T) {
	c, _ := mockapi.New(mockapi.Options{DataFile: filepath.Join(t.TempDir(), "data.json"), PageSizeCap: 2})
	for _, n := range []string{"a", "b", "c", "d", "e"} {
		mustRule(t, c, n, bottom())
	}
	var names []string
	cursor, pages := "", 0
	for {
		page, err := c.ListPolicy(pol, cursor, 0)
		if err != nil {
			t.Fatal(err)
		}
		pages++
		if (pages == 1) != (page.TotalCount != nil) {
			t.Errorf("page %d: total count is reported on the first page only", pages)
		}
		if pages == 1 && *page.TotalCount != 5 {
			t.Errorf("total count: got %d", *page.TotalCount)
		}
		for _, r := range page.Items {
			names = append(names, r.Name)
		}
		if !page.HasNextPage {
			break
		}
		cursor = page.Cursor
	}
	if pages != 3 || strings.Join(names, ",") != "a,b,c,d,e" {
		t.Errorf("got %d pages: %v", pages, names)
	}
}

func TestListPolicyLimits(t *testing.T) {
	c := newClient(t)
	for _, limit := range []int{-1, mockapi.MaxPageSize + 1} {
		if _, err := c.ListPolicy(pol, "", limit); !errors.Is(err, mockapi.ErrInvalid) {
			t.Errorf("limit %d: got %v", limit, err)
		}
	}
	if _, err := c.ListPolicy(pol, "not-a-cursor", 0); !errors.Is(err, mockapi.ErrInvalid) {
		t.Errorf("bad cursor: got %v", err)
	}
}

// Listing carries no action, as the real rule summary carries no controls.
func TestListPolicyLeavesContentToGetRule(t *testing.T) {
	c := newClient(t)
	id := mustRule(t, c, "a", nil)
	raw, _ := json.Marshal(rows(t, c)[0])
	if strings.Contains(string(raw), "allow") {
		t.Errorf("listing row carries the action: %s", raw)
	}
	r, err := c.GetRule(pol, id)
	if err != nil || r.Action != "allow" {
		t.Errorf("got %+v, %v", r, err)
	}
}

// Persistence is the file itself: a second client on the same file sees the
// first one's writes, as a second process would.
func TestPersistsAcrossClients(t *testing.T) {
	file := filepath.Join(t.TempDir(), "data.json")
	c1, _ := mockapi.New(mockapi.Options{DataFile: file})
	if _, err := c1.CreateRule(pol, mockapi.RuleInput{Name: "a", Action: "allow"}, nil); err != nil {
		t.Fatal(err)
	}
	c2, _ := mockapi.New(mockapi.Options{DataFile: file})
	p, err := c2.Snapshot(pol)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Items) != 1 || p.Items[0].Rule.Name != "a" {
		t.Errorf("got %+v", p.Items)
	}
}

func TestConcurrentWriteRejected(t *testing.T) {
	file := filepath.Join(t.TempDir(), "data.json")
	slow, _ := mockapi.New(mockapi.Options{DataFile: file, WriteDelay: 300 * time.Millisecond})
	fast, _ := mockapi.New(mockapi.Options{DataFile: file})

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if _, err := slow.CreateRule(pol, mockapi.RuleInput{Name: "slow", Action: "allow"}, nil); err != nil {
			t.Errorf("first writer: %v", err)
		}
	}()
	time.Sleep(100 * time.Millisecond)
	_, err := fast.CreateRule(pol, mockapi.RuleInput{Name: "fast", Action: "allow"}, nil)
	wg.Wait()
	if !errors.Is(err, mockapi.ErrConcurrentWrite) {
		t.Fatalf("a write during another write to the same policy must be rejected, got %v", err)
	}

	// A different policy is not blocked, and neither are reads.
	other, _ := mockapi.New(mockapi.Options{DataFile: file, WriteDelay: 300 * time.Millisecond})
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = other.CreateRule(pol, mockapi.RuleInput{Name: "slow2", Action: "allow"}, nil)
	}()
	time.Sleep(100 * time.Millisecond)
	if _, err := fast.CreateRule("another-policy", mockapi.RuleInput{Name: "x", Action: "allow"}, nil); err != nil {
		t.Errorf("another policy must not be blocked: %v", err)
	}
	if _, err := fast.ListPolicy(pol, "", 0); err != nil {
		t.Errorf("reads must not be blocked: %v", err)
	}
	wg.Wait()
}

func TestAllowConcurrentWrites(t *testing.T) {
	file := filepath.Join(t.TempDir(), "data.json")
	slow, _ := mockapi.New(mockapi.Options{DataFile: file, WriteDelay: 300 * time.Millisecond, AllowConcurrentWrites: true})
	fast, _ := mockapi.New(mockapi.Options{DataFile: file, AllowConcurrentWrites: true})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = slow.CreateRule(pol, mockapi.RuleInput{Name: "slow", Action: "allow"}, nil)
	}()
	time.Sleep(100 * time.Millisecond)
	if _, err := fast.CreateRule(pol, mockapi.RuleInput{Name: "fast", Action: "allow"}, nil); err != nil {
		t.Errorf("got %v", err)
	}
	wg.Wait()
	p, _ := fast.Snapshot(pol)
	if len(p.Items) != 2 {
		t.Errorf("both writes must survive, got %d items", len(p.Items))
	}
}

func TestCallLogTagsTiers(t *testing.T) {
	dir := t.TempDir()
	logFile := filepath.Join(dir, "calls.log")
	c, _ := mockapi.New(mockapi.Options{DataFile: filepath.Join(dir, "data.json"), CallLog: logFile, Extensions: []mockapi.Extension{mockapi.ExtPositions}})
	_, _ = c.CreateRule(pol, mockapi.RuleInput{Name: "a", Action: "allow"}, nil)
	p := int64(10)
	_, _ = c.CreateRuleAt("positioned", mockapi.RuleInput{Name: "b", Action: "allow"}, "", &p)

	raw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 ||
		!strings.Contains(lines[0], `"op":"CreateRule"`) || !strings.Contains(lines[0], `"tier":"core"`) ||
		!strings.Contains(lines[1], `"op":"CreateRuleAt"`) || !strings.Contains(lines[1], `"tier":"extension"`) {
		t.Errorf("got:\n%s", raw)
	}
}
