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

type testEnv struct {
	*mockapi.Client
	file string
}

func newEnv(t *testing.T) testEnv {
	t.Helper()
	file := filepath.Join(t.TempDir(), "data.json")
	c, err := mockapi.New(mockapi.Options{DataFile: file})
	if err != nil {
		t.Fatal(err)
	}
	return testEnv{c, file}
}

func newClient(t *testing.T) *mockapi.Client { return newEnv(t).Client }

// mustRule creates a rule at the end of sectionID ("" is the top level).
func mustRule(t *testing.T, c *mockapi.Client, description, sectionID string) string {
	t.Helper()
	r, err := c.CreateRule(pol, mockapi.RuleInput{Description: description, Action: "allow", Enabled: true}, sectionID)
	if err != nil {
		t.Fatalf("create rule %s: %v", description, err)
	}
	return r.ID
}

func mustSection(t *testing.T, c *mockapi.Client, description string) string {
	t.Helper()
	s, err := c.CreateSection(pol, mockapi.SectionInput{Description: description})
	if err != nil {
		t.Fatalf("create section %s: %v", description, err)
	}
	return s.ID
}

func ruleEnt(id, sectionID string) mockapi.PositionEntry {
	return mockapi.PositionEntry{Type: mockapi.TypeRule, ID: id, SectionID: sectionID}
}

func secEnt(id string) mockapi.PositionEntry {
	return mockapi.PositionEntry{Type: mockapi.TypeSection, ID: id}
}

// order renders the policy as "a,b,[S:x,y],c" so tests read as the tree. It
// also checks what every write must leave behind: positions are the indexes, 0
// based and tight, and a section's rules follow it directly.
func order(t *testing.T, c *mockapi.Client) string {
	t.Helper()
	p, err := c.Snapshot(pol)
	if err != nil {
		t.Fatal(err)
	}
	var parts, inSection []string
	open, openID := "", ""
	flush := func() {
		if open != "" {
			parts = append(parts, "["+open+":"+strings.Join(inSection, ",")+"]")
		}
		open, openID, inSection = "", "", nil
	}
	for i, it := range p.Items {
		if it.Position != i {
			t.Errorf("item %q is at index %d but has position %d", it.Description, i, it.Position)
		}
		switch {
		case it.Type == mockapi.TypeSection:
			flush()
			open, openID = it.Description, it.ID
		case it.SectionID == "":
			flush()
			parts = append(parts, it.Description)
		default:
			if it.SectionID != openID {
				t.Errorf("rule %q says section %q, but the section above it is %q", it.Description, it.SectionID, openID)
			}
			inSection = append(inSection, it.Description)
		}
	}
	flush()
	return strings.Join(parts, ",")
}

func TestCreateAppendsToItsContainer(t *testing.T) {
	c := newClient(t)
	mustRule(t, c, "a", "")
	s := mustSection(t, c, "S")
	mustRule(t, c, "x", s)
	mustRule(t, c, "c", "")
	mustRule(t, c, "y", s)
	if got := order(t, c); got != "a,[S:x,y],c" {
		t.Errorf("a rule goes at the end of its container, a section at the end of the policy: got %s", got)
	}
}

func TestPositionsAreGlobalAndZeroBased(t *testing.T) {
	c := newClient(t)
	mustRule(t, c, "a", "")
	s := mustSection(t, c, "S")
	mustRule(t, c, "x", s)
	mustRule(t, c, "y", s)
	mustRule(t, c, "b", "")
	p, err := c.Snapshot(pol)
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		description, typ string
		inSection        bool
	}{{"a", "Rule", false}, {"S", "Section", false}, {"x", "Rule", true}, {"y", "Rule", true}, {"b", "Rule", false}}
	if len(p.Items) != len(want) {
		t.Fatalf("got %+v", p.Items)
	}
	for i, w := range want {
		g := p.Items[i]
		if g.Description != w.description || g.Type != w.typ || g.Position != i || (g.SectionID != "") != w.inSection {
			t.Errorf("item %d: got %+v, want %+v", i, g, w)
		}
	}
}

func TestIDsAreOpaqueAndTyped(t *testing.T) {
	c := newClient(t)
	r, s := mustRule(t, c, "a", ""), mustSection(t, c, "S")
	if !strings.HasPrefix(r, "0RL") || !strings.HasPrefix(s, "0SR") || len(r) != 29 || len(s) != 29 {
		t.Errorf("got %q and %q", r, s)
	}
}

func TestDescriptionsNeedNotBeUnique(t *testing.T) {
	c := newClient(t)
	mustRule(t, c, "same", "")
	mustRule(t, c, "same", "")
	s := mustSection(t, c, "same")
	mustSection(t, c, "same")
	mustRule(t, c, "same", s)
	if got := order(t, c); got != "same,same,[same:same],[same:]" {
		t.Errorf("got %s", got)
	}
}

func TestCreateRuleInUnknownSection(t *testing.T) {
	c := newClient(t)
	a := mustRule(t, c, "a", "")
	_, err := c.CreateRule(pol, mockapi.RuleInput{Description: "x", Action: "allow"}, "nope")
	if !errors.Is(err, mockapi.ErrNotFound) {
		t.Errorf("unknown section: got %v", err)
	}
	if _, err := c.CreateRule(pol, mockapi.RuleInput{Description: "x", Action: "allow"}, a); !errors.Is(err, mockapi.ErrNotFound) {
		t.Errorf("a rule is not a section: got %v", err)
	}
}

func TestReorderPolicyReorders(t *testing.T) {
	c := newClient(t)
	a, b := mustRule(t, c, "a", ""), mustRule(t, c, "b", "")
	s := mustSection(t, c, "S")
	x := mustRule(t, c, "x", s)
	if err := c.ReorderPolicy(pol, []mockapi.PositionEntry{secEnt(s), ruleEnt(x, s), ruleEnt(b, ""), ruleEnt(a, "")}); err != nil {
		t.Fatal(err)
	}
	if got := order(t, c); got != "[S:x],b,a" {
		t.Errorf("got %s", got)
	}
	// What an item is does not change, only where it is.
	r, err := c.GetRule(pol, x)
	if err != nil || r.Description != "x" || r.Action != "allow" || !r.IsEnabled() || r.SectionID != s || r.Position != 1 {
		t.Errorf("got %+v, %v", r, err)
	}
}

func TestReorderPolicyMovesRulesBetweenSections(t *testing.T) {
	c := newClient(t)
	s1, s2 := mustSection(t, c, "S1"), mustSection(t, c, "S2")
	x, y := mustRule(t, c, "x", s1), mustRule(t, c, "y", s2)
	if err := c.ReorderPolicy(pol, []mockapi.PositionEntry{secEnt(s1), secEnt(s2), ruleEnt(y, s2), ruleEnt(x, s2)}); err != nil {
		t.Fatal(err)
	}
	if got := order(t, c); got != "[S1:],[S2:y,x]" {
		t.Errorf("into another section: got %s", got)
	}
	if err := c.ReorderPolicy(pol, []mockapi.PositionEntry{secEnt(s1), secEnt(s2), ruleEnt(y, s2), ruleEnt(x, "")}); err != nil {
		t.Fatal(err)
	}
	if got := order(t, c); got != "[S1:],[S2:y],x" {
		t.Errorf("out to the top level: got %s", got)
	}
}

func TestReorderPolicyRejects(t *testing.T) {
	c := newClient(t)
	a := mustRule(t, c, "a", "")
	s := mustSection(t, c, "S")
	x := mustRule(t, c, "x", s)
	b := mustRule(t, c, "b", "")
	const before = "a,[S:x],b"

	cases := []struct {
		name    string
		entries []mockapi.PositionEntry
		want    error
	}{
		{"an item missing", []mockapi.PositionEntry{ruleEnt(a, ""), secEnt(s), ruleEnt(x, s)}, mockapi.ErrOrderMismatch},
		{"an extra id that is not in the policy", []mockapi.PositionEntry{ruleEnt(a, ""), secEnt(s), ruleEnt(x, s), ruleEnt(b, ""), ruleEnt("nope", "")}, mockapi.ErrOrderMismatch},
		{"an id replacing a real one", []mockapi.PositionEntry{ruleEnt(a, ""), secEnt(s), ruleEnt(x, s), ruleEnt("nope", "")}, mockapi.ErrOrderMismatch},
		{"an item twice", []mockapi.PositionEntry{ruleEnt(a, ""), ruleEnt(a, ""), secEnt(s), ruleEnt(x, s)}, mockapi.ErrInvalid},
		{"a rule typed as a section", []mockapi.PositionEntry{secEnt(a), secEnt(s), ruleEnt(x, s), ruleEnt(b, "")}, mockapi.ErrInvalid},
		{"a section typed as a rule", []mockapi.PositionEntry{ruleEnt(a, ""), ruleEnt(s, ""), ruleEnt(x, ""), ruleEnt(b, "")}, mockapi.ErrInvalid},
		{"a rule apart from its section", []mockapi.PositionEntry{secEnt(s), ruleEnt(a, ""), ruleEnt(x, s), ruleEnt(b, "")}, mockapi.ErrInvalid},
		{"a rule before its section", []mockapi.PositionEntry{ruleEnt(x, s), secEnt(s), ruleEnt(a, ""), ruleEnt(b, "")}, mockapi.ErrInvalid},
		{"a section that does not exist", []mockapi.PositionEntry{ruleEnt(a, ""), secEnt(s), ruleEnt(x, "nope"), ruleEnt(b, "")}, mockapi.ErrInvalid},
		{"a section inside a section", []mockapi.PositionEntry{ruleEnt(a, ""), {Type: mockapi.TypeSection, ID: s, SectionID: s}, ruleEnt(x, s), ruleEnt(b, "")}, mockapi.ErrInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := c.ReorderPolicy(pol, tc.entries); !errors.Is(err, tc.want) {
				t.Errorf("got %v, want %v", err, tc.want)
			}
			if got := order(t, c); got != before {
				t.Errorf("a rejected reorder changed the policy: got %s", got)
			}
		})
	}
}

func TestReorderPolicyAsksForEveryItem(t *testing.T) {
	c := newClient(t)
	a := mustRule(t, c, "a", "")
	b := mustRule(t, c, "b", "")
	// A policy someone else changed since it was read: b is gone, c is new.
	if err := c.DeleteRule(pol, b); err != nil {
		t.Fatal(err)
	}
	cc := mustRule(t, c, "c", "")
	err := c.ReorderPolicy(pol, []mockapi.PositionEntry{ruleEnt(b, ""), ruleEnt(a, "")})
	if !errors.Is(err, mockapi.ErrOrderMismatch) || !strings.Contains(err.Error(), b) || !strings.Contains(err.Error(), cc) {
		t.Errorf("a stale order is a mismatch that names both ids: got %v", err)
	}
}

func TestReorderSection(t *testing.T) {
	c := newClient(t)
	mustRule(t, c, "a", "")
	s := mustSection(t, c, "S")
	x, y := mustRule(t, c, "x", s), mustRule(t, c, "y", s)
	z := mustRule(t, c, "z", "")

	if err := c.ReorderSection(pol, s, []string{y, x}); err != nil {
		t.Fatal(err)
	}
	if got := order(t, c); got != "a,[S:y,x],z" {
		t.Errorf("reorder: got %s", got)
	}

	if err := c.ReorderSection(pol, s, []string{y, z, x}); err != nil {
		t.Fatal(err)
	}
	if got := order(t, c); got != "a,[S:y,z,x]" {
		t.Errorf("a rule from the top level moves in: got %s", got)
	}
	if r, _ := c.GetRule(pol, z); r.SectionID != s {
		t.Errorf("the rule that moved in is in the section: got %+v", r)
	}

	s2 := mustSection(t, c, "S2")
	w := mustRule(t, c, "w", s2)
	if err := c.ReorderSection(pol, s, []string{w, y, z, x}); err != nil {
		t.Fatal(err)
	}
	if got := order(t, c); got != "a,[S:w,y,z,x],[S2:]" {
		t.Errorf("a rule from another section moves in: got %s", got)
	}
}

func TestReorderSectionRejects(t *testing.T) {
	c := newClient(t)
	mustRule(t, c, "a", "")
	s := mustSection(t, c, "S")
	x, y := mustRule(t, c, "x", s), mustRule(t, c, "y", s)
	const before = "a,[S:x,y]"

	cases := []struct {
		name    string
		section string
		ids     []string
		want    error
	}{
		{"a rule of the section left out", s, []string{x}, mockapi.ErrOrderMismatch},
		{"an empty list for a section with rules", s, nil, mockapi.ErrOrderMismatch},
		{"a rule that does not exist", s, []string{x, y, "nope"}, mockapi.ErrNotFound},
		{"a section in the list", s, []string{x, y, s}, mockapi.ErrInvalid},
		{"a rule twice", s, []string{x, y, x}, mockapi.ErrInvalid},
		{"a section that does not exist", "nope", []string{x, y}, mockapi.ErrNotFound},
		{"a rule given as the section", x, []string{y}, mockapi.ErrNotFound},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := c.ReorderSection(pol, tc.section, tc.ids); !errors.Is(err, tc.want) {
				t.Errorf("got %v, want %v", err, tc.want)
			}
			if got := order(t, c); got != before {
				t.Errorf("a rejected reorder changed the policy: got %s", got)
			}
		})
	}
}

func TestRejectedWriteLeavesTheFileUntouched(t *testing.T) {
	e := newEnv(t)
	a := mustRule(t, e.Client, "a", "")
	before, _ := os.ReadFile(e.file)
	_ = e.ReorderPolicy(pol, []mockapi.PositionEntry{ruleEnt(a, ""), ruleEnt("nope", "")})
	_ = e.ReorderSection(pol, "nope", nil)
	_, _ = e.CreateRule(pol, mockapi.RuleInput{Action: "allow"}, "")
	after, _ := os.ReadFile(e.file)
	if string(before) != string(after) {
		t.Errorf("a rejected call changed the data file:\n%s\n%s", before, after)
	}
}

func TestDeleteNonEmptySectionRejected(t *testing.T) {
	c := newClient(t)
	s := mustSection(t, c, "S")
	x := mustRule(t, c, "x", s)
	if err := c.DeleteSection(pol, s); !errors.Is(err, mockapi.ErrSectionNotEmpty) {
		t.Fatalf("got %v", err)
	}
	if got := order(t, c); got != "[S:x]" {
		t.Errorf("a rejected delete changed the policy: got %s", got)
	}
	if err := c.DeleteRule(pol, x); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteSection(pol, s); err != nil {
		t.Errorf("an empty section deletes: got %v", err)
	}
	if got := order(t, c); got != "" {
		t.Errorf("got %s", got)
	}
}

func TestDeleteRenumbers(t *testing.T) {
	c := newClient(t)
	mustRule(t, c, "a", "")
	b := mustRule(t, c, "b", "")
	mustRule(t, c, "c", "")
	if err := c.DeleteRule(pol, b); err != nil {
		t.Fatal(err)
	}
	if got := order(t, c); got != "a,c" {
		t.Errorf("positions stay tight after a delete: got %s", got)
	}
}

func TestUpdateKeepsPlace(t *testing.T) {
	c := newClient(t)
	mustRule(t, c, "a", "")
	s := mustSection(t, c, "S")
	x := mustRule(t, c, "x", s)

	got, err := c.UpdateRule(pol, x, mockapi.RuleInput{Description: "x2", Action: "block", Enabled: false})
	if err != nil || got.ID != x || got.Position != 2 || got.SectionID != s {
		t.Fatalf("got %+v, %v", got, err)
	}
	r, _ := c.GetRule(pol, x)
	if r.Description != "x2" || r.Action != "block" || r.IsEnabled() {
		t.Errorf("got %+v", r)
	}
	if _, err := c.UpdateSection(pol, s, mockapi.SectionInput{Description: "S2"}); err != nil {
		t.Fatal(err)
	}
	if got := order(t, c); got != "a,[S2:x2]" {
		t.Errorf("an update keeps the place: got %s", got)
	}
}

func TestValidation(t *testing.T) {
	c := newClient(t)
	for name, in := range map[string]mockapi.RuleInput{
		"no description": {Action: "allow"},
		"bad action":     {Description: "a", Action: "maybe"},
	} {
		if _, err := c.CreateRule(pol, in, ""); !errors.Is(err, mockapi.ErrInvalid) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	if _, err := c.CreateSection(pol, mockapi.SectionInput{}); !errors.Is(err, mockapi.ErrInvalid) {
		t.Errorf("a section without a description: got %v", err)
	}
	a := mustRule(t, c, "a", "")
	if _, err := c.UpdateRule(pol, a, mockapi.RuleInput{Action: "allow"}); !errors.Is(err, mockapi.ErrInvalid) {
		t.Errorf("an update without a description: got %v", err)
	}
	if _, err := c.GetRule(pol, "nope"); !errors.Is(err, mockapi.ErrNotFound) {
		t.Errorf("got %v", err)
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
	mustRule(t, c, "a", "")
	s := mustSection(t, c, "S")
	mustRule(t, c, "x", s)
	mustRule(t, c, "b", "")
	got := rows(t, c)
	want := []struct {
		description, typ string
		inSection        bool
	}{{"a", "Rule", false}, {"S", "Section", false}, {"x", "Rule", true}, {"b", "Rule", false}}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i, w := range want {
		g := got[i]
		if g.Description != w.description || g.Type != w.typ || g.Position != i || (g.SectionID != "") != w.inSection {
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
		mustRule(t, c, n, "")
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
			names = append(names, r.Description)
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
	id := mustRule(t, c, "a", "")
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
	if _, err := c1.CreateRule(pol, mockapi.RuleInput{Description: "a", Action: "allow"}, ""); err != nil {
		t.Fatal(err)
	}
	c2, _ := mockapi.New(mockapi.Options{DataFile: file})
	p, err := c2.Snapshot(pol)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Items) != 1 || p.Items[0].Description != "a" {
		t.Errorf("got %+v", p.Items)
	}
}

// The file holds what the API holds: one flat list per policy, each item with
// its position, a rule pointing at its section, and no names.
func TestStoredShape(t *testing.T) {
	e := newEnv(t)
	mustRule(t, e.Client, "a", "")
	s := mustSection(t, e.Client, "S")
	mustRule(t, e.Client, "x", s)
	mustRule(t, e.Client, "b", "")

	raw, err := os.ReadFile(e.file)
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Policies map[string]struct {
			Items []map[string]any `json:"items"`
		} `json:"policies"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	items := file.Policies[pol].Items
	if len(items) != 4 {
		t.Fatalf("got %s", raw)
	}
	for i, it := range items {
		if it["position"] != float64(i) {
			t.Errorf("item %d: position %v", i, it["position"])
		}
		for _, banned := range []string{"name", "rules", "rule", "section"} {
			if _, ok := it[banned]; ok {
				t.Errorf("item %d has a %q field: %v", i, banned, it)
			}
		}
		if _, ok := it["description"]; !ok {
			t.Errorf("item %d has no description: %v", i, it)
		}
		_, hasSection := it["sectionId"]
		if hasSection != (i == 2) {
			t.Errorf("item %d: sectionId is only on the rule inside the section: %v", i, it)
		}
	}
}

func TestConcurrentWriteRejected(t *testing.T) {
	file := filepath.Join(t.TempDir(), "data.json")
	slow, _ := mockapi.New(mockapi.Options{DataFile: file, WriteDelay: 300 * time.Millisecond})
	fast, _ := mockapi.New(mockapi.Options{DataFile: file})
	in := func(d string) mockapi.RuleInput { return mockapi.RuleInput{Description: d, Action: "allow"} }

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if _, err := slow.CreateRule(pol, in("slow"), ""); err != nil {
			t.Errorf("first writer: %v", err)
		}
	}()
	time.Sleep(100 * time.Millisecond)
	_, err := fast.CreateRule(pol, in("fast"), "")
	wg.Wait()
	if !errors.Is(err, mockapi.ErrConcurrentWrite) {
		t.Fatalf("a write during another write to the same policy must be rejected, got %v", err)
	}

	// A different policy is not blocked, and neither are reads.
	other, _ := mockapi.New(mockapi.Options{DataFile: file, WriteDelay: 300 * time.Millisecond})
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = other.CreateRule(pol, in("slow2"), "")
	}()
	time.Sleep(100 * time.Millisecond)
	if _, err := fast.CreateRule("another-policy", in("x"), ""); err != nil {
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
	in := func(d string) mockapi.RuleInput { return mockapi.RuleInput{Description: d, Action: "allow"} }
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = slow.CreateRule(pol, in("slow"), "")
	}()
	time.Sleep(100 * time.Millisecond)
	if _, err := fast.CreateRule(pol, in("fast"), ""); err != nil {
		t.Errorf("got %v", err)
	}
	wg.Wait()
	p, _ := fast.Snapshot(pol)
	if len(p.Items) != 2 {
		t.Errorf("both writes must survive, got %d items", len(p.Items))
	}
}

func TestCallLog(t *testing.T) {
	dir := t.TempDir()
	logFile := filepath.Join(dir, "calls.log")
	c, _ := mockapi.New(mockapi.Options{DataFile: filepath.Join(dir, "data.json"), CallLog: logFile})
	r, _ := c.CreateRule(pol, mockapi.RuleInput{Description: "a", Action: "allow"}, "")
	_ = c.ReorderPolicy(pol, []mockapi.PositionEntry{ruleEnt(r.ID, "")})

	raw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], `"op":"CreateRule"`) || !strings.Contains(lines[1], `"op":"ReorderPolicy"`) ||
		strings.Contains(string(raw), "tier") {
		t.Errorf("got:\n%s", raw)
	}
}
