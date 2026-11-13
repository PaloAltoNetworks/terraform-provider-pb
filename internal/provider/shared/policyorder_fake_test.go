// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package shared_test

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

type fakeRow struct {
	id, name, kind, sectionID string
	baseline                  bool
	action                    string
}

// fakePolicy is an in-memory policy that answers like the API: one flat list, an order list must hold every item, and a new item goes to the bottom of its container.
type fakePolicy struct {
	rows  []fakeRow
	next  int
	calls []string
	// beforePut runs at the start of every PutPolicyOrder, to change the policy between a read and a write.
	beforePut func(f *fakePolicy)
	puts      int
	// failAfterCreate makes a create fail after the rule exists, as when the read back fails.
	failAfterCreate bool
	// storedAction, when set, is the action a created or updated rule is stored with whatever was planned.
	storedAction string
	// afterSectionPut runs at the end of every PutSectionOrder, to change the policy after a write.
	afterSectionPut func(f *fakePolicy)
}

func newFakePolicy() *fakePolicy {
	f := &fakePolicy{}
	f.rows = append(f.rows, fakeRow{id: "base", name: "Default", kind: shared.OrderEntryRule, baseline: true, action: "block"})
	return f
}

func (f *fakePolicy) newID(prefix string) string {
	f.next++
	return fmt.Sprintf("%s%d", prefix, f.next)
}

func (f *fakePolicy) record(format string, args ...any) {
	f.calls = append(f.calls, fmt.Sprintf(format, args...))
}

// insertTopLevel puts a row at the bottom of the top level, above the baseline.
func (f *fakePolicy) insertTopLevel(r fakeRow) {
	for i, x := range f.rows {
		if x.baseline {
			f.rows = slices.Insert(f.rows, i, r)
			return
		}
	}
	f.rows = append(f.rows, r)
}

// strangerRule adds a rule nobody planned to the bottom of the top level.
func (f *fakePolicy) strangerRule(name string) string {
	id := f.newID("u")
	f.insertTopLevel(fakeRow{id: id, name: name, kind: shared.OrderEntryRule, action: "allow"})
	return id
}

func (f *fakePolicy) ListRows(_ context.Context) ([]shared.Item, error) {
	out := make([]shared.Item, len(f.rows))
	for i, r := range f.rows {
		pos := int64(i)
		it := shared.Item{Id: r.id, Name: r.name, Type: r.kind, Position: &pos}
		if r.sectionID != "" {
			it.Section = &struct {
				Id   string `json:"id"`
				Name string `json:"name"`
			}{Id: r.sectionID}
		}
		out[i] = it
	}
	return out, nil
}

func incomplete() error {
	return &client.APIError{Method: "PUT", Path: "/positions", Status: 400, Code: "INCOMPLETE_ARRAY"}
}

func (f *fakePolicy) PutPolicyOrder(_ context.Context, entries []shared.OrderEntry) error {
	f.puts++
	if f.beforePut != nil {
		f.beforePut(f)
	}
	if len(entries) != len(f.rows) {
		return incomplete()
	}
	byID := map[string]fakeRow{}
	for _, r := range f.rows {
		byID[r.id] = r
	}
	var next []fakeRow
	for _, e := range entries {
		r, ok := byID[e.ID]
		if !ok {
			return incomplete()
		}
		r.sectionID = e.SectionID
		next = append(next, r)
	}
	if last := next[len(next)-1]; !last.baseline {
		return &client.APIError{Method: "PUT", Path: "/positions", Status: 400, Code: "VALIDATION_ERROR"}
	}
	f.rows = next
	f.record("put-policy")
	return nil
}

func (f *fakePolicy) PutSectionOrder(_ context.Context, sectionID string, ruleIDs []string) error {
	inSection := map[string]bool{}
	for _, r := range f.rows {
		if r.sectionID == sectionID {
			inSection[r.id] = true
		}
	}
	listed := map[string]bool{}
	for _, id := range ruleIDs {
		listed[id] = true
	}
	for id := range inSection {
		if !listed[id] {
			return incomplete()
		}
	}
	byID := map[string]fakeRow{}
	var rest []fakeRow
	for _, r := range f.rows {
		if listed[r.id] {
			byID[r.id] = r
			continue
		}
		rest = append(rest, r)
	}
	at := slices.IndexFunc(rest, func(r fakeRow) bool { return r.id == sectionID })
	var moved []fakeRow
	for _, id := range ruleIDs {
		r := byID[id]
		r.sectionID = sectionID
		moved = append(moved, r)
	}
	f.rows = slices.Concat(rest[:at+1], moved, rest[at+1:])
	f.record("put-section %s", sectionID)
	if f.afterSectionPut != nil {
		f.afterSectionPut(f)
	}
	return nil
}

func (f *fakePolicy) CreateRule(_ context.Context, n shared.OrderNode, sectionID string) (string, types.Object, error) {
	r := fakeRow{id: f.newID("r"), name: n.Name, kind: shared.OrderEntryRule, sectionID: sectionID, action: actionOf(n)}
	if sectionID == "" {
		f.insertTopLevel(r)
	} else {
		last := slices.IndexFunc(f.rows, func(x fakeRow) bool { return x.id == sectionID })
		for i, x := range f.rows {
			if x.sectionID == sectionID {
				last = i
			}
		}
		f.rows = slices.Insert(f.rows, last+1, r)
	}
	f.record("create-rule %s", n.Name)
	if f.failAfterCreate {
		return r.id, types.ObjectNull(contentType.AttrTypes), errors.New("could not read the rule back")
	}
	return r.id, f.stored(n), nil
}

func (f *fakePolicy) stored(n shared.OrderNode) types.Object {
	if f.storedAction == "" {
		return n.Content
	}
	return types.ObjectValueMust(contentType.AttrTypes, map[string]attr.Value{"action": types.StringValue(f.storedAction)})
}

func actionOf(n shared.OrderNode) string {
	s, _ := n.Content.Attributes()["action"].(types.String)
	return s.ValueString()
}

func (f *fakePolicy) UpdateRule(_ context.Context, n shared.OrderNode, id string) (types.Object, error) {
	for i := range f.rows {
		if f.rows[i].id == id {
			f.rows[i].action = actionOf(n)
		}
	}
	f.record("update-rule %s", n.Name)
	return f.stored(n), nil
}

func (f *fakePolicy) DeleteRule(_ context.Context, id string) error {
	i := slices.IndexFunc(f.rows, func(r fakeRow) bool { return r.id == id })
	if i < 0 {
		return client.ErrNotFound
	}
	f.rows = slices.Delete(f.rows, i, i+1)
	f.record("delete-rule %s", id)
	return nil
}

func (f *fakePolicy) CreateSection(_ context.Context, n shared.OrderNode) (string, error) {
	r := fakeRow{id: f.newID("s"), name: n.Title.ValueString(), kind: shared.OrderEntrySection}
	f.insertTopLevel(r)
	f.record("create-section %s", n.Name)
	return r.id, nil
}

func (f *fakePolicy) UpdateSection(_ context.Context, n shared.OrderNode, id string) error {
	for i := range f.rows {
		if f.rows[i].id == id {
			f.rows[i].name = n.Title.ValueString()
		}
	}
	f.record("update-section %s", n.Name)
	return nil
}

func (f *fakePolicy) DeleteSection(_ context.Context, id string) error {
	i := slices.IndexFunc(f.rows, func(r fakeRow) bool { return r.id == id })
	if i < 0 {
		return client.ErrNotFound
	}
	for _, r := range f.rows {
		if r.sectionID == id {
			return errors.New("section is not empty")
		}
	}
	f.rows = slices.Delete(f.rows, i, i+1)
	f.record("delete-section %s", id)
	return nil
}

// layout renders the live policy as "a s[x y] b *base", sections with their rules, the baseline starred.
func (f *fakePolicy) layout() string {
	var parts []string
	for i := 0; i < len(f.rows); i++ {
		r := f.rows[i]
		switch {
		case r.kind == shared.OrderEntrySection:
			var inside []string
			for _, x := range f.rows {
				if x.sectionID == r.id {
					inside = append(inside, x.name)
				}
			}
			parts = append(parts, fmt.Sprintf("%s[%s]", r.name, joinSpace(inside)))
		case r.sectionID != "":
		case r.baseline:
			parts = append(parts, "*"+r.name)
		default:
			parts = append(parts, r.name)
		}
	}
	return joinSpace(parts)
}

func joinSpace(s []string) string {
	out := ""
	for i, x := range s {
		if i > 0 {
			out += " "
		}
		out += x
	}
	return out
}
