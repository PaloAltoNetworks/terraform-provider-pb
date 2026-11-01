// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Package optiond is option D: a container lists its members, written inline,
// with sparse positions, and owns everything in it. orderpoc_policy_d is the
// top level of a policy, whose items are rules and sections; orderpoc_section_d
// is one section, whose rules are listed in `rules`. A configuration manages
// either the whole policy (the policy resource) or only some sections (section
// resources), as the provider's `management` setting says. It needs the mock
// API's positions extension.
package optiond

import (
	"fmt"
	"sort"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"example.com/terraform-provider-orderpoc/internal/mockapi"
)

// A container is one scope of positions: a section's rules, or the top level
// (top-level rules and sections). The configuration writes its members inline:
//   - a rule: `{ name, action, position, ... }`;
//   - in the policy, a section: `{ name, position, rules = [ ...rules... ] }`.
// The policy lists them in `items`, each item holding exactly one of `rule` and
// `section`; a section lists its rules in `rules`. The container creates,
// updates and deletes what it lists.
//
// `items` and `rules` are write-only: they are read from the configuration and
// never stored in the plan or the state, so they never appear in a plan. What
// the plan shows is `placements`, computed from them: a map keyed by the
// item's name. A map has a stable key per item, so changing one number plans
// as one line under that name (`~ placements["allow_admins"] = { ~ position =
// 10 -> 50 }`). Every shape that lacks a key reads worse, and blocks leave
// empty skeletons in the plan (measured, see docs/option-d.md).

const (
	kindRule    = "rule"
	kindSection = "section"
)

// What `placements` holds for an item. `item_id` is computed: carried from the
// state by name, unknown for a new item, so a rule deleted and created again
// shows as a change and its container places it. It is not called `id`:
// Terraform prints an unchanged attribute named id, name or tags in full, and
// the plan should hide this one while it is unchanged.
var (
	ruleEntryType = types.ObjectType{AttrTypes: map[string]attr.Type{
		"position": types.Int64Type, "item_id": types.StringType,
		"description": types.StringType, "enabled": types.BoolType, "action": types.StringType,
	}}
	placementType = types.ObjectType{AttrTypes: map[string]attr.Type{
		"kind": types.StringType, "position": types.Int64Type, "item_id": types.StringType,
		"description": types.StringType, "enabled": types.BoolType, "action": types.StringType,
		"rules": types.MapType{ElemType: ruleEntryType},
	}}
)

// The type of the configuration written in `items` and `rules`, for the null
// value the state holds (they are write-only, so never anything else).
var (
	ruleConfigType = types.ObjectType{AttrTypes: map[string]attr.Type{
		"name": types.StringType, "description": types.StringType, "action": types.StringType,
		"enabled": types.BoolType, "position": types.Int64Type,
	}}
	sectionConfigType = types.ObjectType{AttrTypes: map[string]attr.Type{
		"name": types.StringType, "description": types.StringType, "position": types.Int64Type,
		"rules": types.ListType{ElemType: ruleConfigType},
	}}
	policyItemType = types.ObjectType{AttrTypes: map[string]attr.Type{
		"rule": ruleConfigType, "section": sectionConfigType,
	}}
)

// ---------------------------------------------------------------- schema

func ruleAttributes() map[string]schema.Attribute {
	return map[string]schema.Attribute{
		"name": schema.StringAttribute{
			MarkdownDescription: "The rule's name. Unique within its container; it is the rule's identity, so renaming it " +
				"deletes the rule and creates a new one.",
			Required: true, WriteOnly: true,
		},
		"description": schema.StringAttribute{MarkdownDescription: "The rule's description.", Optional: true, WriteOnly: true},
		"action": schema.StringAttribute{
			MarkdownDescription: "`allow` or `block`.", Required: true, WriteOnly: true,
			Validators: []validator.String{stringvalidator.OneOf("allow", "block")},
		},
		"enabled": schema.BoolAttribute{MarkdownDescription: "Defaults to `true`.", Optional: true, WriteOnly: true},
		"position": schema.Int64Attribute{
			MarkdownDescription: "Where the rule sits in its container, lowest first. Leave gaps (10, 20, 30).",
			Required:            true, WriteOnly: true,
			Validators: []validator.Int64{int64validator.AtLeast(1)},
		},
	}
}

// rulesAttribute is a list of rules written inline.
func rulesAttribute(desc string) schema.ListNestedAttribute {
	return schema.ListNestedAttribute{
		MarkdownDescription: desc, Optional: true, WriteOnly: true,
		NestedObject: schema.NestedAttributeObject{Attributes: ruleAttributes()},
	}
}

// itemsOfPolicy is the `items` of the top level: rules and sections.
func itemsOfPolicy(desc string) schema.ListNestedAttribute {
	return schema.ListNestedAttribute{
		MarkdownDescription: desc, Required: true, WriteOnly: true,
		NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
			"rule": schema.SingleNestedAttribute{
				MarkdownDescription: "A rule at the top level of the policy.",
				Optional:            true, WriteOnly: true, Attributes: ruleAttributes(),
			},
			"section": schema.SingleNestedAttribute{
				MarkdownDescription: "A section, with its rules.",
				Optional:            true, WriteOnly: true,
				Attributes: map[string]schema.Attribute{
					"name": schema.StringAttribute{
						MarkdownDescription: "The section's name. Unique among the policy's items; renaming it deletes the " +
							"section and its rules and creates new ones.",
						Required: true, WriteOnly: true,
					},
					"description": schema.StringAttribute{MarkdownDescription: "The section's description.", Optional: true, WriteOnly: true},
					"position": schema.Int64Attribute{
						MarkdownDescription: "Where the section sits at the top level, lowest first.",
						Required:            true, WriteOnly: true, Validators: []validator.Int64{int64validator.AtLeast(1)},
					},
					"rules": rulesAttribute("The section's rules, in position order."),
				},
			},
		}},
	}
}

func placementsAttr() schema.MapAttribute {
	return schema.MapAttribute{
		MarkdownDescription: "What the configuration places, keyed by each item's name. Computed from it, because the " +
			"configuration is write-only, so that a plan shows one line per changed item.",
		ElementType: placementType,
		Computed:    true,
	}
}

func unlistedAttr() schema.MapAttribute {
	return schema.MapAttribute{
		MarkdownDescription: "Id to description of live items in this container that the configuration does not " +
			"list, for example made in the UI. The next apply deletes them.",
		ElementType: types.StringType,
		Computed:    true,
	}
}

func emptyMap() types.Map { return types.MapValueMust(types.StringType, map[string]attr.Value{}) }

// ---------------------------------------------------------------- parsing

// element is one rule or section of a container, as written. Every part can be
// unknown at plan time.
type element struct {
	which   string // rule or section
	count   int    // how many of rule and section an item of the policy holds
	unknown bool   // the element itself is not known yet
	direct  bool   // a rule from a `rules` list, not wrapped in an item

	name, description, action types.String
	enabled                   types.Bool
	pos                       types.Int64
	children                  []element // a section's rules
}

func known(s types.String) (string, bool) {
	if s.IsNull() || s.IsUnknown() {
		return "", false
	}
	return s.ValueString(), true
}

func i64(v attr.Value) types.Int64 {
	if x, ok := v.(types.Int64); ok {
		return x
	}
	return types.Int64Null()
}

func strV(v attr.Value) types.String {
	if s, ok := v.(types.String); ok {
		return s
	}
	return types.StringNull()
}

func str(v attr.Value) (string, bool) { return known(strV(v)) }

func boolV(v attr.Value) types.Bool {
	if b, ok := v.(types.Bool); ok {
		return b
	}
	return types.BoolNull()
}

func newElement() element {
	return element{
		name: types.StringNull(), description: types.StringNull(), action: types.StringNull(),
		enabled: types.BoolNull(), pos: types.Int64Null(),
	}
}

func unknownElement(which string) element {
	e := newElement()
	e.which = which
	e.name, e.description, e.action = types.StringUnknown(), types.StringUnknown(), types.StringUnknown()
	e.enabled, e.pos = types.BoolUnknown(), types.Int64Unknown()
	return e
}

// ruleFrom reads a rule written as an object of ruleConfigType.
func ruleFrom(o types.Object, direct bool) element {
	e := newElement()
	e.which, e.count, e.direct = kindRule, 1, direct
	if o.IsUnknown() {
		u := unknownElement(kindRule)
		u.count, u.direct = 1, direct
		return u
	}
	a := o.Attributes()
	e.name, e.description, e.action = strV(a["name"]), strV(a["description"]), strV(a["action"])
	e.enabled, e.pos = boolV(a["enabled"]), i64(a["position"])
	return e
}

// rulesOf reads a list of rules written inline.
func rulesOf(l types.List) []element {
	var out []element
	for _, v := range l.Elements() {
		o, ok := v.(types.Object)
		if !ok || o.IsNull() {
			out = append(out, element{unknown: true, which: kindRule, count: 1, direct: true})
			continue
		}
		out = append(out, ruleFrom(o, true))
	}
	return out
}

// elements reads the `items` of the policy: each holds a rule or a section.
func elements(l types.List) []element {
	var out []element
	for _, v := range l.Elements() {
		o, ok := v.(types.Object)
		if !ok || o.IsNull() || o.IsUnknown() {
			out = append(out, element{unknown: true})
			continue
		}
		e := newElement()
		a := o.Attributes()
		set := func(which string) {
			if e.count == 0 {
				e.which = which
			}
			e.count++
		}
		var rule, section element
		if r, ok := a["rule"].(types.Object); ok && !r.IsNull() {
			set(kindRule)
			rule = ruleFrom(r, false)
		}
		if s, ok := a["section"].(types.Object); ok && !s.IsNull() {
			set(kindSection)
			section = newElement()
			section.which = kindSection
			if s.IsUnknown() {
				section.name, section.description, section.pos = types.StringUnknown(), types.StringUnknown(), types.Int64Unknown()
			} else {
				sa := s.Attributes()
				section.name, section.description, section.pos = strV(sa["name"]), strV(sa["description"]), i64(sa["position"])
				if l, ok := sa["rules"].(types.List); ok && !l.IsNull() && !l.IsUnknown() {
					section.children = rulesOf(l)
				}
			}
		}
		switch e.which {
		case kindRule:
			rule.count = e.count
			e = rule
		case kindSection:
			section.count = e.count
			e = section
		}
		out = append(out, e)
	}
	return out
}

func (e element) itemName() (string, bool) { return known(e.name) }

func (e element) position() (int64, bool) {
	if e.pos.IsNull() || e.pos.IsUnknown() {
		return 0, false
	}
	return e.pos.ValueInt64(), true
}

// label names an element by its name, or by its position while the name is
// unknown: at validation time a reference is not evaluated yet.
func (e element) label() string {
	if n, ok := e.itemName(); ok {
		return fmt.Sprintf("%q", n)
	}
	if p, ok := e.position(); ok {
		return fmt.Sprintf("the item at position %d", p)
	}
	return "an item"
}

// describe is label with the position, unless the label already is one.
func (e element) describe() string {
	_, named := e.itemName()
	if p, ok := e.position(); named && ok {
		return fmt.Sprintf("%s (position %d)", e.label(), p)
	}
	return e.label()
}

// ---------------------------------------------------------------- validation

// validateItems checks the `items` of the policy on their own.
func validateItems(l types.List) diag.Diagnostics {
	if l.IsUnknown() || l.IsNull() {
		return nil
	}
	return validateList(path.Root("items"), elements(l))
}

// validateRules checks the `rules` of a section resource on their own.
func validateRules(l types.List) diag.Diagnostics {
	if l.IsUnknown() || l.IsNull() {
		return nil
	}
	return validateList(path.Root("rules"), rulesOf(l))
}

func validateList(base path.Path, els []element) diag.Diagnostics {
	var d diag.Diagnostics
	byName, byPos := map[string]int{}, map[int64]int{}
	var prev *element
	for i, e := range els {
		p := base.AtListIndex(i)
		if e.unknown {
			continue
		}
		if e.count != 1 {
			d.AddAttributeError(p, "Item must hold exactly one thing",
				fmt.Sprintf("Each item holds exactly one of: rule or section. This one holds %d.", e.count))
			continue
		}
		posPath := p.AtName("position")
		switch {
		case e.direct:
		case e.which == kindRule:
			posPath = p.AtName("rule").AtName("position")
		default:
			posPath = p.AtName("section").AtName("position")
			d = append(d, validateList(p.AtName("section").AtName("rules"), e.children)...)
		}
		// The name is the key of `placements`, so it is unique within a
		// container.
		name, named := e.itemName()
		if named {
			if j, dup := byName[name]; dup {
				d.AddAttributeError(p, "Name used twice",
					fmt.Sprintf("%s and %s are both named %q. Names must be unique within a container, since they are the keys of "+
						"placements.", els[j].label(), e.label(), name))
			}
			byName[name] = i
		}
		pos, ok := e.position()
		if !ok {
			continue
		}
		if pos < 1 {
			d.AddAttributeError(posPath, "Invalid position", fmt.Sprintf("%s has position %d; positions start at 1.", e.label(), pos))
			continue
		}
		if j, dup := byPos[pos]; dup {
			who := "Two items"
			if _, other := els[j].itemName(); other && named {
				who = els[j].label() + " and " + e.label()
			}
			d.AddAttributeError(posPath, "Position used twice",
				fmt.Sprintf("%s both have position %d. Positions must be unique within a container.", who, pos))
			continue
		}
		byPos[pos] = i
		// The file reads in evaluation order. This is an error and costs no
		// extra apply: the configuration is write-only, so the plan never shows
		// it, and moving a line while changing its number is one edit, one
		// apply and one line in the plan (the number's entry in placements).
		//
		// Only compared once both names are known: Terraform validates first
		// with values not yet evaluated, and an error that cannot name the items
		// is worse than the same error one step later, in the plan, where it
		// can. That also keeps the check out of a destroy.
		if prev != nil && named {
			if _, prevNamed := prev.itemName(); prevNamed {
				if pp, _ := prev.position(); pos < pp {
					d.AddAttributeError(posPath, "Items out of order",
						fmt.Sprintf("%s is written after %s. Write the items in position order:\n  %s",
							e.describe(), prev.describe(), expectedOrder(els)))
				}
			}
		}
		if named {
			cur := e
			prev = &cur
		}
	}
	return d
}

// expectedOrder is the items sorted by position, one per line, for the error
// that asks the author to write them in that order.
func expectedOrder(els []element) string {
	var sorted []element
	for _, e := range els {
		if _, ok := e.position(); ok {
			sorted = append(sorted, e)
		}
	}
	sort.SliceStable(sorted, func(i, j int) bool {
		a, _ := sorted[i].position()
		b, _ := sorted[j].position()
		return a < b
	})
	parts := make([]string, len(sorted))
	for i, e := range sorted {
		p, _ := e.position()
		parts[i] = fmt.Sprintf("%d", p)
		if n, ok := e.itemName(); ok {
			parts[i] += fmt.Sprintf(" %q", n)
		}
	}
	return strings.Join(parts, "\n  ")
}

// ---------------------------------------------------------------- live state

// member is one live item of a container.
type member struct {
	id, name, kind string
	pos            int64
}

// containerOf lists the live members of one container: "" is the top level.
func containerOf(p mockapi.Policy, sectionID string) []member {
	var out []member
	for _, it := range p.Items {
		if sectionID == "" {
			if it.Section != nil {
				out = append(out, member{it.Section.ID, it.Section.Name, kindSection, deref(it.Section.Position)})
			} else {
				out = append(out, member{it.Rule.ID, it.Rule.Name, kindRule, deref(it.Rule.Position)})
			}
			continue
		}
		if it.Section != nil && it.Section.ID == sectionID {
			for _, r := range it.Section.Rules {
				out = append(out, member{r.ID, r.Name, kindRule, deref(r.Position)})
			}
		}
	}
	return out
}

func deref(p *int64) int64 {
	if p == nil {
		return 0
	}
	return *p
}

func sectionRules(p mockapi.Policy, sectionID string) []mockapi.Rule {
	if s := sectionOf(p, sectionID); s != nil {
		return s.Rules
	}
	return nil
}

func sectionOf(p mockapi.Policy, sectionID string) *mockapi.Section {
	for _, it := range p.Items {
		if it.Section != nil && it.Section.ID == sectionID {
			return it.Section
		}
	}
	return nil
}

func optionalString(s string) types.String {
	if s == "" {
		return types.StringNull()
	}
	return types.StringValue(s)
}

var nullRules = types.MapNull(ruleEntryType)

func objectOf(typ types.ObjectType, attrs map[string]attr.Value) types.Object {
	return types.ObjectValueMust(typ.AttrTypes, attrs)
}

// ruleEntry is a rule inside a section's placement.
func ruleEntry(id string, pos int64, description string, enabled bool, action string) types.Object {
	return objectOf(ruleEntryType, map[string]attr.Value{
		"position": types.Int64Value(pos), "item_id": types.StringValue(id),
		"description": optionalString(description), "enabled": types.BoolValue(enabled), "action": types.StringValue(action),
	})
}

// placementOf is one entry of `placements`.
func placementOf(kind string, id types.String, pos int64, description types.String, enabled types.Bool, action types.String, rules types.Map) types.Object {
	return objectOf(placementType, map[string]attr.Value{
		"kind": types.StringValue(kind), "position": types.Int64Value(pos), "item_id": id,
		"description": description, "enabled": enabled, "action": action, "rules": rules,
	})
}

// fromLive rebuilds a container's `placements` from the live policy. Each item
// the prior state places takes its live name, position and content from the
// server. An item that is no longer in the container is dropped, so the plan
// shows it being put back. A live member the prior state does not place is
// unlisted, and so is a live rule in a section that the prior state does not
// place. A null prior means import: every live member is placed.
func fromLive(c *mockapi.Client, p mockapi.Policy, sectionID, policy string, prior types.Map) (types.Map, types.Map, error) {
	live := containerOf(p, sectionID)
	ix := indexPlacements(prior)
	importing := prior.IsNull() || prior.IsUnknown()
	vals := map[string]attr.Value{}
	listed := map[string]bool{}
	u := map[string]attr.Value{}

	put := func(into map[string]attr.Value, name, id string, v attr.Value) {
		key := name
		if _, taken := into[key]; taken {
			key = name + "#" + id
		}
		into[key] = v
	}
	readRule := func(m member) (mockapi.Rule, error) {
		v, err := c.GetRule(policy, m.id)
		if err != nil {
			return mockapi.Rule{}, fmt.Errorf("reading rule %q: %w", m.name, err)
		}
		return v.Rule, nil
	}

	for _, m := range live {
		if !importing && !ix.placed[m.id] {
			continue
		}
		listed[m.id] = true
		id := types.StringValue(m.id)
		switch m.kind {
		case kindRule:
			r, err := readRule(m)
			if err != nil {
				return types.Map{}, types.Map{}, err
			}
			put(vals, m.name, m.id, placementOf(kindRule, id, m.pos, optionalString(r.Description), types.BoolValue(r.Enabled),
				types.StringValue(r.Action), nullRules))
		case kindSection:
			sec := sectionOf(p, m.id)
			if sec == nil {
				continue
			}
			rules := map[string]attr.Value{}
			for _, r := range sec.Rules {
				if !importing && !ix.placed[r.ID] {
					u[r.ID] = types.StringValue(fmt.Sprintf("rule %s (in section %s)", r.Name, m.name))
					continue
				}
				listed[r.ID] = true
				rr, err := readRule(member{id: r.ID, name: r.Name})
				if err != nil {
					return types.Map{}, types.Map{}, err
				}
				put(rules, r.Name, r.ID, ruleEntry(r.ID, deref(r.Position), rr.Description, rr.Enabled, rr.Action))
			}
			put(vals, m.name, m.id, placementOf(kindSection, id, m.pos, optionalString(sec.Description), types.BoolNull(),
				types.StringNull(), types.MapValueMust(ruleEntryType, rules)))
		}
	}
	for _, m := range live {
		if listed[m.id] {
			continue
		}
		u[m.id] = types.StringValue(m.kind + " " + m.name)
		if m.kind == kindSection {
			// The rules go with an unlisted section, so they are unlisted too.
			for _, r := range sectionRules(p, m.id) {
				u[r.ID] = types.StringValue(fmt.Sprintf("rule %s (in section %s)", r.Name, m.name))
			}
		}
	}
	return types.MapValueMust(placementType, vals), types.MapValueMust(types.StringType, u), nil
}

// ---------------------------------------------------------------- strays

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// strays is what the next apply deletes: the prior state's unlisted items,
// less any the configuration now lists.
func strays(unlisted types.Map, planned map[string]bool) map[string]string {
	out := map[string]string{}
	if unlisted.IsNull() || unlisted.IsUnknown() {
		return out
	}
	for id, v := range unlisted.Elements() {
		if planned[id] {
			continue
		}
		s, _ := str(v)
		out[id] = s
	}
	return out
}

// warnStrays names what apply deletes from a container because the
// configuration does not list it.
func warnStrays(gone map[string]string, display string) diag.Diagnostics {
	var d diag.Diagnostics
	if len(gone) == 0 {
		return d
	}
	var deleting []string
	for _, id := range sortedKeys(gone) {
		deleting = append(deleting, fmt.Sprintf("%s (%s)", gone[id], id))
	}
	d.AddWarning("Apply deletes items this configuration does not list",
		fmt.Sprintf("%s holds items it does not list, for example made in the UI. Apply deletes them:\n  %s",
			display, strings.Join(deleting, "\n  ")))
	return d
}
