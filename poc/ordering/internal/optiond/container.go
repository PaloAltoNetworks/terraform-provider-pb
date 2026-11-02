// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Package optiond is option D: a container lists its members, written inline,
// with sparse positions, and owns everything in it. orderpoc_policy_d is the
// top level of a policy, whose items are rules and sections; orderpoc_section_d
// is one section, whose rules are listed in `rules`. A configuration manages
// either the whole policy (the policy resource) or only some sections (section
// resources), as the provider's `management` setting says.
//
// The positions and the names written in the configuration exist only in
// Terraform. The API stores rules and sections as one list with consecutive
// positions and a description each, so the provider turns a container's
// positions into one reorder call, and an item's name is the key Terraform
// files it under, never sent to the API.
package optiond

import (
	"fmt"
	"slices"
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
	"example.com/terraform-provider-orderpoc/internal/policytree"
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
			MarkdownDescription: "The rule's name in Terraform. Unique within its container; it is the rule's identity, so " +
				"renaming it deletes the rule and creates a new one. The API does not know it.",
			Required: true, WriteOnly: true,
		},
		"description": schema.StringAttribute{
			MarkdownDescription: "The rule's description, which is what the API and the UI show. Required, and need not be unique.",
			Required:            true, WriteOnly: true,
		},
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
						MarkdownDescription: "The section's name in Terraform. Unique among the policy's items; renaming it " +
							"deletes the section and its rules and creates new ones. The API does not know it.",
						Required: true, WriteOnly: true,
					},
					"description": schema.StringAttribute{
						MarkdownDescription: "The section's description, which is what the API and the UI show. Required, and " +
							"need not be unique.",
						Required: true, WriteOnly: true,
					},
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
		itemPath := p
		switch {
		case e.direct:
		case e.which == kindRule:
			itemPath = p.AtName("rule")
		default:
			itemPath = p.AtName("section")
			d = append(d, validateList(p.AtName("section").AtName("rules"), e.children)...)
		}
		posPath := itemPath.AtName("position")
		// The API requires a description and shows nothing else of the item.
		if desc, ok := known(e.description); ok && desc == "" {
			d.AddAttributeError(itemPath.AtName("description"), "Description is empty",
				fmt.Sprintf("%s has an empty description. The API requires one: it is what the UI shows for the item.", e.label()))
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
	id, description, kind string
}

// containerOf lists the live members of one container: "" is the top level.
func containerOf(t policytree.Tree, sectionID string) []member {
	var out []member
	if sectionID == "" {
		for _, it := range t.Items {
			if it.Section != nil {
				out = append(out, member{it.Section.ID, it.Section.Description, kindSection})
			} else {
				out = append(out, member{it.Rule.ID, it.Rule.Description, kindRule})
			}
		}
		return out
	}
	for _, r := range sectionRules(t, sectionID) {
		out = append(out, member{r.ID, r.Description, kindRule})
	}
	return out
}

func sectionRules(t policytree.Tree, sectionID string) []policytree.Rule {
	if s := sectionOf(t, sectionID); s != nil {
		return s.Rules
	}
	return nil
}

func sectionOf(t policytree.Tree, sectionID string) *policytree.Section {
	for _, it := range t.Items {
		if it.Section != nil && it.Section.ID == sectionID {
			return it.Section
		}
	}
	return nil
}

var nullRules = types.MapNull(ruleEntryType)

func objectOf(typ types.ObjectType, attrs map[string]attr.Value) types.Object {
	return types.ObjectValueMust(typ.AttrTypes, attrs)
}

// ruleEntry is a rule inside a section's placement.
func ruleEntry(id string, pos types.Int64, description string, enabled bool, action string) types.Object {
	return objectOf(ruleEntryType, map[string]attr.Value{
		"position": pos, "item_id": types.StringValue(id),
		"description": types.StringValue(description), "enabled": types.BoolValue(enabled), "action": types.StringValue(action),
	})
}

// placementOf is one entry of `placements`.
func placementOf(kind string, id types.String, pos types.Int64, description types.String, enabled types.Bool, action types.String, rules types.Map) types.Object {
	return objectOf(placementType, map[string]attr.Value{
		"kind": types.StringValue(kind), "position": pos, "item_id": id,
		"description": description, "enabled": enabled, "action": action, "rules": rules,
	})
}

// longestIncreasing is the indexes of a longest strictly increasing run of v,
// not necessarily next to each other.
func longestIncreasing(v []int64) []int {
	var tails []int // tails[k]: the index ending the best run of length k+1
	prev := make([]int, len(v))
	for i, x := range v {
		k := sort.Search(len(tails), func(j int) bool { return v[tails[j]] >= x })
		prev[i] = -1
		if k > 0 {
			prev[i] = tails[k-1]
		}
		if k == len(tails) {
			tails = append(tails, i)
		} else {
			tails[k] = i
		}
	}
	var out []int
	if len(tails) > 0 {
		for i := tails[len(tails)-1]; i >= 0; i = prev[i] {
			out = append(out, i)
		}
	}
	slices.Reverse(out)
	return out
}

// positionsFor is the position each placed member of a container gets in
// `placements`. The server's positions are 0, 1, 2... over the whole policy, so
// they say nothing about the sparse numbers the configuration uses: those live
// only in the state. The members are in their live order, so:
//   - a member in the longest run whose state positions already increase keeps
//     its state position, so a plan shows nothing for what is where it was;
//   - a member out of that run was moved outside Terraform (or came from
//     another container), and gets a position between the members around it, so
//     the plan shows it as the one that moved. With no whole number free between
//     them it gets none;
//   - on import there is no state, and members are numbered 10, 20, 30...
//
// container is the container's key in the state: "" for the top level, else the
// name of the section.
func positionsFor(members []member, ix placementIndex, container string, importing bool) map[string]types.Int64 {
	out := map[string]types.Int64{}
	var placed []member
	for _, m := range members {
		if importing || ix.placed[m.id] {
			placed = append(placed, m)
		}
	}
	if importing {
		for i, m := range placed {
			out[m.id] = types.Int64Value(int64(i+1) * 10)
		}
		return out
	}

	var at []int // index in placed of each member whose state position is comparable
	var vals []int64
	for i, m := range placed {
		if it := ix.byID[m.id]; it.container == container && !it.pos.IsNull() && !it.pos.IsUnknown() {
			at, vals = append(at, i), append(vals, it.pos.ValueInt64())
		}
	}
	kept := map[int]bool{}
	for _, k := range longestIncreasing(vals) {
		kept[at[k]] = true
		out[placed[at[k]].id] = types.Int64Value(vals[k])
	}

	lower := int64(0)
	for i := 0; i < len(placed); {
		if kept[i] {
			lower = out[placed[i].id].ValueInt64()
			i++
			continue
		}
		j := i
		for j < len(placed) && !kept[j] {
			j++
		}
		var upper int64
		if j < len(placed) {
			upper = out[placed[j].id].ValueInt64()
		}
		for n, m := range placed[i:j] {
			out[m.id] = between(lower, upper, j < len(placed), n+1, j-i)
		}
		i = j
	}
	return out
}

// between is the j-th of k positions strictly between lower and upper, or one
// step of 10 after lower when there is no upper.
func between(lower, upper int64, hasUpper bool, j, k int) types.Int64 {
	if !hasUpper {
		return types.Int64Value(lower + int64(j)*10)
	}
	if upper-lower < int64(k)+1 {
		return types.Int64Null()
	}
	return types.Int64Value(lower + (upper-lower)*int64(j)/int64(k+1))
}

// fromLive rebuilds a container's `placements` from the live policy. Each item
// the prior state places takes its content from the server, but keeps the key
// and, where it has not moved, the position the state gave it: the server knows
// neither (see positionsFor). An item that is no longer in the container is
// dropped, so the plan shows it being put back. A live member the prior state
// does not place is unlisted, and so is a live rule in a section that the prior
// state does not place. A null prior means import: every live member is placed,
// keyed by its description.
func fromLive(c *mockapi.Client, t policytree.Tree, sectionID, policy string, prior types.Map) (types.Map, types.Map, error) {
	live := containerOf(t, sectionID)
	ix := indexPlacements(prior)
	importing := prior.IsNull() || prior.IsUnknown()
	vals := map[string]attr.Value{}
	listed := map[string]bool{}
	u := map[string]attr.Value{}

	// put files an item under the key the state has for it, or, with none, under
	// its description. Two items cannot share a key: the second is told apart by
	// its id.
	put := func(into map[string]attr.Value, id, description string, v attr.Value) {
		key := description
		if it, ok := ix.byID[id]; ok {
			key = it.key
		}
		if _, taken := into[key]; taken {
			key = baseName(key) + "#" + id
		}
		into[key] = v
	}
	readRule := func(id string) (mockapi.Item, error) {
		v, err := c.GetRule(policy, id)
		if err != nil {
			return mockapi.Item{}, fmt.Errorf("reading rule %s: %w", id, err)
		}
		return v, nil
	}

	top := positionsFor(live, ix, "", importing)
	for _, m := range live {
		if !importing && !ix.placed[m.id] {
			continue
		}
		listed[m.id] = true
		id := types.StringValue(m.id)
		switch m.kind {
		case kindRule:
			r, err := readRule(m.id)
			if err != nil {
				return types.Map{}, types.Map{}, err
			}
			put(vals, m.id, m.description, placementOf(kindRule, id, top[m.id], types.StringValue(r.Description),
				types.BoolValue(r.IsEnabled()), types.StringValue(r.Action), nullRules))
		case kindSection:
			sec := sectionOf(t, m.id)
			if sec == nil {
				continue
			}
			inside := positionsFor(containerOf(t, m.id), ix, ix.byID[m.id].name, importing)
			rules := map[string]attr.Value{}
			for _, r := range sec.Rules {
				if !importing && !ix.placed[r.ID] {
					u[r.ID] = types.StringValue(fmt.Sprintf("rule %s (in section %s)", r.Description, m.description))
					continue
				}
				listed[r.ID] = true
				rr, err := readRule(r.ID)
				if err != nil {
					return types.Map{}, types.Map{}, err
				}
				put(rules, r.ID, r.Description, ruleEntry(r.ID, inside[r.ID], rr.Description, rr.IsEnabled(), rr.Action))
			}
			put(vals, m.id, m.description, placementOf(kindSection, id, top[m.id], types.StringValue(sec.Description), types.BoolNull(),
				types.StringNull(), types.MapValueMust(ruleEntryType, rules)))
		}
	}
	for _, m := range live {
		if listed[m.id] {
			continue
		}
		u[m.id] = types.StringValue(m.kind + " " + m.description)
		if m.kind == kindSection {
			// The rules go with an unlisted section, so they are unlisted too.
			for _, r := range sectionRules(t, m.id) {
				u[r.ID] = types.StringValue(fmt.Sprintf("rule %s (in section %s)", r.Description, m.description))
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
