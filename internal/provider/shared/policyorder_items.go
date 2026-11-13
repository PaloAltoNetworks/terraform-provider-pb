// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package shared

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// The two kinds of thing a container lists.
const (
	OrderKindRule    = "rule"
	OrderKindSection = "section"
)

// OrderElement is one rule or section of a container as written in the configuration. Every part can be unknown at plan time.
type OrderElement struct {
	Kind string
	// Count is how many of rule and section an item of the policy holds, which must be exactly one.
	Count int
	// Unknown is true when the element itself is not known yet.
	Unknown bool
	// Direct is true for a rule from a `rules` list, which is not wrapped in an item.
	Direct bool

	// Name is the tf_name, the identity within a container.
	Name     types.String
	Position types.Int64
	// Title is a section's name, which is what the API shows. It is null for a rule.
	Title types.String
	// Object is a rule as written, with its tf_name and position. It is null for a section.
	Object types.Object
	// Children are a section's rules.
	Children []OrderElement
}

func knownString(v attr.Value) (string, bool) {
	s, ok := v.(types.String)
	if !ok || s.IsNull() || s.IsUnknown() {
		return "", false
	}
	return s.ValueString(), true
}

func stringOf(v attr.Value) types.String {
	if s, ok := v.(types.String); ok {
		return s
	}
	return types.StringNull()
}

func int64Of(v attr.Value) types.Int64 {
	if x, ok := v.(types.Int64); ok {
		return x
	}
	return types.Int64Null()
}

func newElement(kind string) OrderElement {
	return OrderElement{Kind: kind, Name: types.StringNull(), Position: types.Int64Null(), Title: types.StringNull()}
}

func unknownElement(kind string) OrderElement {
	e := newElement(kind)
	e.Name, e.Position, e.Title = types.StringUnknown(), types.Int64Unknown(), types.StringUnknown()
	return e
}

func ruleElement(o types.Object, direct bool) OrderElement {
	if o.IsUnknown() {
		e := unknownElement(OrderKindRule)
		e.Count, e.Direct, e.Object = 1, direct, o
		return e
	}
	e := newElement(OrderKindRule)
	e.Count, e.Direct, e.Object = 1, direct, o
	attrs := o.Attributes()
	e.Name, e.Position = stringOf(attrs["tf_name"]), int64Of(attrs["position"])
	return e
}

// ParseOrderRules reads a list of rules written inline, the `rules` of a section.
func ParseOrderRules(l types.List) []OrderElement {
	var out []OrderElement
	for _, v := range l.Elements() {
		o, ok := v.(types.Object)
		if !ok || o.IsNull() {
			out = append(out, OrderElement{Unknown: true, Kind: OrderKindRule, Count: 1, Direct: true})
			continue
		}
		out = append(out, ruleElement(o, true))
	}
	return out
}

// ParseOrderItems reads the `items` of a policy: each holds a rule or a section.
func ParseOrderItems(l types.List) []OrderElement {
	var out []OrderElement
	for _, v := range l.Elements() {
		o, ok := v.(types.Object)
		if !ok || o.IsNull() || o.IsUnknown() {
			out = append(out, OrderElement{Unknown: true})
			continue
		}
		attrs := o.Attributes()
		var chosen OrderElement
		count := 0
		if r, ok := attrs["rule"].(types.Object); ok && !r.IsNull() {
			count++
			chosen = ruleElement(r, false)
		}
		if s, ok := attrs["section"].(types.Object); ok && !s.IsNull() {
			count++
			if count == 1 {
				chosen = sectionElement(s)
			}
		}
		chosen.Count = count
		out = append(out, chosen)
	}
	return out
}

func sectionElement(s types.Object) OrderElement {
	if s.IsUnknown() {
		return unknownElement(OrderKindSection)
	}
	e := newElement(OrderKindSection)
	attrs := s.Attributes()
	e.Name, e.Position, e.Title = stringOf(attrs["tf_name"]), int64Of(attrs["position"]), stringOf(attrs["name"])
	if rules, ok := attrs["rules"].(types.List); ok && !rules.IsNull() && !rules.IsUnknown() {
		e.Children = ParseOrderRules(rules)
	}
	return e
}

func (e OrderElement) name() (string, bool) { return knownString(e.Name) }

func (e OrderElement) position() (int64, bool) {
	if e.Position.IsNull() || e.Position.IsUnknown() {
		return 0, false
	}
	return e.Position.ValueInt64(), true
}

// label names an element by its tf_name, or by its position while the name is unknown: at validation time a reference is not evaluated yet.
func (e OrderElement) label() string {
	if n, ok := e.name(); ok {
		return fmt.Sprintf("%q", n)
	}
	if p, ok := e.position(); ok {
		return fmt.Sprintf("the item at position %d", p)
	}
	return "an item"
}

func (e OrderElement) describe() string {
	_, named := e.name()
	if p, ok := e.position(); named && ok {
		return fmt.Sprintf("%s (position %d)", e.label(), p)
	}
	return e.label()
}

// ValidateOrderItems checks the `items` of a policy on their own.
func ValidateOrderItems(l types.List) diag.Diagnostics {
	if l.IsUnknown() || l.IsNull() {
		return nil
	}
	return validateOrderList(path.Root("items"), ParseOrderItems(l))
}

// ValidateOrderRules checks the `rules` of a section on their own.
func ValidateOrderRules(l types.List) diag.Diagnostics {
	if l.IsUnknown() || l.IsNull() {
		return nil
	}
	return validateOrderList(path.Root("rules"), ParseOrderRules(l))
}

func validateOrderList(base path.Path, els []OrderElement) diag.Diagnostics {
	var d diag.Diagnostics
	byName, byPos := map[string]int{}, map[int64]int{}
	var prev *OrderElement
	for i, e := range els {
		p := base.AtListIndex(i)
		if e.Unknown {
			continue
		}
		if e.Count != 1 {
			d.AddAttributeError(p, "Item must hold exactly one thing",
				fmt.Sprintf("Each item holds exactly one of: rule or section. This one holds %d.", e.Count))
			continue
		}
		itemPath := p
		switch {
		case e.Direct:
		case e.Kind == OrderKindRule:
			itemPath = p.AtName("rule")
		default:
			itemPath = p.AtName("section")
			d = append(d, validateOrderList(itemPath.AtName("rules"), e.Children)...)
		}
		posPath := itemPath.AtName("position")
		name, named := e.name()
		if named {
			if j, dup := byName[name]; dup {
				d.AddAttributeError(itemPath.AtName("tf_name"), "tf_name used twice",
					fmt.Sprintf("%s and %s are both named %q. A tf_name must be unique within a container, since it is the key of placements.",
						els[j].label(), e.label(), name))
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
			if _, other := els[j].name(); other && named {
				who = els[j].label() + " and " + e.label()
			}
			d.AddAttributeError(posPath, "Position used twice",
				fmt.Sprintf("%s both have position %d. Positions must be unique within a container.", who, pos))
			continue
		}
		byPos[pos] = i
		// Only compared once both names are known, so the error can name the items.
		if prev != nil && named {
			if _, prevNamed := prev.name(); prevNamed {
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

// expectedOrder is the items sorted by position, one per line, for the error that asks the author to write them in that order.
func expectedOrder(els []OrderElement) string {
	var sorted []OrderElement
	for _, e := range els {
		if _, ok := e.position(); ok {
			sorted = append(sorted, e)
		}
	}
	slices.SortStableFunc(sorted, func(a, b OrderElement) int {
		pa, _ := a.position()
		pb, _ := b.position()
		return cmp.Compare(pa, pb)
	})
	parts := make([]string, len(sorted))
	for i, e := range sorted {
		p, _ := e.position()
		parts[i] = fmt.Sprintf("%d", p)
		if n, ok := e.name(); ok {
			parts[i] += fmt.Sprintf(" %q", n)
		}
	}
	return strings.Join(parts, "\n  ")
}
