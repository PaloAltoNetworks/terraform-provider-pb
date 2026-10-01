// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Internal, unlike the rest of the scope tests: the per-dimension plan structs
// are unexported and this needs to reflect over them.
package shared

import (
	"reflect"
	"sort"
	"testing"
)

// scopeDimensions repeats what ScopePlan and the per-dimension plan structs
// already say: which dimensions exist, and which id lists each one carries.
// Nothing makes the two agree, so a dimension added to one and not the other
// would leave ValidateScope quietly skipping it.
func TestScopeDimensionsMatchScopePlan(t *testing.T) {
	// dimension name -> the struct holding that dimension's attributes
	structs := map[string]any{
		"device_groups": deviceGroupsPlan{},
		"locations":     locationsPlan{},
		"private_ips":   privateIpsPlan{},
		"public_ips":    publicIpsPlan{},
		"users":         usersPlan{},
	}

	t.Run("same dimensions", func(t *testing.T) {
		assertSameSet(t, "dimension", tfsdkTags(ScopePlan{}), keys(scopeDimensions))
	})

	t.Run("every dimension has a struct", func(t *testing.T) {
		assertSameSet(t, "dimension", keys(scopeDimensions), keys(structs))
	})

	for name, v := range structs {
		t.Run("lists in "+name, func(t *testing.T) {
			var want []string
			for _, tag := range tfsdkTags(v) {
				if tag != "is_any" {
					want = append(want, tag)
				}
			}
			assertSameSet(t, name+" list", want, scopeDimensions[name])
		})
	}
}

func tfsdkTags(v any) []string {
	var out []string
	rt := reflect.TypeOf(v)
	for i := range rt.NumField() {
		if tag, ok := rt.Field(i).Tag.Lookup("tfsdk"); ok {
			out = append(out, tag)
		}
	}
	return out
}

func keys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func assertSameSet(t *testing.T, label string, want, got []string) {
	t.Helper()
	sort.Strings(want)
	sort.Strings(got)
	if !reflect.DeepEqual(want, got) {
		t.Errorf("%s mismatch:\n  scope.go:            %v\n  scope_validation.go: %v", label, want, got)
	}
}
