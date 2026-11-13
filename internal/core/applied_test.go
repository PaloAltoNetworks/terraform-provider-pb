// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package core_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
)

// memoryPrivate is private state kept in a map. A test keeps one instance across calls to model
// what Terraform saves between commands.
type memoryPrivate map[string][]byte

func (m memoryPrivate) GetKey(_ context.Context, key string) ([]byte, diag.Diagnostics) {
	return m[key], nil
}

func (m memoryPrivate) SetKey(_ context.Context, key string, value []byte) diag.Diagnostics {
	if len(value) == 0 {
		delete(m, key)
		return nil
	}
	m[key] = value
	return nil
}

// failingPrivate refuses every write, as private state that was never initialized does.
type failingPrivate struct{ memoryPrivate }

func (failingPrivate) SetKey(context.Context, string, []byte) diag.Diagnostics {
	var d diag.Diagnostics
	d.AddError("Uninitialized ProviderData", "ProviderData must be initialized before it is used.")
	return d
}

type fingerprinted struct {
	Name  string         `json:"name"`
	Flags map[string]int `json:"flags"`
}

func TestRecordedHashMatchesTheSameValue(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p := memoryPrivate{}
	v := fingerprinted{Name: "rule", Flags: map[string]int{"a": 1, "b": 2}}

	if d := core.RecordHash(ctx, p, core.AppliedConfigKey, v); len(d) != 0 {
		t.Fatal(d)
	}

	if !core.HashMatches(ctx, p, core.AppliedConfigKey, v) {
		t.Error("want the recorded value to match itself")
	}
}

// Private state must be valid JSON, or the framework rejects the write.
func TestRecordedHashIsAJSONString(t *testing.T) {
	t.Parallel()
	p := memoryPrivate{}

	core.RecordHash(context.Background(), p, core.AppliedReadKey, fingerprinted{Name: "rule"})

	var stored string
	if err := json.Unmarshal(p[core.AppliedReadKey], &stored); err != nil || stored == "" {
		t.Errorf("stored %q, want a JSON string holding the hash: %v", p[core.AppliedReadKey], err)
	}
}

func TestHashMatchesIsFalseForADifferentValue(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p := memoryPrivate{}
	core.RecordHash(ctx, p, core.AppliedConfigKey, fingerprinted{Name: "rule"})

	if core.HashMatches(ctx, p, core.AppliedConfigKey, fingerprinted{Name: "renamed"}) {
		t.Error("want a changed value not to match")
	}
}

func TestHashMatchesIsFalseWithoutARecord(t *testing.T) {
	t.Parallel()

	if core.HashMatches(context.Background(), memoryPrivate{}, core.AppliedConfigKey, fingerprinted{}) {
		t.Error("want no match when nothing was recorded")
	}
}

func TestHashMatchesIsFalseForAnUnreadableRecord(t *testing.T) {
	t.Parallel()

	for name, raw := range map[string]string{
		"not json":       `not json`,
		"not a string":   `42`,
		"an object":      `{"hash":"abc"}`,
		"another string": `"abc"`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := memoryPrivate{core.AppliedConfigKey: []byte(raw)}

			if core.HashMatches(context.Background(), p, core.AppliedConfigKey, fingerprinted{}) {
				t.Errorf("want %s to count as no record", raw)
			}
		})
	}
}

func TestHashMatchesDoesNotMixUpKeys(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p := memoryPrivate{}
	v := fingerprinted{Name: "rule"}
	core.RecordHash(ctx, p, core.AppliedConfigKey, v)

	if core.HashMatches(ctx, p, core.AppliedReadKey, v) {
		t.Error("want a record under one key not to match under the other")
	}
}

func TestForgetHashRemovesTheRecord(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p := memoryPrivate{}
	v := fingerprinted{Name: "rule"}
	core.RecordHash(ctx, p, core.AppliedConfigKey, v)
	core.RecordHash(ctx, p, core.AppliedReadKey, v)

	if d := core.ForgetHash(ctx, p, core.AppliedConfigKey); len(d) != 0 {
		t.Fatal(d)
	}

	if core.HashMatches(ctx, p, core.AppliedConfigKey, v) {
		t.Error("want the forgotten record gone")
	}
	if !core.HashMatches(ctx, p, core.AppliedReadKey, v) {
		t.Error("want the other record kept")
	}
}

func TestHashIsTheSameForEqualValues(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p := memoryPrivate{}
	first := fingerprinted{Name: "rule", Flags: map[string]int{"a": 1, "b": 2, "c": 3}}
	core.RecordHash(ctx, p, core.AppliedConfigKey, first)

	second := fingerprinted{Name: "rule", Flags: map[string]int{}}
	for _, k := range []string{"c", "a", "b"} {
		second.Flags[k] = map[string]int{"a": 1, "b": 2, "c": 3}[k]
	}

	if !core.HashMatches(ctx, p, core.AppliedConfigKey, second) {
		t.Error("want equal values to hash the same however the map was built")
	}
}

// A record that cannot be kept costs a dry run later. It must not fail a write that already happened.
func TestRecordingFailsOnlyWithAWarning(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	cases := map[string]func() diag.Diagnostics{
		"the write is refused": func() diag.Diagnostics {
			return core.RecordHash(ctx, failingPrivate{}, core.AppliedConfigKey, fingerprinted{})
		},
		"the value cannot be hashed": func() diag.Diagnostics {
			return core.RecordHash(ctx, memoryPrivate{}, core.AppliedConfigKey, make(chan int))
		},
		"forgetting is refused": func() diag.Diagnostics {
			return core.ForgetHash(ctx, failingPrivate{}, core.AppliedConfigKey)
		},
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := run()

			if d.HasError() {
				t.Errorf("want no error, got %v", d)
			}
			if d.WarningsCount() != 1 {
				t.Errorf("want one warning, got %v", d)
			}
		})
	}
}

func TestUnchangedSinceApply(t *testing.T) {
	ctx := context.Background()
	p := memoryPrivate{}
	request := map[string]string{"name": "a"}
	same := tftypes.NewValue(tftypes.String, "x")
	other := tftypes.NewValue(tftypes.String, "y")

	if core.UnchangedSinceApply(ctx, p, core.AppliedConfigKey, request, same, same) {
		t.Error("no record yet: it must not skip")
	}
	core.RecordHash(ctx, p, core.AppliedConfigKey, request)
	if !core.UnchangedSinceApply(ctx, p, core.AppliedConfigKey, request, same, same) {
		t.Error("same request and plan equal to the state: skip")
	}
	if core.UnchangedSinceApply(ctx, p, core.AppliedConfigKey, map[string]string{"name": "b"}, same, same) {
		t.Error("a changed request must not skip")
	}
	if core.UnchangedSinceApply(ctx, p, core.AppliedConfigKey, request, same, other) {
		t.Error("a plan that differs from the state must not skip")
	}
	if core.UnchangedSinceApply(ctx, p, core.AppliedKey(core.AppliedConfigKey, "other-rule"), request, same, same) {
		t.Error("a record belongs to one rule: another rule's key has none")
	}
}

func TestAppliedKeyGivesEachRuleItsOwnRecord(t *testing.T) {
	if core.AppliedKey(core.AppliedConfigKey, "a") == core.AppliedKey(core.AppliedConfigKey, "b") {
		t.Fatal("two rules must not share a key")
	}
	if core.AppliedKey(core.AppliedConfigKey, "a") == core.AppliedConfigKey {
		t.Fatal("a rule's key must differ from the resource's own")
	}
}
