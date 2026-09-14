// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package core

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

type fakeModel struct {
	Id   types.String `tfsdk:"id"`
	Name types.String `tfsdk:"name"`
	Note types.String `tfsdk:"note"`
}

func fakeSchema() schema.Schema {
	return schema.Schema{Attributes: map[string]schema.Attribute{
		"id":   schema.StringAttribute{Computed: true},
		"name": schema.StringAttribute{Required: true},
		"note": schema.StringAttribute{Optional: true},
	}}
}

func emptyState(ctx context.Context) tfsdk.State {
	s := fakeSchema()
	return tfsdk.State{Schema: s, Raw: tftypes.NewValue(s.Type().TerraformType(ctx), nil)}
}

// SetState is the guard against KNOWN_ISSUES.md #10: a value left unknown after
// apply is rejected by Terraform core with no clue which attribute is at fault,
// and only after the write has succeeded.
func TestSetStateReportsUnknowns(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	state := emptyState(ctx)
	var diags diag.Diagnostics

	// note is left unknown, as it would be if StateFromAPI never assigned it.
	SetState(ctx, &state, &fakeModel{
		Id:   types.StringValue("id-1"),
		Name: types.StringValue("n"),
		Note: types.StringUnknown(),
	}, "Fake", "create", &diags)

	if !diags.HasError() {
		t.Fatal("expected an error: note was left unknown")
	}
	text := diagnosticsText(diags)
	if !strings.Contains(text, "note") {
		t.Errorf("diagnostic does not name the offending attribute:\n%s", text)
	}
	if !strings.Contains(text, "create") {
		t.Errorf("diagnostic does not name the operation:\n%s", text)
	}
}

func TestSetStateAcceptsFullyKnown(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	state := emptyState(ctx)
	var diags diag.Diagnostics

	SetState(ctx, &state, &fakeModel{
		Id:   types.StringValue("id-1"),
		Name: types.StringValue("n"),
		Note: types.StringNull(), // null is known; only unknown is a problem
	}, "Fake", "create", &diags)

	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}

	var got fakeModel
	if d := state.Get(ctx, &got); d.HasError() {
		t.Fatalf("reading back: %v", d)
	}
	if got.Id.ValueString() != "id-1" {
		t.Errorf("id = %q, want id-1", got.Id.ValueString())
	}
}

// The orphan message is the one diagnostic whose exact content matters: it is
// read by someone whose apply just failed after a successful write, and it has
// to stop them deleting the state file.
func TestOrphanedAfterCreate(t *testing.T) {
	t.Parallel()

	var diags diag.Diagnostics
	OrphanedAfterCreate(&diags, "Fake", "id-1", errBoom{})

	text := diagnosticsText(diags)
	for _, want := range []string{"id-1", "terraform import", "not tracked in state"} {
		if !strings.Contains(text, want) {
			t.Errorf("orphan diagnostic does not mention %q:\n%s", want, text)
		}
	}
}

func TestStaleAfterUpdate(t *testing.T) {
	t.Parallel()

	var diags diag.Diagnostics
	StaleAfterUpdate(&diags, "Fake", "id-1", errBoom{})

	text := diagnosticsText(diags)
	// The write landed, so the advice is refresh — not import, and not retry.
	if !strings.Contains(text, "refresh") {
		t.Errorf("stale diagnostic does not suggest refresh:\n%s", text)
	}
}

func TestFailed(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ name, verb, id, want string }{
		{"with id", "reading", "id-1", "reading Fake (id-1)"},
		{"without id", "listing", "", "listing Fake:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			Failed(&diags, tc.verb, "Fake", tc.id, errBoom{})
			if text := diagnosticsText(diags); !strings.Contains(text, tc.want) {
				t.Errorf("diagnostic = %q, want it to contain %q", text, tc.want)
			}
		})
	}
}

func TestHTTPClient(t *testing.T) {
	t.Parallel()

	// The framework calls Configure before the provider is configured. That is
	// not an error, it just means there is nothing to do yet.
	var diags diag.Diagnostics
	if _, ok := HTTPClient[*fakeClient](nil, &diags); ok {
		t.Error("nil ProviderData reported a client")
	}
	if diags.HasError() {
		t.Errorf("nil ProviderData must not be an error: %v", diags)
	}

	if _, ok := HTTPClient[*fakeClient]("not a client", &diags); ok {
		t.Error("a wrong-typed ProviderData reported a client")
	}
	if !diags.HasError() {
		t.Error("a wrong-typed ProviderData must be an error")
	}

	diags = nil
	want := &fakeClient{}
	got, ok := HTTPClient[*fakeClient](want, &diags)
	if !ok || got != want {
		t.Errorf("HTTPClient returned (%v, %v), want the client", got, ok)
	}
	if diags.HasError() {
		t.Errorf("unexpected diagnostics: %v", diags)
	}
}

// fakeClient stands in for the provider's HTTP client. core does not know what
// that type is, which is the point of HTTPClient being generic.
type fakeClient struct{}

type errBoom struct{}

func (errBoom) Error() string { return "boom" }

func diagnosticsText(diags diag.Diagnostics) string {
	var b strings.Builder
	for _, d := range diags {
		b.WriteString(d.Summary())
		b.WriteString("\n")
		b.WriteString(d.Detail())
		b.WriteString("\n")
	}
	return b.String()
}
