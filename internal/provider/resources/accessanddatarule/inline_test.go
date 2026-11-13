// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

func inlineSchema(ctx context.Context) schema.Schema {
	return schema.Schema{Attributes: InlineAttributes(ctx)}
}

// inlineElement is a rule as a container's configuration holds it: the rule model written inline, with its
// tf_name and position.
func inlineElement(t *testing.T, model gen.AccessAndDataRuleModel, name string) types.Object {
	t.Helper()
	ctx := context.Background()
	inline := inlineSchema(ctx)
	inlineType := inline.Type().TerraformType(ctx)

	raw, err := core.ConvertRaw(rawFrom(t, Schema(ctx), model), inlineType)
	if err != nil {
		t.Fatal(err)
	}
	var attrs map[string]tftypes.Value
	if err := raw.As(&attrs); err != nil {
		t.Fatal(err)
	}
	attrs[InlineNameAttribute] = tftypes.NewValue(tftypes.String, name)
	attrs[InlinePositionAttribute] = tftypes.NewValue(tftypes.Number, 10)

	value, err := inline.Type().ValueFromTerraform(ctx, tftypes.NewValue(inlineType, attrs))
	if err != nil {
		t.Fatal(err)
	}
	object, ok := value.(types.Object)
	if !ok {
		t.Fatalf("got %T", value)
	}
	return object
}

func contentAt(t *testing.T, content types.Object, steps ...string) tftypes.Value {
	t.Helper()
	raw, err := content.ToTerraformValue(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return at(t, raw, steps...)
}

func nodeFor(element, content types.Object, name string) shared.OrderNode {
	return shared.OrderNode{
		Element: shared.OrderElement{Kind: shared.OrderKindRule, Count: 1, Object: element},
		Name:    name, Kind: shared.OrderKindRule, Content: content,
	}
}

func (f *fakeServer) inline() Inline { return NewInline(client.New(f.URL, "token")) }

func TestInlineAttributesAreAValidWriteOnlyList(t *testing.T) {
	ctx := context.Background()
	wrapper := schema.Schema{Attributes: map[string]schema.Attribute{
		"rules": schema.ListNestedAttribute{
			Optional: true, WriteOnly: true,
			NestedObject: schema.NestedAttributeObject{Attributes: InlineAttributes(ctx)},
		},
	}}
	if d := wrapper.ValidateImplementation(ctx); d.HasError() {
		t.Fatalf("the framework rejects it: %v", d)
	}
	if problems := core.Lint(wrapper); len(problems) != 0 {
		t.Errorf("lint: %v", problems)
	}

	attrs := InlineAttributes(ctx)
	if _, ok := attrs["id"]; ok {
		t.Error("an inline rule has no id: the container keeps it")
	}
	for _, name := range []string{InlineNameAttribute, InlinePositionAttribute, "name", "mode", "scope", "applications", "access", "tracking"} {
		a, ok := attrs[name]
		if !ok || !a.IsWriteOnly() || a.IsComputed() {
			t.Errorf("%s must be a write-only attribute that is not computed: %v", name, a)
		}
	}
	if !attrs[InlineNameAttribute].IsRequired() || !attrs[InlinePositionAttribute].IsRequired() {
		t.Error("tf_name and position are required")
	}
	if sets := walkSets(attrs); len(sets) != 0 {
		t.Errorf("there are no write-only sets: %v", sets)
	}
}

func walkSets(attrs map[string]schema.Attribute) []string {
	var out []string
	for name, a := range attrs {
		if _, ok := a.(schema.SetAttribute); ok {
			out = append(out, name)
		}
		for _, n := range walkSets(core.NestedAttributes(a)) {
			out = append(out, name+"."+n)
		}
	}
	return out
}

func TestContentTypeIsTheRuleWithoutItsID(t *testing.T) {
	ctx := context.Background()
	content := ContentType(ctx)
	if _, ok := content.AttrTypes["id"]; ok {
		t.Error("the id is kept beside the content, not in it")
	}
	rule := Schema(ctx).Type()
	ruleType, ok := rule.(types.ObjectType)
	if !ok || len(content.AttrTypes) != len(ruleType.AttrTypes)-1 {
		t.Errorf("every other attribute is in the content: %d of %d", len(content.AttrTypes), len(ruleType.AttrTypes))
	}
}

func TestInlineConversionsRoundTrip(t *testing.T) {
	ctx := context.Background()
	model := planFor(t, minimalParts())
	model.Id = types.StringValue("0RL01")
	raw, diags := rawFromModel(ctx, model)
	if diags.HasError() {
		t.Fatal(diags)
	}

	content, diags := contentFromRaw(ctx, raw)
	if diags.HasError() {
		t.Fatal(diags)
	}
	back, diags := rawFromContent(ctx, content, types.StringValue("0RL01"))
	if diags.HasError() {
		t.Fatal(diags)
	}
	if !back.Equal(raw) {
		t.Errorf("the rule must survive content and back.\ngot  %v\nwant %v", back, raw)
	}
}

func TestInlinePlanResolvesANewRuleFromTheDryRun(t *testing.T) {
	t.Parallel()
	server := newFakeServer(t, nil, storedRule(""))
	element := inlineElement(t, planFor(t, minimalParts()), "github")

	content, diags := server.inline().Plan(context.Background(), PlanRequest{
		Name: "github", Config: element, Prior: types.ObjectNull(ContentType(context.Background()).AttrTypes), Private: fakePrivate{},
	})
	if diags.HasError() {
		t.Fatal(diags)
	}
	if server.dryRuns.Load() != 1 || server.writes.Load() != 0 {
		t.Errorf("one dry run and no write, got %d and %d", server.dryRuns.Load(), server.writes.Load())
	}
	if got := contentAt(t, content, "tracking", "should_log_query_params"); !got.IsKnown() || got.IsNull() {
		t.Errorf("a value the configuration leaves out is what the server resolved, not unknown: %v", got)
	}
	var shouldLog bool
	if err := contentAt(t, content, "tracking", "should_log_query_params").As(&shouldLog); err != nil || !shouldLog {
		t.Errorf("the server resolves it to true: %v %v", shouldLog, err)
	}
	if got := contentAt(t, content, "name"); got.Equal(tftypes.NewValue(tftypes.String, nil)) {
		t.Error("a configured value stays")
	}
	if _, ok := content.Attributes()["id"]; ok {
		t.Error("the content has no id")
	}
	if posts := server.requestsTo("POST"); len(posts) != 1 || posts[0].body["positioning"] != nil {
		t.Errorf("a dry run is sent without positioning: %v", posts)
	}
}

func TestInlinePlanMakesNoDryRunWhileTheConfigurationIsUnknown(t *testing.T) {
	t.Parallel()
	server := newFakeServer(t, nil, storedRule(""))
	model := planFor(t, minimalParts())
	model.Description = types.StringUnknown()
	element := inlineElement(t, model, "github")

	content, diags := server.inline().Plan(context.Background(), PlanRequest{
		Name: "github", Config: element, Prior: types.ObjectNull(ContentType(context.Background()).AttrTypes), Private: fakePrivate{},
	})
	if diags.HasError() {
		t.Fatal(diags)
	}
	if server.dryRuns.Load() != 0 {
		t.Errorf("an unknown value cannot be sent: got %d dry runs", server.dryRuns.Load())
	}
	if got := contentAt(t, content, "tracking", "should_log_query_params"); got.IsKnown() {
		t.Errorf("what the server would resolve stays unknown: %v", got)
	}
}

// created runs a rule through Plan and CreateRule, leaving the records an apply leaves.
func created(t *testing.T, server *fakeServer, private fakePrivate, model gen.AccessAndDataRuleModel, name, sectionID string) (types.Object, types.Object) {
	t.Helper()
	ctx := context.Background()
	element := inlineElement(t, model, name)
	planned, diags := server.inline().Plan(ctx, PlanRequest{
		Name: name, Config: element, Prior: types.ObjectNull(ContentType(ctx).AttrTypes), Private: private,
	})
	if diags.HasError() {
		t.Fatal(diags)
	}
	server.acceptWrites = true
	id, stored, err := server.inline().Writer(private).CreateRule(ctx, nodeFor(element, planned, name), sectionID)
	if err != nil {
		t.Fatal(err)
	}
	if id != "0RL01" {
		t.Fatalf("got id %q", id)
	}
	return element, stored
}

func TestInlineCreateSendsPositioningAndRecordsTheApply(t *testing.T) {
	t.Parallel()
	server := newFakeServer(t, nil, storedRule(""))
	private := fakePrivate{}
	_, stored := created(t, server, private, planFor(t, minimalParts()), "github", "0SC01")

	posts := server.requestsTo("POST")
	var sent capturedRequest
	for _, p := range posts {
		if !p.dryRun {
			sent = p
		}
	}
	target, _ := sent.body["positioning"].(map[string]any)["target"].(map[string]any)
	if target["position"] != "bottom" || target["sectionId"] != "0SC01" {
		t.Errorf("a new rule goes to the bottom of its section: %v", sent.body["positioning"])
	}
	if !private.has(core.AppliedKey(core.AppliedConfigKey, "github")) || !private.has(core.AppliedKey(core.AppliedReadKey, "github")) {
		t.Errorf("both records are kept for the rule: %v", private)
	}
	if private.has(core.AppliedConfigKey) || private.has(core.AppliedKey(core.AppliedConfigKey, "other")) {
		t.Errorf("a record belongs to one rule: %v", private)
	}
	if got := contentAt(t, stored, "name"); got.IsNull() {
		t.Error("the stored content is the rule as stored")
	}
}

func TestInlineCreateAtTheTopLevelHasNoSection(t *testing.T) {
	t.Parallel()
	server := newFakeServer(t, nil, storedRule(""))
	created(t, server, fakePrivate{}, planFor(t, minimalParts()), "baseline", "")

	var sent capturedRequest
	for _, p := range server.requestsTo("POST") {
		if !p.dryRun {
			sent = p
		}
	}
	target, _ := sent.body["positioning"].(map[string]any)["target"].(map[string]any)
	if _, has := target["sectionId"]; has || target["position"] != "bottom" {
		t.Errorf("the top level is the bottom of the policy with no section: %v", target)
	}
}

func TestInlineUpdateSendsNoPositioning(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	server := newFakeServer(t, nil, storedRule(""))
	private := fakePrivate{}
	element, stored := created(t, server, private, planFor(t, minimalParts()), "github", "")

	if _, err := server.inline().Writer(private).UpdateRule(ctx, nodeFor(element, stored, "github"), "0RL01"); err != nil {
		t.Fatal(err)
	}
	puts := server.requestsTo("PUT")
	if len(puts) != 1 || puts[0].body["positioning"] != nil || puts[0].dryRun {
		t.Errorf("an update replaces the rule and never repositions it: %v", puts)
	}
}

func TestInlinePlanSkipsAnUnchangedRuleAndDryRunsAChangedOne(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	server := newFakeServer(t, nil, storedRule(""))
	private := fakePrivate{}
	model := planFor(t, minimalParts())
	element, stored := created(t, server, private, model, "github", "")
	before := server.dryRuns.Load()

	same, diags := server.inline().Plan(ctx, PlanRequest{Name: "github", Config: element, Prior: stored, PriorID: "0RL01", Private: private})
	if diags.HasError() {
		t.Fatal(diags)
	}
	if server.dryRuns.Load() != before {
		t.Errorf("a rule that has not changed makes no dry run, got %d more", server.dryRuns.Load()-before)
	}
	if !same.Equal(stored) {
		t.Errorf("it plans its prior content.\ngot  %v\nwant %v", same, stored)
	}

	changed := model
	changed.Description = types.StringValue("now described")
	_, diags = server.inline().Plan(ctx, PlanRequest{
		Name: "github", Config: inlineElement(t, changed, "github"), Prior: stored, PriorID: "0RL01", Private: private,
	})
	if diags.HasError() {
		t.Fatal(diags)
	}
	if server.dryRuns.Load() != before+1 {
		t.Errorf("a changed rule dry-runs: got %d more", server.dryRuns.Load()-before)
	}
	if puts := server.requestsTo("PUT"); len(puts) != 1 || !puts[0].dryRun {
		t.Errorf("an existing rule is dry-run with a PUT: %v", puts)
	}

	_, diags = server.inline().Plan(ctx, PlanRequest{Name: "other", Config: element, Prior: stored, PriorID: "0RL01", Private: private})
	if diags.HasError() {
		t.Fatal(diags)
	}
	if server.dryRuns.Load() != before+2 {
		t.Errorf("another rule has no record of its own, so it dry-runs: got %d more", server.dryRuns.Load()-before)
	}
}

func TestInlineReadSkipsTheDryRunWhenTheGETIsTheOneTheStateWasWrittenFrom(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	server := newFakeServer(t, nil, storedRule(""))
	private := fakePrivate{}
	_, stored := created(t, server, private, planFor(t, minimalParts()), "github", "")
	before := server.dryRuns.Load()

	got, diags := server.inline().Read(ctx, ReadRequest{ID: "0RL01", Name: "github", Prior: stored, Private: private})
	if diags.HasError() {
		t.Fatal(diags)
	}
	if server.dryRuns.Load() != before || !got.Equal(stored) {
		t.Errorf("an unchanged GET gives the state back with no dry run: %d more, equal %v", server.dryRuns.Load()-before, got.Equal(stored))
	}
}

// A configured value the server does not store makes the state differ from the GET for good. Only the
// record of the GET it was written from tells that the GET has not changed, so no dry run is needed.
func TestInlineReadSkipsTheDryRunForAStateThatDiffersFromAnUnchangedGET(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	server := newFakeServer(t, nil, storedRule(""))
	private := fakePrivate{}

	model := planFor(t, minimalParts())
	model.Id = types.StringValue("0RL01")
	model.Description = types.StringValue("kept although the server stores none")
	raw, diags := rawFromModel(ctx, model)
	if diags.HasError() {
		t.Fatal(diags)
	}
	prior, diags := contentFromRaw(ctx, raw)
	if diags.HasError() {
		t.Fatal(diags)
	}
	private.record(core.AppliedKey(core.AppliedReadKey, "github"), responseOf(t, storedRule("")).fingerprint())

	got, diags := server.inline().Read(ctx, ReadRequest{ID: "0RL01", Name: "github", Prior: prior, Private: private})
	if diags.HasError() {
		t.Fatal(diags)
	}
	if server.dryRuns.Load() != 0 || !got.Equal(prior) {
		t.Errorf("a GET that has not changed gives the state back with no dry run: %d dry runs, equal %v", server.dryRuns.Load(), got.Equal(prior))
	}

	other, diags := server.inline().Read(ctx, ReadRequest{ID: "0RL01", Name: "another", Prior: prior, Private: private})
	if diags.HasError() {
		t.Fatal(diags)
	}
	if server.dryRuns.Load() != 1 {
		t.Errorf("a rule with no record of its own looks again: got %d dry runs", server.dryRuns.Load())
	}
	_ = other
}

func TestInlineReadShowsAChangeMadeOutsideTerraform(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	server := newFakeServer(t, nil, storedRule(""))
	private := fakePrivate{}
	_, stored := created(t, server, private, planFor(t, minimalParts()), "github", "")

	server.stored = storedRuleWithName("renamed in the UI")
	got, diags := server.inline().Read(ctx, ReadRequest{ID: "0RL01", Name: "github", Prior: stored, Private: private})
	if diags.HasError() {
		t.Fatal(diags)
	}
	var name string
	if err := contentAt(t, got, "name").As(&name); err != nil || name != "renamed in the UI" {
		t.Errorf("drift must show: %q %v", name, err)
	}
	if private.has(core.AppliedKey(core.AppliedConfigKey, "github")) {
		t.Error("a rule changed outside Terraform forgets the record of what was applied, so the next plan dry-runs")
	}
}

func storedRuleWithName(name string) string {
	return `{"id":"0RL01","name":"` + name + `",` + storedRule("")[len(`{"id":"0RL01","name":"example",`):]
}

func TestInlineReadOfAnImportTakesTheGETAsItIs(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	server := newFakeServer(t, nil, storedRule(""))
	private := fakePrivate{}

	got, diags := server.inline().Read(ctx, ReadRequest{
		ID: "0RL01", Name: "github", Prior: types.ObjectNull(ContentType(ctx).AttrTypes), Private: private,
	})
	if diags.HasError() {
		t.Fatal(diags)
	}
	var name string
	if err := contentAt(t, got, "name").As(&name); err != nil || name != "example" {
		t.Errorf("got %q %v", name, err)
	}
	if server.dryRuns.Load() != 0 {
		t.Errorf("an import has nothing to compare with, got %d dry runs", server.dryRuns.Load())
	}
	if !private.has(core.AppliedKey(core.AppliedReadKey, "github")) {
		t.Error("an import records the GET it was filled from")
	}
}

func TestValidateInlineReportsUnderTheRulesPath(t *testing.T) {
	ctx := context.Background()
	parts := minimalParts()
	parts.applications = &ApplicationsAPI{
		Saas: &SaasAPI{AccessMode: "all", Specific: &SaasSpecificAPI{Urls: UrlPatterns{"*://example.com/*"}}},
	}
	element := inlineElement(t, planFor(t, parts), "github")

	base := path.Root("items").AtListIndex(1).AtName("rule")
	diags := ValidateInline(ctx, base, element)
	if !diags.HasError() {
		t.Fatal("a specific block under a mode that is not specific must be rejected")
	}
	for _, d := range diags.Errors() {
		withPath, ok := d.(diag.DiagnosticWithPath)
		if !ok || !strings.HasPrefix(withPath.Path().String(), base.String()+".applications") {
			t.Errorf("the error must be under %s.applications: %v", base, d)
		}
	}
	if d := ValidateInline(ctx, base, inlineElement(t, planFor(t, minimalParts()), "ok")); d.HasError() {
		t.Errorf("a valid rule has no error: %v", d)
	}
	if d := ValidateInline(ctx, base, types.ObjectNull(element.AttributeTypes(ctx))); d.HasError() {
		t.Errorf("nothing to validate: %v", d)
	}
}
