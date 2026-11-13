// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

// PlanRequest is one inline rule to plan.
type PlanRequest struct {
	// Name is the rule's tf_name, which names its records in private state.
	Name string
	// Config is the rule as written, with its tf_name and position.
	Config types.Object
	// Prior is the rule's content in the prior state, null for a rule that is new, and PriorID is its id.
	Prior   types.Object
	PriorID string
	Private core.PrivateGetter
}

// Plan is the content a rule will have after the apply: what the configuration asks for, with every
// value the configuration leaves out filled in from the server's dry run. It does for an inline rule
// what ModifyPlan does for the rule resource (plan.go), and shares its pieces.
//
// A rule that has not changed since the last apply makes no dry run and plans its prior content. A
// rule whose configuration still holds unknown values makes none either: the values it leaves out
// stay unknown, and Terraform plans again during apply, when they are known.
func (in Inline) Plan(ctx context.Context, req PlanRequest) (types.Object, diag.Diagnostics) {
	var diags diag.Diagnostics
	s := shapesOf(ctx)
	failed := types.ObjectNull(s.contentType.AttrTypes)

	configRaw, err := ruleRawFromConfig(ctx, req.Config)
	if err != nil {
		diags.AddError("Could not read the rule "+req.Name, err.Error())
		return failed, diags
	}

	var priorRaw tftypes.Value
	existing := !req.Prior.IsNull() && req.PriorID != ""
	if existing {
		var d diag.Diagnostics
		priorRaw, d = rawFromContent(ctx, req.Prior, types.StringValue(req.PriorID))
		diags.Append(d...)
		if diags.HasError() {
			return failed, diags
		}
	}
	proposed, err := core.Propose(ctx, s.schema, configRaw, priorRaw)
	if err != nil {
		diags.AddError("Could not plan the rule "+req.Name, err.Error())
		return failed, diags
	}
	if !configRaw.IsFullyKnown() {
		return contentOrFail(ctx, proposed, &diags, failed)
	}

	// The request is built from the configuration, not from the proposal: the proposal carries the
	// prior value for an attribute the configuration left out, which would mean "keep" where a full
	// replace means "reset to the default".
	configModel, d := modelFromRaw(ctx, configRaw)
	diags.Append(d...)
	if diags.HasError() {
		return failed, diags
	}
	body := BodyFromPlan(ctx, configModel, &diags)
	if diags.HasError() {
		return failed, diags
	}

	if existing && core.UnchangedSinceApply(ctx, req.Private, inlineKeys(req.Name).config, body, proposed, priorRaw) {
		return req.Prior, diags
	}

	var api Response
	if existing {
		api, err = in.api.DryRunUpdate(ctx, req.PriorID, body)
	} else {
		api, err = in.api.DryRunCreate(ctx, body)
	}
	if existing && errors.Is(err, client.ErrNotFound) {
		// The rule was deleted outside Terraform and the plan runs without a refresh: there is nothing
		// to resolve against, so the plan stays as proposed.
		return contentOrFail(ctx, proposed, &diags, failed)
	}
	if err != nil {
		core.Failed(&diags, "dry-running", Label, req.PriorID, err)
		return failed, diags
	}

	proposedModel, d := modelFromRaw(ctx, proposed)
	diags.Append(d...)
	if diags.HasError() {
		return failed, diags
	}
	resolved := StateFromAPI(ctx, api, proposedModel, &diags)
	if diags.HasError() {
		return failed, diags
	}
	if !existing {
		resolved.Id = types.StringUnknown()
	}
	resolvedRaw, d := rawFromModel(ctx, resolved)
	diags.Append(d...)
	if diags.HasError() {
		return failed, diags
	}

	plan := tfsdk.Plan{Schema: s.schema, Raw: proposed}
	core.MergeResolved(ctx, tfsdk.Config{Schema: s.schema, Raw: configRaw}, &plan, resolvedRaw, &diags)
	if diags.HasError() {
		return failed, diags
	}
	return contentOrFail(ctx, plan.Raw, &diags, failed)
}

func contentOrFail(ctx context.Context, raw tftypes.Value, diags *diag.Diagnostics, failed types.Object) (types.Object, diag.Diagnostics) {
	content, d := contentFromRaw(ctx, raw)
	diags.Append(d...)
	if diags.HasError() {
		return failed, *diags
	}
	return content, *diags
}

// Writer writes the rules of a container: a shared.RuleWriter. Each write leaves the two records that
// let a later plan and refresh skip the dry run, in the private state it is given.
type Writer struct {
	in      Inline
	private core.PrivateSetter
	diags   diag.Diagnostics
}

// Diagnostics are the warnings of the writes so far: a record that could not be kept, which costs the next
// plan a dry run and nothing else. The container shows them once the apply is done.
func (w *Writer) Diagnostics() diag.Diagnostics { return w.diags }

var _ shared.RuleWriter = (*Writer)(nil)

// Writer returns a writer that records what it writes in private.
func (in Inline) Writer(private core.PrivateSetter) *Writer { return &Writer{in: in, private: private} }

// bottomOf places a new rule at the bottom of a container: a section, or the top level when sectionID
// is empty.
func bottomOf(sectionID string) *Positioning {
	target := PositioningTarget{Position: "bottom"}
	if sectionID != "" {
		target.SectionID = &sectionID
	}
	return &Positioning{Target: target}
}

// request is what a write sends for a node: the request the configuration asks for, which is what the
// dry run showed, and the content the node was planned with.
func (w *Writer) request(ctx context.Context, n shared.OrderNode, id types.String) (Body, tftypes.Value, error) {
	var diags diag.Diagnostics
	configRaw, err := ruleRawFromConfig(ctx, n.Element.Object)
	if err != nil {
		return Body{}, tftypes.Value{}, err
	}
	configModel, d := modelFromRaw(ctx, configRaw)
	diags.Append(d...)
	body := BodyFromPlan(ctx, configModel, &diags)
	planned, d := rawFromContent(ctx, n.Content, id)
	diags.Append(d...)
	if diags.HasError() {
		return Body{}, tftypes.Value{}, errors.New(diags.Errors()[0].Detail())
	}
	return body, planned, nil
}

// CreateRule creates the rule at the bottom of its container and returns its id and stored content.
func (w *Writer) CreateRule(ctx context.Context, n shared.OrderNode, sectionID string) (string, types.Object, error) {
	body, planned, err := w.request(ctx, n, types.StringUnknown())
	if err != nil {
		return "", types.ObjectNull(shapesOf(ctx).contentType.AttrTypes), err
	}
	sent := body
	sent.Positioning = bottomOf(sectionID)
	written, err := w.in.api.Create(ctx, sent)
	if err != nil {
		return "", types.ObjectNull(shapesOf(ctx).contentType.AttrTypes), err
	}
	content, err := w.afterWrite(ctx, n.Name, written.Id, body, planned, written)
	return written.Id, content, err
}

// UpdateRule replaces the rule and returns its stored content.
func (w *Writer) UpdateRule(ctx context.Context, n shared.OrderNode, id string) (types.Object, error) {
	body, planned, err := w.request(ctx, n, types.StringValue(id))
	if err != nil {
		return types.ObjectNull(shapesOf(ctx).contentType.AttrTypes), err
	}
	written, err := w.in.api.Update(ctx, id, body)
	if err != nil {
		return types.ObjectNull(shapesOf(ctx).contentType.AttrTypes), err
	}
	return w.afterWrite(ctx, n.Name, id, body, planned, written)
}

// DeleteRule deletes the rule.
func (w *Writer) DeleteRule(ctx context.Context, id string) error {
	return w.in.api.Delete(ctx, id)
}

// afterWrite reads the rule back, decides the content the state holds (core.Reconcile keeps a planned
// value the server confirmed it stored as promised), and records what this apply wrote.
func (w *Writer) afterWrite(ctx context.Context, name, id string, body Body, planned tftypes.Value, written Response) (types.Object, error) {
	read, err := w.readBack(ctx, id)
	if err != nil {
		return types.ObjectNull(shapesOf(ctx).contentType.AttrTypes), fmt.Errorf("reading rule %s back after writing it: %w", id, err)
	}
	var diags diag.Diagnostics
	plannedModel, d := modelFromRaw(ctx, planned)
	diags.Append(d...)
	if diags.HasError() {
		return types.ObjectNull(shapesOf(ctx).contentType.AttrTypes), errors.New(diags.Errors()[0].Detail())
	}
	reconciled, d := reconcileRaw(ctx, planned, plannedModel, written, read)
	diags.Append(d...)
	if diags.HasError() {
		return types.ObjectNull(shapesOf(ctx).contentType.AttrTypes), errors.New(diags.Errors()[0].Detail())
	}

	keys := inlineKeys(name)
	w.diags.Append(core.RecordHash(ctx, w.private, keys.config, body)...)
	w.diags.Append(core.RecordHash(ctx, w.private, keys.read, read.fingerprint())...)
	content, d := contentFromRaw(ctx, reconciled)
	diags.Append(d...)
	if diags.HasError() {
		return types.ObjectNull(shapesOf(ctx).contentType.AttrTypes), errors.New(diags.Errors()[0].Detail())
	}
	return content, nil
}

// readBackAttempts is how many times a rule is read after it was written before it is reported missing, and
// readBackDelay the wait between them. The API has answered 404 for a rule it had just created, so a rule
// that was written is looked for again before the write is called a failure.
const readBackAttempts = 3

var readBackDelay = 300 * time.Millisecond

func (w *Writer) readBack(ctx context.Context, id string) (Response, error) {
	for attempt := 1; ; attempt++ {
		read, err := w.in.api.Read(ctx, id)
		if !errors.Is(err, client.ErrNotFound) || attempt == readBackAttempts {
			return read, err
		}
		select {
		case <-ctx.Done():
			return read, ctx.Err()
		case <-time.After(readBackDelay):
		}
	}
}

// reconcileRaw decides a rule's raw value from the read, keeping each planned value the server confirmed
// it stored as promised. planned is the plan after a write, or the prior state on a refresh; resolved is
// the write's response, or a dry run of the prior state.
func reconcileRaw(ctx context.Context, planned tftypes.Value, plannedModel gen.AccessAndDataRuleModel, resolved, read Response) (tftypes.Value, diag.Diagnostics) {
	var diags diag.Diagnostics
	resolvedModel := StateFromAPI(ctx, resolved, plannedModel, &diags)
	readModel := StateFromAPI(ctx, read, plannedModel, &diags)
	if diags.HasError() {
		return tftypes.Value{}, diags
	}
	resolvedRaw, d := rawFromModel(ctx, resolvedModel)
	diags.Append(d...)
	readRaw, d := rawFromModel(ctx, readModel)
	diags.Append(d...)
	if diags.HasError() {
		return tftypes.Value{}, diags
	}
	reconciled, err := core.Reconcile(planned, resolvedRaw, readRaw)
	if err != nil {
		diags.AddError("Could not reconcile the stored rule with the plan", err.Error())
		return tftypes.Value{}, diags
	}
	return reconciled, diags
}

// ReadRequest is one inline rule to refresh.
type ReadRequest struct {
	ID   string
	Name string
	// Prior is the rule's content in the prior state, null for an import.
	Prior   types.Object
	Private core.PrivateState
}

// Read is the content a rule has now. It does for an inline rule what Read does for the rule resource
// (resource.go): a GET, no dry run when the GET is the one the state was written from, and otherwise a
// dry run of the prior state to tell a default the server omits from a change made outside Terraform.
func (in Inline) Read(ctx context.Context, req ReadRequest) (types.Object, diag.Diagnostics) {
	var diags diag.Diagnostics
	failed := types.ObjectNull(shapesOf(ctx).contentType.AttrTypes)

	read, err := in.api.Read(ctx, req.ID)
	if err != nil {
		core.Failed(&diags, "reading", Label, req.ID, err)
		return failed, diags
	}

	importing := req.Prior.IsNull()
	fingerprint := read.fingerprint()
	if !importing && core.HashMatches(ctx, req.Private, inlineKeys(req.Name).read, fingerprint) {
		return req.Prior, diags
	}

	priorRaw, priorModel, d := priorOf(ctx, req)
	diags.Append(d...)
	if diags.HasError() {
		return failed, diags
	}
	readModel := StateFromAPI(ctx, read, priorModel, &diags)
	if diags.HasError() {
		return failed, diags
	}
	readRaw, d := rawFromModel(ctx, readModel)
	diags.Append(d...)
	if diags.HasError() {
		return failed, diags
	}

	after := readRaw
	if !importing && !readRaw.Equal(priorRaw) {
		body := BodyFromPlan(ctx, priorModel, &diags)
		if diags.HasError() {
			return failed, diags
		}
		resolved, err := in.api.DryRunUpdate(ctx, req.ID, body)
		if err != nil {
			diags.AddWarning("Could not check the stored rule against the dry run",
				"Values the server stores differently from how they are configured may show as changes. "+err.Error())
		} else {
			after, d = reconcileRaw(ctx, priorRaw, priorModel, resolved, read)
			diags.Append(d...)
			if diags.HasError() {
				return failed, diags
			}
		}
	}
	recordRefresh(ctx, req.Private, inlineKeys(req.Name), importing, priorRaw, after, fingerprint, &diags)
	return contentOrFail(ctx, after, &diags, failed)
}

// priorOf is the prior rule as a raw value and a model. An import has none: it is a rule of nulls with
// the id.
func priorOf(ctx context.Context, req ReadRequest) (tftypes.Value, gen.AccessAndDataRuleModel, diag.Diagnostics) {
	id := types.StringValue(req.ID)
	if req.Prior.IsNull() {
		s := shapesOf(ctx)
		attrs := map[string]tftypes.Value{}
		for name, t := range s.rawType.AttributeTypes {
			attrs[name] = tftypes.NewValue(t, nil)
		}
		raw := tftypes.NewValue(s.rawType, attrs)
		model, diags := modelFromRaw(ctx, raw)
		model.Id = id
		return raw, model, diags
	}
	raw, diags := rawFromContent(ctx, req.Prior, id)
	if diags.HasError() {
		return raw, gen.AccessAndDataRuleModel{}, diags
	}
	model, d := modelFromRaw(ctx, raw)
	diags.Append(d...)
	return raw, model, diags
}
