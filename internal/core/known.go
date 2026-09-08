// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package core

import (
	"context"
	"strconv"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// checkNoUnknowns fails the apply if any attribute is still unknown after a
// write, naming the attributes.
//
// Terraform core rejects this on its own, but as "Provider returned invalid
// result object after apply" with no indication of which attribute is at fault —
// and it rejects it *after* the write has succeeded, so the object exists and the
// state entry does not (KNOWN_ISSUES.md #10). The cause is always the same shape
// of mistake: StateFromAPI left an attribute untouched that nothing else fills
// in, usually because the response does not carry it.
//
// Reporting it here does not prevent the orphan, but it turns a generic core
// error into a provider bug report that names the attribute.
func (e *resourceEngine[M, B, R]) checkNoUnknowns(ctx context.Context, raw tftypes.Value, op string, diags *diag.Diagnostics) {
	if diags.HasError() {
		return
	}

	var unknown []string
	err := tftypes.Walk(raw, func(p *tftypes.AttributePath, v tftypes.Value) (bool, error) {
		if v.IsKnown() {
			return true, nil // descend
		}
		unknown = append(unknown, attributePathString(p))
		return false, nil // an unknown container has nothing known beneath it
	})
	if err != nil {
		return // walking failed; let core report whatever it finds
	}
	if len(unknown) == 0 {
		return
	}

	diags.AddError(
		"Provider bug: unknown values after "+op,
		"The following attributes of "+e.def.Meta().Label+" were still unknown after "+op+":\n\n"+
			"  "+strings.Join(unknown, "\n  ")+"\n\n"+
			"Terraform requires every value to be known once an apply completes. "+
			"StateFromAPI must assign each of these — from the API response, or from the "+
			"planned value when the API does not return the attribute.\n\n"+
			"The write itself succeeded; the object exists in the tenant. Import it rather "+
			"than re-applying.",
	)
	_ = ctx
}

// attributePathString renders a tftypes path as the dotted attribute name a
// practitioner sees in a plan.
func attributePathString(p *tftypes.AttributePath) string {
	if p == nil || len(p.Steps()) == 0 {
		return "(root)"
	}
	var b strings.Builder
	for _, step := range p.Steps() {
		switch s := step.(type) {
		case tftypes.AttributeName:
			if b.Len() > 0 {
				b.WriteByte('.')
			}
			b.WriteString(string(s))
		case tftypes.ElementKeyString:
			b.WriteString(`["` + string(s) + `"]`)
		case tftypes.ElementKeyInt:
			b.WriteString("[" + strconv.FormatInt(int64(s), 10) + "]")
		case tftypes.ElementKeyValue:
			b.WriteString("[*]")
		}
	}
	return b.String()
}
