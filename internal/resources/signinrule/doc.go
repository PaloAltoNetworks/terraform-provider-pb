// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Package signinrule implements pb_sign_in_rule and its two data sources.
//
// # The file layout
//
// Every resource package has the same files, in the same order of dependency.
// Adding a resource means creating this set and filling each one in; adding an
// attribute to an existing resource means touching a known subset.
//
//	types.go       the wire types: Body (request) and Response (GET).
//	client.go      the four HTTP calls, implementing core.API.
//	schema.go      the generated schema plus the overrides it needs.
//	body.go        BodyFromPlan: planned model -> request payload.
//	state.go       StateFromAPI: response -> state, folded into a base.
//	resource.go    the core.Definition, and the constructor to register.
//	datasource.go  the singular and plural data sources.
//
// Tests mirror them:
//
//	schema_test.go     schema lint; no credentials needed.
//	body_test.go       the payload a given plan produces, as JSON.
//	state_test.go      the state a given response produces.
//	resource_test.go   the acceptance matrix (package signinrule_test).
//
// # Adding an attribute
//
// The spec is the source of truth for the schema, so start there:
//
//  1. Regenerate: `make generate-schemas`. The attribute appears in
//     internal/generated/*, in the model and the schema. If it does not, the
//     spec is wrong or a transform dropped it — fix that first, and do not
//     hand-write the schema.
//  2. schema.go — decide whether the generated Optional+Computed is right. It
//     usually is not; see the comment there.
//  3. types.go — add the field to Body, or Response, or both. A field the API
//     accepts and never returns goes in Body only, and its name goes in
//     ImportIgnores in resource.go.
//  4. body.go and state.go — map it.
//  5. body_test.go and state_test.go — assert both directions.
//  6. resource_test.go — set it in Basic, change it in Updated, and if it is
//     clearable, leave it out of Minimal.
//
// # Why the three types
//
// Model, Body and Response stay separate because they cannot be merged; the
// reasoning is in core/core.go. The short version: a planned value can be
// unknown, and unknown does not fit in a *string.
package signinrule
