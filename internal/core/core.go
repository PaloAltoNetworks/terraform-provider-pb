// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Package core is the shared machinery behind the resource packages. It is a
// library, not a framework: a resource implements the Terraform plugin
// framework's own interfaces and calls in here for the parts that must not vary.
//
// What lives here:
//
//	lifecycle.go  helpers for the CRUD methods — Configure, diagnostics with
//	              consistent wording, state writing with an unknown-value check
//	schema.go     overrides for a generated schema (Optional, OptionalTree,
//	              UseStateForUnknown)
//	lint.go       schema shapes that produce plans which never converge
//	object.go     building state values from schema-declared attribute types
//	match.go      pairing a response list against the request that produced it
//
// # The three types a resource works with
//
//	Model     the generated Terraform model — framework types, holds unknown
//	Body      the POST/PUT request payload — plain Go types, json tags
//	Response  the GET response — plain Go types, tolerant of read expansion
//
// One struct cannot serve Model and Body. An unconfigured Optional+Computed
// attribute is *unknown* in the plan, and unknown does not fit in a []string or
// a *bool; giving one struct both tfsdk and json tags forces exactly that
// collision. Keeping them apart is what makes the conversions explicit.
//
// The schema generator emits a separate package per resource and per data
// source, so the same entity has several distinct copies of every generated
// type. Conversions that need to serve more than one — a rule's scope, say —
// are written against schema-derived attribute types rather than naming a
// generated package; see object.go.
package core
