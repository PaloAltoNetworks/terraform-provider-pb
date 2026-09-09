// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Package core is the provider's resource framework.
//
// A resource package implements [Definition] — six methods — and registers the
// result of [NewResource]. Everything the Terraform plugin framework requires on
// top of that (Metadata, Configure, Create, Read, Update, Delete, ImportState)
// is supplied by the engine in resource.go, identically for every resource.
//
// The engine is generic over three types, which are deliberately distinct:
//
//	Model     the generated Terraform model — framework types, holds unknown
//	Body      the POST/PUT request payload — plain Go types, json tags
//	Response  the GET response — plain Go types, tolerant of read expansion
//
// One struct cannot serve Model and Body. Every Optional+Computed attribute is
// *unknown* in the plan when unconfigured, and unknown does not fit in a
// []string or a *bool; giving one struct both tfsdk and json tags forces exactly
// that collision. Keeping them apart is what makes the conversions explicit.
//
// The schema generator emits a separate package per resource and per data
// source, so the same entity has several distinct copies of every generated
// type. Each layer therefore instantiates the engine with its own Model, and the
// conversions that are genuinely shareable are written against schema-derived
// attribute types instead of a generated package — see object.go.
package core

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/client"
)

// Meta names a resource.
type Meta struct {
	// Name is the type name without the provider prefix: "sign_in_rule"
	// registers as pb_sign_in_rule.
	Name string
	// Label names the resource in diagnostics, in prose: "Sign-In Rule".
	Label string
}

// API is the transport half of a resource: the four calls the engine makes.
//
// Create returns only the new id. The engine always re-reads afterwards, so an
// endpoint that returns the whole object on create needs no special handling,
// and one that returns only {id} — which is what the policy endpoints do — needs
// no workaround.
type API[Body, Response any] interface {
	Create(ctx context.Context, body Body) (id string, err error)
	Read(ctx context.Context, id string) (Response, error)
	Update(ctx context.Context, id string, body Body) error
	Delete(ctx context.Context, id string) error
}

// Definition is what a resource package implements.
//
// The two conversions are the whole job, and they are deliberately asymmetric:
//
//   - BodyFromPlan reads the *plan*, not the config. The plan carries schema
//     defaults and plan-modifier results that the config does not. An attribute
//     the practitioner did not configure is unknown in the plan and must be
//     omitted from the payload rather than sent as null.
//
//   - StateFromAPI folds the response into `current`: whatever Terraform already
//     holds for this resource. That is the plan on create and update, and the
//     prior state on read. Starting from it means an attribute the response does
//     not carry keeps its existing value by simply not being assigned, which is
//     what makes a write-only field — a placement directive the API accepts and
//     never echoes — survive an apply instead of going null and planning a
//     change forever.
type Definition[Model, Body, Response any] interface {
	Meta() Meta

	// Schema is normally the generated schema plus the overrides the resource
	// needs; see schema.go for the helpers and why they are necessary.
	Schema(ctx context.Context) schema.Schema

	// API binds the transport to the provider's configured HTTP client.
	API(*client.Client) API[Body, Response]

	// ID reads the resource id out of a model. It is what the engine passes to
	// Read, Update and Delete.
	ID(Model) string

	// BodyFromPlan converts a planned resource into the request payload.
	BodyFromPlan(ctx context.Context, plan Model, diags *diag.Diagnostics) Body

	// StateFromAPI folds an API response into current, returning the new state.
	// current is the plan on create and update, the prior state on read.
	StateFromAPI(ctx context.Context, api Response, current Model, diags *diag.Diagnostics) Model
}

// The interfaces below are optional. A definition that does not implement one
// gets the default behaviour described with it.

// DefinitionWithIDAttribute overrides the state attribute ImportState writes the
// import id into. The default is "id", which every endpoint in this API uses.
type DefinitionWithIDAttribute interface {
	IDAttribute() string
}

// DefinitionWithPlanModifier adds a resource-level ModifyPlan. Needed only where
// a resource cannot reach a stable plan through its schema alone — see
// KNOWN_ISSUES.md #2, and prefer fixing the schema.
type DefinitionWithPlanModifier interface {
	ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse)
}

// DefinitionWithImportIgnores lists attributes an import cannot recover. The API
// accepts fields it never echoes: a managed resource keeps them because
// StateFromAPI folds into the prior state, but an import has no prior state to
// fold into. The acceptance-test matrix reads this to build ImportStateVerify.
type DefinitionWithImportIgnores interface {
	ImportIgnores() []string
}
