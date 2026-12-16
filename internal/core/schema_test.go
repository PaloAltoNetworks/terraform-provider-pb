// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package core

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func stringValidatorTestSchema() schema.Schema {
	return schema.Schema{Attributes: map[string]schema.Attribute{
		"description": schema.StringAttribute{Optional: true},
		"count":       schema.Int64Attribute{Optional: true},
		"frame": schema.SingleNestedAttribute{
			Optional: true,
			Attributes: map[string]schema.Attribute{
				"text": schema.StringAttribute{Optional: true},
			},
		},
	}}
}

func rejectsEmpty(t *testing.T, attribute schema.Attribute) bool {
	t.Helper()
	a, ok := attribute.(schema.StringAttribute)
	if !ok {
		t.Fatalf("%T is not a string attribute", attribute)
	}
	var resp validator.StringResponse
	for _, v := range a.Validators {
		v.ValidateString(context.Background(), validator.StringRequest{ConfigValue: types.StringValue("")}, &resp)
	}
	return resp.Diagnostics.HasError()
}

func TestStringValidatorsAttachesToATopLevelAttribute(t *testing.T) {
	t.Parallel()
	s := stringValidatorTestSchema()

	StringValidators(&s, "description", stringvalidator.UTF8LengthAtLeast(1))

	if !rejectsEmpty(t, s.Attributes["description"]) {
		t.Error(`description = "" was not rejected`)
	}
}

func TestStringValidatorsAttachesToANestedAttribute(t *testing.T) {
	t.Parallel()
	s := stringValidatorTestSchema()

	StringValidators(&s, "frame.text", stringvalidator.UTF8LengthAtLeast(1))

	frame, ok := s.Attributes["frame"].(schema.SingleNestedAttribute)
	if !ok {
		t.Fatal("frame is not a single nested attribute")
	}
	if !rejectsEmpty(t, frame.Attributes["text"]) {
		t.Error(`frame.text = "" was not rejected`)
	}
	if rejectsEmpty(t, s.Attributes["description"]) {
		t.Error("description, which was not named, got the validator")
	}
}

func TestStringValidatorsKeepsTheValidatorsAlreadyThere(t *testing.T) {
	t.Parallel()
	s := stringValidatorTestSchema()
	StringValidators(&s, "description", stringvalidator.UTF8LengthAtMost(5))

	StringValidators(&s, "description", stringvalidator.UTF8LengthAtLeast(1))

	description, ok := s.Attributes["description"].(schema.StringAttribute)
	if !ok {
		t.Fatal("description is not a string attribute")
	}
	if got := len(description.Validators); got != 2 {
		t.Errorf("validators = %d, want 2", got)
	}
}

func TestStringValidatorsPanicsOnANonStringAttribute(t *testing.T) {
	t.Parallel()
	s := stringValidatorTestSchema()
	defer func() {
		if recover() == nil {
			t.Error("want a panic for an Int64 attribute")
		}
	}()

	StringValidators(&s, "count", stringvalidator.UTF8LengthAtLeast(1))
}

func TestStringValidatorsPanicsOnAMissingPath(t *testing.T) {
	t.Parallel()
	s := stringValidatorTestSchema()
	defer func() {
		if recover() == nil {
			t.Error("want a panic for a path that does not exist")
		}
	}()

	StringValidators(&s, "frame.missing", stringvalidator.UTF8LengthAtLeast(1))
}
