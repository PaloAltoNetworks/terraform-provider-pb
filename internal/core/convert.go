// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package core

import (
	"fmt"

	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// ConvertRaw converts a value written in the copy of a schema that WriteOnly makes into the type of
// the schema it was copied from, so that the generated model can read it.
//
//   - An object takes each attribute of the target type from the source by name: one the source does
//     not have is null, and one the target does not have is dropped.
//   - A list becomes a set where the target has a set, without repeats.
//   - Null and unknown stay null and unknown, of the target type.
//
// Everything else must already have the target's type.
func ConvertRaw(v tftypes.Value, to tftypes.Type) (tftypes.Value, error) {
	if !v.IsKnown() {
		return tftypes.NewValue(to, tftypes.UnknownValue), nil
	}
	if v.IsNull() {
		return tftypes.NewValue(to, nil), nil
	}

	switch target := to.(type) {
	case tftypes.Object:
		var source map[string]tftypes.Value
		if err := v.As(&source); err != nil {
			return tftypes.Value{}, fmt.Errorf("expected an object, got %s: %w", v.Type(), err)
		}
		out := make(map[string]tftypes.Value, len(target.AttributeTypes))
		for name, attributeType := range target.AttributeTypes {
			from, ok := source[name]
			if !ok {
				out[name] = tftypes.NewValue(attributeType, nil)
				continue
			}
			converted, err := ConvertRaw(from, attributeType)
			if err != nil {
				return tftypes.Value{}, fmt.Errorf("%s: %w", name, err)
			}
			out[name] = converted
		}
		return tftypes.NewValue(target, out), nil

	case tftypes.List:
		elements, err := convertElements(v, target.ElementType)
		return tftypes.NewValue(target, elements), err

	case tftypes.Set:
		elements, err := convertElements(v, target.ElementType)
		if err != nil {
			return tftypes.Value{}, err
		}
		var unique []tftypes.Value
		for _, e := range elements {
			if !containsValue(unique, e) {
				unique = append(unique, e)
			}
		}
		return tftypes.NewValue(target, unique), nil

	case tftypes.Map:
		var source map[string]tftypes.Value
		if err := v.As(&source); err != nil {
			return tftypes.Value{}, fmt.Errorf("expected a map, got %s: %w", v.Type(), err)
		}
		out := make(map[string]tftypes.Value, len(source))
		for key, from := range source {
			converted, err := ConvertRaw(from, target.ElementType)
			if err != nil {
				return tftypes.Value{}, fmt.Errorf("%s: %w", key, err)
			}
			out[key] = converted
		}
		return tftypes.NewValue(target, out), nil
	}

	if !v.Type().Equal(to) {
		return tftypes.Value{}, fmt.Errorf("cannot convert %s to %s", v.Type(), to)
	}
	return v, nil
}

// convertElements converts the elements of a list or a set, which both read as a slice.
func convertElements(v tftypes.Value, elementType tftypes.Type) ([]tftypes.Value, error) {
	var source []tftypes.Value
	if err := v.As(&source); err != nil {
		return nil, fmt.Errorf("expected a collection, got %s: %w", v.Type(), err)
	}
	out := make([]tftypes.Value, len(source))
	for i, from := range source {
		converted, err := ConvertRaw(from, elementType)
		if err != nil {
			return nil, fmt.Errorf("[%d]: %w", i, err)
		}
		out[i] = converted
	}
	return out, nil
}

func containsValue(values []tftypes.Value, v tftypes.Value) bool {
	for _, x := range values {
		if x.Equal(v) {
			return true
		}
	}
	return false
}
