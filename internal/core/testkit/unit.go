// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package testkit

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"

	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/core"
)

// The assertions here need no credentials, so they run on every pull request
// (test.yml deliberately does not set TF_ACC). They are the half of the test
// suite that catches a regression before anyone touches a tenant.

// AssertSchema runs the schema lint. Every resource's unit tests call it.
func AssertSchema(t *testing.T, s schema.Schema) {
	t.Helper()
	for _, p := range core.Lint(s) {
		t.Errorf("schema: %s", p)
	}
}

// Attribute resolves a dot-separated attribute path, failing the test if it does
// not exist.
func Attribute(t *testing.T, s schema.Schema, dotted string) schema.Attribute {
	t.Helper()

	parts := strings.Split(dotted, ".")
	attrs := s.Attributes
	for i, p := range parts[:len(parts)-1] {
		a, ok := attrs[p]
		if !ok {
			t.Fatalf("schema has no attribute %q (resolving %q)", strings.Join(parts[:i+1], "."), dotted)
		}
		attrs = core.NestedAttributes(a)
		if attrs == nil {
			t.Fatalf("%q is %T and has no nested attributes (resolving %q)", p, a, dotted)
		}
	}

	name := parts[len(parts)-1]
	a, ok := attrs[name]
	if !ok {
		t.Fatalf("schema has no attribute %q", dotted)
	}
	return a
}

// AssertBodyJSON marshals a request body and compares it with the expected JSON.
//
// This is cheap insurance against a whole family of mistakes that are invisible
// until an apply fails against the real API: a framework type left in the body
// struct marshals as the framework's internal representation
// (`decode field "name": unexpected byte 123 '{'`), an attribute the
// practitioner did not set is emitted as null instead of being omitted, and a
// json tag that does not match the API's camelCase is silently dropped.
// Leaving a value unknown after apply fails the apply.
func AssertBodyJSON(t *testing.T, body any, wantJSON string) {
	t.Helper()

	got, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshalling body: %v", err)
	}

	var gotAny, wantAny any
	if err := json.Unmarshal(got, &gotAny); err != nil {
		t.Fatalf("unmarshalling produced body: %v", err)
	}
	if err := json.Unmarshal([]byte(wantJSON), &wantAny); err != nil {
		t.Fatalf("unmarshalling expected body: %v", err)
	}

	if diff := cmp.Diff(wantAny, gotAny); diff != "" {
		t.Errorf("request body mismatch (-want +got):\n%s\n\nproduced: %s", diff, got)
	}
}
