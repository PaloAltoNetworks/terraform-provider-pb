// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
)

// fakePrivate is private state kept in a map. The framework's own type cannot be built in a test, so
// the resource's methods take an interface. A test keeps one instance across calls to model what
// Terraform saves between commands.
type fakePrivate map[string][]byte

func (p fakePrivate) GetKey(_ context.Context, key string) ([]byte, diag.Diagnostics) {
	return p[key], nil
}

func (p fakePrivate) SetKey(_ context.Context, key string, value []byte) diag.Diagnostics {
	if len(value) == 0 {
		delete(p, key)
		return nil
	}
	p[key] = value
	return nil
}

func (p fakePrivate) has(key string) bool { return len(p[key]) != 0 }

// failingPrivate refuses every write, as private state that was never initialized does.
type failingPrivate struct{ fakePrivate }

func (failingPrivate) SetKey(context.Context, string, []byte) diag.Diagnostics {
	var d diag.Diagnostics
	d.AddError("Uninitialized ProviderData", "ProviderData must be initialized before it is used.")
	return d
}

// record stores the fingerprint of v, as an apply would.
func (p fakePrivate) record(key string, v any) {
	core.RecordHash(context.Background(), p, key, v)
}

func (p fakePrivate) matches(key string, v any) bool {
	return core.HashMatches(context.Background(), p, key, v)
}
