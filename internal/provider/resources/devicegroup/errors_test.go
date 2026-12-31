// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package devicegroup

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"

	gen "github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/generated/resource_device_group"
)

func TestExplain(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, apiError, want string
	}{
		{"duplicate name on create", `POST /v1/device-groups -> 409: {"error":{"code":"CONFLICT","message":"group name already exists"}}`, "terraform import"},
		{"tenant limit", `POST /v1/device-groups -> 400: {"error":{"message":"device groups count 501 exceeds maximum 500"}}`, "at most 500"},
		{"delete of a group in use", `DELETE /v1/device-groups/dg1 -> 400: {"error":{"message":"failed to delete device group"}}`, "policy rule"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := explain(errors.New(tc.apiError))
			if !strings.HasPrefix(err.Error(), tc.apiError) || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("explain = %q, want the API error followed by a hint mentioning %q", err, tc.want)
			}
		})
	}

	other := errors.New("GET /v1/device-groups/dg1 -> 500: boom")
	if got := explain(other); got != other {
		t.Errorf("explain(%q) = %q, want it unchanged", other, got)
	}
}

func TestExplainUpdate(t *testing.T) {
	t.Parallel()
	failed := errors.New(`PUT /v1/device-groups/dg1 -> 400: {"error":{"message":"failed to update device group"}}`)

	if got := explainUpdate(failed, "laptops", "Laptops").Error(); !strings.Contains(got, "only changes letter case") || !strings.Contains(got, `"Laptops"`) {
		t.Errorf("case-only rename = %q, want the letter-case hint naming the target", got)
	}
	if got := explainUpdate(failed, "laptops", "desktops").Error(); !strings.Contains(got, "another device group") || strings.Contains(got, "only changes letter case") || !strings.Contains(got, `"desktops"`) {
		t.Errorf("rename = %q, want the duplicate-name hint naming the new name", got)
	}
	if got := explainUpdate(failed, "laptops", "laptops"); got != failed {
		t.Errorf("same name = %q, want the API error unchanged", got)
	}
	other := errors.New("PUT /v1/device-groups/dg1 -> 500: boom")
	if got := explainUpdate(other, "laptops", "desktops"); got != other {
		t.Errorf("other error = %q, want it unchanged", got)
	}
}

func TestResourceErrorsAreExplained(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("create", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)
		srv.seed("dg9", Body{Name: "laptops", Platform: "Desktop Browser"})

		resp := resource.CreateResponse{State: emptyState(t)}
		r.Create(ctx, resource.CreateRequest{Plan: planOf(t, group("", "LAPTOPS", gen.NewAttributesValueNull()))}, &resp)

		if msg := errorText(resp.Diagnostics); !strings.Contains(msg, "terraform import") {
			t.Errorf("diagnostics = %q, want the import hint", msg)
		}
	})

	t.Run("update", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)
		srv.seed("dg1", Body{Name: "laptops", Platform: "Desktop Browser"})
		srv.seed("dg2", Body{Name: "desktops", Platform: "Desktop Browser"})
		prior := stateOf(t, group("dg1", "laptops", gen.NewAttributesValueNull()))

		resp := resource.UpdateResponse{State: prior}
		r.Update(ctx, resource.UpdateRequest{Plan: planOf(t, group("dg1", "Desktops", gen.NewAttributesValueNull())), State: prior}, &resp)

		if msg := errorText(resp.Diagnostics); !strings.Contains(msg, "another device group") {
			t.Errorf("diagnostics = %q, want the duplicate-name hint", msg)
		}
	})

	t.Run("delete", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)
		srv.seed("dg1", Body{Name: "laptops", Platform: "Desktop Browser"})
		srv.inUse = map[string]bool{"dg1": true}
		prior := stateOf(t, group("dg1", "laptops", gen.NewAttributesValueNull()))

		resp := resource.DeleteResponse{State: prior}
		r.Delete(ctx, resource.DeleteRequest{State: prior}, &resp)

		if msg := errorText(resp.Diagnostics); !strings.Contains(msg, "policy rule") {
			t.Errorf("diagnostics = %q, want the in-use hint", msg)
		}
	})
}
