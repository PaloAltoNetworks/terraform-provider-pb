// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package publishdraft_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/action"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfversion"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/acctest"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/actions/publishdraft"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/resources/signinsection"
)

func TestInvoke(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name        string
		description tftypes.Value
		status      int
		response    string
		wantBody    string
		wantError   string
		wantWarning string
	}{
		{
			name:        "published with description",
			description: tftypes.NewValue(tftypes.String, "release 1"),
			status:      http.StatusCreated,
			wantBody:    `{"description":"release 1"}`,
		},
		{
			name:        "published without description",
			description: tftypes.NewValue(tftypes.String, nil),
			status:      http.StatusCreated,
		},
		{
			name:        "empty draft",
			description: tftypes.NewValue(tftypes.String, nil),
			status:      http.StatusConflict,
			response:    `{"error":{"code":"CONFLICT","message":"No pending changes found in the current draft"}}`,
			wantWarning: "Nothing to publish",
		},
		{
			name:        "publish in progress",
			description: tftypes.NewValue(tftypes.String, nil),
			status:      http.StatusConflict,
			response:    `{"error":{"code":"PUBLISH_IN_PROGRESS","message":"Another publish is already in progress for this draft, please retry"}}`,
			wantError:   "please retry",
		},
		{
			name:        "draft mode disabled",
			description: tftypes.NewValue(tftypes.String, nil),
			status:      http.StatusNotImplemented,
			response:    `{"error":{"code":"UNSUPPORTED_OPERATION","message":"Draft mode is not supported"}}`,
			wantError:   "Draft mode is not supported",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var gotMethod, gotPath, gotBody string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, _ := io.ReadAll(r.Body)
				gotMethod, gotPath, gotBody = r.Method, r.URL.Path, string(raw)
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.response))
			}))
			defer srv.Close()

			diags := invoke(t, client.New(srv.URL, "token", ""), tc.description)

			if gotMethod != http.MethodPost || gotPath != publishdraft.Endpoint {
				t.Errorf("request = %s %s, want POST %s", gotMethod, gotPath, publishdraft.Endpoint)
			}
			if gotBody != tc.wantBody {
				t.Errorf("body = %q, want %q", gotBody, tc.wantBody)
			}
			assertDiag(t, "error", diags.Errors(), tc.wantError)
			assertDiag(t, "warning", diags.Warnings(), tc.wantWarning)
		})
	}
}

func invoke(t *testing.T, c *client.Client, description tftypes.Value) diag.Diagnostics {
	t.Helper()
	ctx := context.Background()
	a := &publishdraft.Action{}

	var configureResp action.ConfigureResponse
	a.Configure(ctx, action.ConfigureRequest{ProviderData: c}, &configureResp)
	var schemaResp action.SchemaResponse
	a.Schema(ctx, action.SchemaRequest{}, &schemaResp)
	if diags := append(configureResp.Diagnostics, schemaResp.Diagnostics...); diags.HasError() {
		t.Fatalf("setting up the action: %v", diags)
	}

	config := tfsdk.Config{
		Schema: schemaResp.Schema,
		Raw: tftypes.NewValue(
			tftypes.Object{AttributeTypes: map[string]tftypes.Type{"description": tftypes.String}},
			map[string]tftypes.Value{"description": description},
		),
	}
	resp := action.InvokeResponse{SendProgress: func(action.InvokeProgressEvent) {}}
	a.Invoke(ctx, action.InvokeRequest{Config: config}, &resp)
	return resp.Diagnostics
}

func assertDiag(t *testing.T, kind string, diags diag.Diagnostics, want string) {
	t.Helper()
	if want == "" {
		if len(diags) > 0 {
			t.Errorf("unexpected %s: %v", kind, diags)
		}
		return
	}
	if len(diags) != 1 || !strings.Contains(diags[0].Summary()+diags[0].Detail(), want) {
		t.Errorf("%s = %v, want one containing %q", kind, diags, want)
	}
}

const sectionAddress = "pb_sign_in_section.test"

// The first step proves the section is draft-only before publishing, so the
// second step's check fails if the action does nothing.
func TestAccPublishDraft_basic(t *testing.T) {
	name := acctest.RandName()
	var id string

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		TerraformVersionChecks:   []tfversion.TerraformVersionCheck{tfversion.SkipBelow(tfversion.Version1_14_0)},
		CheckDestroy:             checkDestroy(t, &id),
		Steps: []resource.TestStep{
			{
				Config: configSection(name),
				Check: resource.ComposeTestCheckFunc(
					captureID(&id),
					func(*terraform.State) error {
						_, err := readActive(acctest.APIClient(t), id)
						if !errors.Is(err, client.ErrNotFound) {
							return fmt.Errorf("before publishing, active read of %s = %v, want not found", id, err)
						}
						return nil
					},
				),
			},
			{
				Config: configSection(name) + configPublish(),
				Check: func(*terraform.State) error {
					got, err := readActive(acctest.APIClient(t), id)
					if err != nil {
						return fmt.Errorf("after publishing, reading %s from the active version: %w", id, err)
					}
					if got.Name != name {
						return fmt.Errorf("active name = %q, want %q", got.Name, name)
					}
					return nil
				},
			},
		},
	})
}

func captureID(into *string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		rs, ok := s.RootModule().Resources[sectionAddress]
		if !ok {
			return fmt.Errorf("%s not found in state", sectionAddress)
		}
		*into = rs.Primary.Attributes["id"]
		return nil
	}
}

// Destroy deletes the section in the draft only, so this publishes the deletion
// and checks the active version no longer has it.
func checkDestroy(t *testing.T, id *string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		if *id == "" {
			return nil
		}
		c := acctest.APIClient(t)
		err := publishdraft.Publish(context.Background(), c, types.StringValue("tf-acc-test cleanup"))
		if err != nil && !errors.Is(err, publishdraft.ErrEmptyDraft) {
			return fmt.Errorf("publishing the deletion of %s: %w", *id, err)
		}
		_, err = readActive(c, *id)
		if errors.Is(err, client.ErrNotFound) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("checking %s left the active version: %w", *id, err)
		}
		return fmt.Errorf("%s still exists in the active version", *id)
	}
}

func readActive(c *client.Client, id string) (signinsection.Response, error) {
	var out signinsection.Response
	raw, err := c.Do(context.Background(), "GET", "/v1/policy/sign-in/sections/"+id+"?configurationVersion=active", nil)
	if err != nil {
		return out, err
	}
	return out, client.Decode(raw, &out)
}

func configSection(name string) string {
	return fmt.Sprintf(`
resource "pb_sign_in_section" "test" {
  name  = %q
  items = []
}
`, name)
}

// terraform-plugin-testing cannot run `terraform apply -invoke`, so the test
// triggers the action from a resource instead.
func configPublish() string {
	return `
resource "terraform_data" "publish" {
  triggers_replace = [pb_sign_in_section.test.id]

  lifecycle {
    action_trigger {
      events  = [after_create]
      actions = [action.pb_publish_draft.test]
    }
  }
}

action "pb_publish_draft" "test" {
  config {
    description = "tf-acc-test"
  }
}
`
}
