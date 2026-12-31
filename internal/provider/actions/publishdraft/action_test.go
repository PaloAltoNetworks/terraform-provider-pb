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

	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/acctest"
	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/actions/publishdraft"
	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/client"
	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/resources/signinsection"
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

			diags := invoke(t, client.New(srv.URL, "token", ""), tc.description, tftypes.NewValue(tftypes.Bool, nil))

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

type recordedRequest struct {
	preview, body string
}

func TestInvokeOnlyMyChanges(t *testing.T) {
	t.Parallel()

	const (
		timeA = "2026-12-17T18:52:19.678766Z"
		timeB = "2026-12-17T19:23:20.311695Z"
	)
	page := func(hasNext bool, cursor string, changes ...string) string {
		cur := "null"
		if cursor != "" {
			cur = `"` + cursor + `"`
		}
		return fmt.Sprintf(`{"pageInfo":{"hasNextPage":%t,"cursor":%s},"data":[%s]}`, hasNext, cur, strings.Join(changes, ","))
	}
	change := func(id, updateTime string) string {
		return fmt.Sprintf(`{"entityId":%q,"entityType":"deviceGroup","name":"n","operation":"created","lastUpdatedBy":"sa","updateTime":%q}`, id, updateTime)
	}

	for _, tc := range []struct {
		name           string
		description    tftypes.Value
		pages          []string
		publish        int
		publishBody    string
		wantGets       []string
		wantPost       bool
		wantBody       string
		wantError      string
		wantNotInError string
		wantWarning    string
	}{
		{
			name:        "publishes only the listed changes with their update times, unchanged",
			description: tftypes.NewValue(tftypes.String, "release 2"),
			pages:       []string{page(false, "", change("0DG01", timeA), change("0DG02", timeB))},
			publish:     http.StatusCreated,
			wantGets:    []string{"lastUpdatedBy=me&limit=1000"},
			wantPost:    true,
			wantBody:    `{"description":"release 2","entities":[{"entityId":"0DG01","updateTime":"` + timeA + `"},{"entityId":"0DG02","updateTime":"` + timeB + `"}]}`,
		},
		{
			name:        "follows the cursor to the next page",
			description: tftypes.NewValue(tftypes.String, nil),
			pages:       []string{page(true, "c1", change("0DG01", timeA)), page(false, "", change("0DG02", timeB))},
			publish:     http.StatusCreated,
			wantGets:    []string{"lastUpdatedBy=me&limit=1000", "cursor=c1&lastUpdatedBy=me&limit=1000"},
			wantPost:    true,
			wantBody:    `{"entities":[{"entityId":"0DG01","updateTime":"` + timeA + `"},{"entityId":"0DG02","updateTime":"` + timeB + `"}]}`,
		},
		{
			name:        "nothing of mine warns and publishes nothing",
			description: tftypes.NewValue(tftypes.String, nil),
			pages:       []string{page(false, "")},
			wantGets:    []string{"lastUpdatedBy=me&limit=1000"},
			wantWarning: "Nothing to publish",
		},
		{
			name:        "more than 1000 changes fails without publishing",
			description: tftypes.NewValue(tftypes.String, nil),
			pages:       []string{page(true, "c1", manyChanges(change, 1000)...), page(false, "", change("0DGX", timeA))},
			wantGets:    []string{"lastUpdatedBy=me&limit=1000", "cursor=c1&lastUpdatedBy=me&limit=1000"},
			wantError:   "more than 1000 pending changes",
		},
		{
			name:        "a change listed without its update time fails without publishing",
			description: tftypes.NewValue(tftypes.String, nil),
			pages:       []string{page(false, "", `{"entityId":"0DG01","entityType":"deviceGroup"}`)},
			wantGets:    []string{"lastUpdatedBy=me&limit=1000"},
			wantError:   "without its entityId or updateTime",
		},
		{
			name:        "a change listed without its entity id fails without publishing",
			description: tftypes.NewValue(tftypes.String, nil),
			pages:       []string{page(false, "", `{"updateTime":"2026-12-17T18:52:19.678766Z"}`)},
			wantGets:    []string{"lastUpdatedBy=me&limit=1000"},
			wantError:   "without its entityId or updateTime",
		},
		{
			name:        "a change edited after it was listed is refused",
			description: tftypes.NewValue(tftypes.String, nil),
			pages:       []string{page(false, "", change("0DG01", timeA))},
			publish:     http.StatusConflict,
			publishBody: `{"error":{"code":"ENTITY_CHANGED","message":"new change detected in the draft"}}`,
			wantGets:    []string{"lastUpdatedBy=me&limit=1000"},
			wantPost:    true,
			wantBody:    `{"entities":[{"entityId":"0DG01","updateTime":"` + timeA + `"}]}`,
			wantError:   "run the action again",
		},
		{
			name:           "a dependency conflict comes back unchanged and is not called a stale change",
			description:    tftypes.NewValue(tftypes.String, nil),
			pages:          []string{page(false, "", change("0AG01", timeA))},
			publish:        http.StatusConflict,
			publishBody:    `{"error":{"code":"CONFLICT","message":"Selected entities depend on changes that are not included in this publish.","details":{"errors":[{"field":"entities","index":0,"value":"0AG01","error":"depends on unpublished entities","ids":["0AP99"]}]}}}`,
			wantGets:       []string{"lastUpdatedBy=me&limit=1000"},
			wantPost:       true,
			wantBody:       `{"entities":[{"entityId":"0AG01","updateTime":"` + timeA + `"}]}`,
			wantError:      `"ids":["0AP99"]`,
			wantNotInError: "run the action again",
		},
		{
			name:           "a 404 from the publish keeps the API's explanation",
			description:    tftypes.NewValue(tftypes.String, nil),
			pages:          []string{page(false, "", change("0DG01", timeA))},
			publish:        http.StatusNotFound,
			publishBody:    `{"error":{"code":"NOT_FOUND","message":"No pending change found for one or more of the specified entities.","details":{"errors":[{"field":"entities","index":0,"value":"0DG01","error":"no pending change in the current draft"}]}}}`,
			wantGets:       []string{"lastUpdatedBy=me&limit=1000"},
			wantPost:       true,
			wantBody:       `{"entities":[{"entityId":"0DG01","updateTime":"` + timeA + `"}]}`,
			wantError:      "No pending change found for one or more of the specified entities.",
			wantNotInError: "run the action again",
		},
		{
			name:        "partial publish disabled for the tenant",
			description: tftypes.NewValue(tftypes.String, nil),
			pages:       []string{page(false, "", change("0DG01", timeA))},
			publish:     http.StatusNotImplemented,
			publishBody: `{"error":{"code":"UNSUPPORTED_OPERATION","message":"Partial publish is not enabled for this tenant"}}`,
			wantGets:    []string{"lastUpdatedBy=me&limit=1000"},
			wantPost:    true,
			wantBody:    `{"entities":[{"entityId":"0DG01","updateTime":"` + timeA + `"}]}`,
			wantError:   "Partial publish is not enabled for this tenant",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var gets []string
			var post *recordedRequest
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, _ := io.ReadAll(r.Body)
				switch {
				case r.Method == http.MethodGet && r.URL.Path == publishdraft.PendingChangesEndpoint:
					n := len(gets)
					gets = append(gets, r.URL.RawQuery)
					_, _ = w.Write([]byte(tc.pages[n]))
				case r.Method == http.MethodPost && r.URL.Path == publishdraft.PartialEndpoint:
					post = &recordedRequest{preview: r.Header.Get("x-prisma-browser-preview"), body: string(raw)}
					w.WriteHeader(tc.publish)
					_, _ = w.Write([]byte(tc.publishBody))
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusTeapot)
				}
			}))
			defer srv.Close()

			diags := invoke(t, client.New(srv.URL, "token", ""), tc.description, tftypes.NewValue(tftypes.Bool, true))

			if strings.Join(gets, "|") != strings.Join(tc.wantGets, "|") {
				t.Errorf("list queries = %v, want %v", gets, tc.wantGets)
			}
			if (post != nil) != tc.wantPost {
				t.Fatalf("partial publish sent = %t, want %t", post != nil, tc.wantPost)
			}
			if post != nil {
				if post.preview != "partial-publish" {
					t.Errorf("preview header = %q, want partial-publish", post.preview)
				}
				if post.body != tc.wantBody {
					t.Errorf("body = %q, want %q", post.body, tc.wantBody)
				}
			}
			assertDiag(t, "error", diags.Errors(), tc.wantError)
			if tc.wantNotInError != "" && len(diags.Errors()) == 1 && strings.Contains(diags.Errors()[0].Detail(), tc.wantNotInError) {
				t.Errorf("error = %v, must not contain %q", diags.Errors(), tc.wantNotInError)
			}
			assertDiag(t, "warning", diags.Warnings(), tc.wantWarning)
		})
	}
}

func manyChanges(change func(id, updateTime string) string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = change(fmt.Sprintf("0DG%04d", i), "2026-12-17T18:52:19.678766Z")
	}
	return out
}

func invoke(t *testing.T, c *client.Client, description, onlyMyChanges tftypes.Value) diag.Diagnostics {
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
			tftypes.Object{AttributeTypes: map[string]tftypes.Type{"description": tftypes.String, "only_my_changes": tftypes.Bool}},
			map[string]tftypes.Value{"description": description, "only_my_changes": onlyMyChanges},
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

const sectionAddress = "prismabrowser_sign_in_section.test"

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
resource "prismabrowser_sign_in_section" "test" {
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
  triggers_replace = [prismabrowser_sign_in_section.test.id]

  lifecycle {
    action_trigger {
      events  = [after_create]
      actions = [action.prismabrowser_publish_draft.test]
    }
  }
}

action "prismabrowser_publish_draft" "test" {
  config {
    description = "tf-acc-test"
  }
}
`
}
