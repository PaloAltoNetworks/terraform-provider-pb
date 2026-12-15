// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core/testkit"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

// The payload is asserted as JSON rather than as a Go struct, because the
// mistakes worth catching are mistakes in the encoding: a framework type left in
// the body marshals as its internal struct, an unconfigured attribute emitted as
// null instead of omitted clears the field server-side, and a json tag that does
// not match the API's camelCase is silently dropped.
//
// internal/provider/resources/signinrule/body_test.go is the worked example.
func TestBodyFromPlan(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		plan func(t *testing.T) gen.AccessAndDataRuleModel
		want string
	}{
		{
			// Only the four the schema requires. Everything optional is null and
			// must be absent from the payload, not present and null.
			name: "minimal",
			plan: func(t *testing.T) gen.AccessAndDataRuleModel {
				return planFor(t, planParts{
					applications: &ApplicationsAPI{Saas: &SaasAPI{AccessMode: "any"}},
					access:       &Access{Action: "allow"},
					tracking:     &Tracking{LogLevel: "off"},
				})
			},
			want: `{
			  "name": "example",
			  "mode": "active",
			  "applications": {"saas": {"accessMode": "any"}},
			  "access": {"action": "allow"},
			  "tracking": {"logLevel": "off"}
			}`,
		},
		{
			// Unconfigured scope dimensions are "any".
			name: "scope and optional scalars",
			plan: func(t *testing.T) gen.AccessAndDataRuleModel {
				p := planFor(t, planParts{
					applications: &ApplicationsAPI{Saas: &SaasAPI{AccessMode: "any"}},
					access:       &Access{Action: "allow"},
					tracking:     &Tracking{LogLevel: "off"},
					scope: &shared.ScopeAPI{
						Users:        shared.UsersAPI{Users: shared.EntityRefs{"0UR01"}},
						DeviceGroups: shared.DeviceGroupsAPI{IsAny: true},
						PublicIps:    shared.PublicIpsAPI{IsAny: true},
						PrivateIps:   shared.PrivateIpsAPI{IsAny: true},
						Locations:    shared.LocationsAPI{IsAny: true},
					},
				})
				p.Description = types.StringValue("a description")
				p.AuthenticationState = types.StringValue("unauthenticated")
				return p
			},
			want: `{
			  "name": "example",
			  "mode": "active",
			  "description": "a description",
			  "authenticationState": "unauthenticated",
			  "scope": {
			    "users":        {"users": ["0UR01"], "isAny": false},
			    "deviceGroups": {"isAny": true},
			    "publicIps":    {"isAny": true},
			    "privateIps":   {"isAny": true},
			    "locations":    {"isAny": true}
			  },
			  "applications": {"saas": {"accessMode": "any"}},
			  "access": {"action": "allow"},
			  "tracking": {"logLevel": "off"}
			}`,
		},
		{
			// Plain strings in the schema, objects on the wire.
			name: "saas urls are wrapped with strict_mode",
			plan: func(t *testing.T) gen.AccessAndDataRuleModel {
				return planFor(t, planParts{
					applications: &ApplicationsAPI{Saas: &SaasAPI{
						AccessMode: "specific",
						Specific: &SaasSpecificAPI{
							ApplicationIds: shared.EntityRefs{"0AP01"},
							Urls:           []string{"*://example.com/*", "https://b.test/*"},
						},
					}},
					access:   &Access{Action: "allow"},
					tracking: &Tracking{LogLevel: "off"},
				})
			},
			want: `{
			  "name": "example",
			  "mode": "active",
			  "applications": {"saas": {
			    "accessMode": "specific",
			    "specific": {
			      "applicationIds": ["0AP01"],
			      "urls": [
			        {"url": "*://example.com/*", "strict_mode": true},
			        {"url": "https://b.test/*", "strict_mode": true}
			      ]
			    }
			  }},
			  "access": {"action": "allow"},
			  "tracking": {"logLevel": "off"}
			}`,
		},
		{
			// Not in the schema: sent as "specific" for the direction with
			// filters, omitted for the one without.
			name: "applyOn is derived from the filters",
			plan: func(t *testing.T) gen.AccessAndDataRuleModel {
				return planFor(t, planParts{
					applications: &ApplicationsAPI{Saas: &SaasAPI{AccessMode: "any"}},
					access:       &Access{Action: "allow"},
					tracking:     &Tracking{LogLevel: "off"},
					dataControls: &DataControls{FileProtection: &FileProtectionControl{
						FileDownload: &FileDownloadControl{
							Action:         "block",
							FileTypeFilter: &FileTypeFilter{Operator: "in", PredefinedTypes: []string{"archives"}},
						},
						FileUpload: &FileUploadControl{Action: "block"},
					}},
				})
			},
			want: `{
			  "name": "example",
			  "mode": "active",
			  "applications": {"saas": {"accessMode": "any"}},
			  "access": {"action": "allow"},
			  "dataControls": {"fileProtection": {
			    "fileDownload": {
			      "action": "block",
			      "applyOn": "specific",
			      "fileTypeFilter": {"operator": "in", "predefinedTypes": ["archives"]}
			    },
			    "fileUpload": {"action": "block"}
			  }},
			  "tracking": {"logLevel": "off"}
			}`,
		},
		{
			// The read-only profile must never be sent back.
			name: "dlp profile is sent as the id alone",
			plan: func(t *testing.T) gen.AccessAndDataRuleModel {
				return planFor(t, planParts{
					applications: &ApplicationsAPI{Saas: &SaasAPI{AccessMode: "any"}},
					access:       &Access{Action: "allow"},
					tracking:     &Tracking{LogLevel: "off"},
					dlp: &Dlp{
						ProfileId:           ptr("11995009"),
						Profile:             &DlpProfileRef{Id: "11995009", Name: "Healthcare"},
						DetectionConfidence: ptr("strict"),
					},
				})
			},
			want: `{
			  "name": "example",
			  "mode": "active",
			  "applications": {"saas": {"accessMode": "any"}},
			  "access": {"action": "allow"},
			  "dlp": {"profileId": "11995009", "detectionConfidence": "strict"},
			  "tracking": {"logLevel": "off"}
			}`,
		},
		{
			// All four controls, with the nested prompt and dialog.
			name: "login controls",
			plan: func(t *testing.T) gen.AccessAndDataRuleModel {
				return planFor(t, planParts{
					applications: &ApplicationsAPI{Saas: &SaasAPI{AccessMode: "any"}},
					access:       &Access{Action: "allow"},
					tracking:     &Tracking{LogLevel: "off"},
					loginControls: &LoginControls{
						FormLogin: &FormLoginControl{
							Action:            "blockSpecificDomains",
							Domains:           []string{"@corp.example"},
							MfaRequired:       ptr(true),
							AccountProtection: ptr(false),
							CustomDialogText: &CustomDialogText{
								Title:        "No form login",
								ExternalLink: &CustomDialogTextExternalLink{Label: "Why", URL: "https://example.com/why"},
							},
						},
						PasskeyLogin: &PasskeyLoginControl{Action: "allow", MfaRequired: ptr(false)},
						IdpLogin: &IdpLoginControl{Action: "allow", Providers: []string{"okta"},
							UserPrompt: &UserPrompt{Mode: "adminApproval", DurationMinutes: ptr("240")}},
						SocialLogin: &SocialLoginControl{Action: "block", Providers: []string{"google"},
							GoogleAllowedDomains: []string{"corp.example"}},
					},
				})
			},
			want: `{
			  "name": "example",
			  "mode": "active",
			  "applications": {"saas": {"accessMode": "any"}},
			  "access": {"action": "allow"},
			  "loginControls": {
			    "formLogin": {
			      "action": "blockSpecificDomains",
			      "domains": ["@corp.example"],
			      "mfaRequired": true,
			      "accountProtection": false,
			      "customDialogText": {
			        "title": "No form login",
			        "externalLink": {"label": "Why", "url": "https://example.com/why"}
			      }
			    },
			    "passkeyLogin": {"action": "allow", "mfaRequired": false},
			    "idpLogin": {
			      "action": "allow",
			      "providers": ["okta"],
			      "userPrompt": {"mode": "adminApproval", "durationMinutes": "240"}
			    },
			    "socialLogin": {
			      "action": "block",
			      "providers": ["google"],
			      "googleAllowedDomains": ["corp.example"]
			    }
			  },
			  "tracking": {"logLevel": "off"}
			}`,
		},
		{
			// An unset control is omitted, not sent as an empty object.
			name: "login controls, one control only",
			plan: func(t *testing.T) gen.AccessAndDataRuleModel {
				return planFor(t, planParts{
					applications:  &ApplicationsAPI{Saas: &SaasAPI{AccessMode: "any"}},
					access:        &Access{Action: "allow"},
					tracking:      &Tracking{LogLevel: "off"},
					loginControls: &LoginControls{PasskeyLogin: &PasskeyLoginControl{Action: "allow"}},
				})
			},
			want: `{
			  "name": "example",
			  "mode": "active",
			  "applications": {"saas": {"accessMode": "any"}},
			  "access": {"action": "allow"},
			  "loginControls": {"passkeyLogin": {"action": "allow"}},
			  "tracking": {"logLevel": "off"}
			}`,
		},
		{
			// An unknown is an attribute the practitioner did not configure. It
			// must be omitted, exactly like a null.
			name: "unknown optionals are omitted",
			plan: func(t *testing.T) gen.AccessAndDataRuleModel {
				p := planFor(t, planParts{
					applications: &ApplicationsAPI{Saas: &SaasAPI{AccessMode: "any"}},
					access:       &Access{Action: "allow"},
					tracking:     &Tracking{LogLevel: "off"},
				})
				p.Description = types.StringUnknown()
				p.AuthenticationState = types.StringUnknown()
				p.Scope = gen.NewScopeValueUnknown()
				p.DataControls = gen.NewDataControlsValueUnknown()
				p.LoginControls = gen.NewLoginControlsValueUnknown()
				return p
			},
			want: `{
			  "name": "example",
			  "mode": "active",
			  "applications": {"saas": {"accessMode": "any"}},
			  "access": {"action": "allow"},
			  "tracking": {"logLevel": "off"}
			}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var diags diag.Diagnostics
			body := BodyFromPlan(context.Background(), tc.plan(t), &diags)
			if diags.HasError() {
				t.Fatalf("unexpected diagnostics: %v", diags)
			}
			testkit.AssertBodyJSON(t, body, tc.want)
		})
	}
}

// planParts describes a plan in wire shapes. Unset parts come out null.
type planParts struct {
	applications  *ApplicationsAPI
	access        *Access
	tracking      *Tracking
	dataControls  *DataControls
	loginControls *LoginControls
	dlp           *Dlp
	scope         *shared.ScopeAPI
}

// planFor builds the model BodyFromPlan takes. A gen.AccessAndDataRuleModel
// cannot be a struct literal: the unexported state field would read as null.
func planFor(t *testing.T, parts planParts) gen.AccessAndDataRuleModel {
	t.Helper()
	ctx := context.Background()

	var diags diag.Diagnostics
	plan := gen.AccessAndDataRuleModel{
		Id:                  types.StringNull(),
		Name:                types.StringValue("example"),
		Mode:                types.StringValue("active"),
		Description:         types.StringNull(),
		AuthenticationState: types.StringNull(),
		Scope:               gen.NewScopeValueNull(),
		Applications:        applicationsState(ctx, parts.applications, &diags),
		Access:              accessState(ctx, parts.access, &diags),
		DataControls:        dataControlsState(ctx, parts.dataControls, &diags),
		LoginControls:       loginControlsState(ctx, parts.loginControls, &diags),
		Tracking:            trackingState(ctx, parts.tracking, &diags),
		Dlp:                 dlpState(ctx, parts.dlp, &diags),
	}

	if parts.scope != nil {
		plan.Scope = scopeState(ctx, *parts.scope, &diags)
	}

	if diags.HasError() {
		t.Fatalf("building the plan: %v", diags.Errors())
	}
	return plan
}

// The attributes added with the November 2026 spec, through a read and back
// into a write: a GET decoded into state, that state planned unchanged, and the
// request it produces.
func TestReadThenWriteNewAttributes(t *testing.T) {
	t.Parallel()

	const read = `{
	  "id": "0RL01",
	  "name": "example",
	  "mode": "active",
	  "applications": {
	    "saas": {"accessMode": "any"},
	    "tenantConditions": {
	      "openai": {"planTypes": ["team"], "structures": ["workspace"]},
	      "apps": {"zoom": {"domains": ["corp.zoom.us"]}}
	    }
	  },
	  "access": {"action": "allow"},
	  "dataControls": {
	    "webUserInteraction": {"action": "enable", "selectors": [{"name": "pay", "selector": "#pay", "action": "mask"}]},
	    "customHttpHeader": {"mode": "custom", "customHeaderName": "X-Corp", "customHeaderValue": "1"},
	    "userAgent": {"mode": "custom", "additionalComponent": "Corp/1.0"}
	  },
	  "dlp": {"profile": {"id": "11995009", "name": "Healthcare"}, "detectionConfidence": "strict"},
	  "tracking": {"logLevel": "off"}
	}`

	var api Response
	if err := json.Unmarshal([]byte(read), &api); err != nil {
		t.Fatalf("decoding: %v", err)
	}

	var diags diag.Diagnostics
	state := StateFromAPI(context.Background(), api, gen.AccessAndDataRuleModel{}, &diags)
	body := BodyFromPlan(context.Background(), state, &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}

	testkit.AssertBodyJSON(t, body, `{
	  "name": "example",
	  "mode": "active",
	  "authenticationState": "authenticated",
	  "scope": {
	    "users": {"isAny": false},
	    "deviceGroups": {"isAny": false},
	    "publicIps": {"isAny": false},
	    "privateIps": {"isAny": false},
	    "locations": {"isAny": false}
	  },
	  "applications": {
	    "saas": {"accessMode": "any"},
	    "tenantConditions": {
	      "openai": {"planTypes": ["team"], "structures": ["workspace"]},
	      "apps": {"zoom": {"domains": ["corp.zoom.us"]}}
	    }
	  },
	  "access": {"action": "allow", "mfaRequired": false},
	  "dataControls": {
	    "webUserInteraction": {"action": "enable", "selectors": [{"name": "pay", "selector": "#pay", "action": "mask"}]},
	    "customHttpHeader": {"mode": "custom", "customHeaderName": "X-Corp", "customHeaderValue": "1"},
	    "userAgent": {"mode": "custom", "additionalComponent": "Corp/1.0"}
	  },
	  "dlp": {"profileId": "11995009", "detectionConfidence": "strict"},
	  "tracking": {"logLevel": "off", "shouldLogQueryParams": false, "dataSnippet": false, "evidenceStorage": false}
	}`)
}

// The attributes added with the December 2026 spec, through a read and back
// into a write. A MIP label filter is a file filter, so it also sends applyOn.
func TestReadThenWriteDecemberAttributes(t *testing.T) {
	t.Parallel()

	const read = `{
	  "id": "0RL01",
	  "name": "example",
	  "mode": "active",
	  "applications": {"saas": {"accessMode": "any"}},
	  "access": {"action": "redirect", "enforceRedirect": {"url": "https://example.com/go", "redirectMode": "notifyAndRedirect", "autoRedirect": true}},
	  "dataControls": {
	    "livePageScanning": {"action": "enable", "clipboardProtection": {"active": false}},
	    "promptInjectionProtection": {"action": "enable", "securityProfileName": "airs-default", "blockOnScanError": true},
	    "fileProtection": {
	      "fileDownload": {"action": "block", "applyOn": "specific", "fileMipLabelFilter": {"operator": "in", "labels": ["Confidential", "Legal"]}},
	      "fileUpload": {"action": "block", "applyOn": "specific", "fileMipLabelFilter": {"operator": "notIn", "labels": ["Public"]}}
	    }
	  },
	  "tracking": {"logLevel": "off"}
	}`

	var api Response
	if err := json.Unmarshal([]byte(read), &api); err != nil {
		t.Fatalf("decoding: %v", err)
	}

	var diags diag.Diagnostics
	state := StateFromAPI(context.Background(), api, gen.AccessAndDataRuleModel{}, &diags)
	body := BodyFromPlan(context.Background(), state, &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}

	testkit.AssertBodyJSON(t, body, `{
	  "name": "example",
	  "mode": "active",
	  "authenticationState": "authenticated",
	  "scope": {
	    "users": {"isAny": false},
	    "deviceGroups": {"isAny": false},
	    "publicIps": {"isAny": false},
	    "privateIps": {"isAny": false},
	    "locations": {"isAny": false}
	  },
	  "applications": {"saas": {"accessMode": "any"}},
	  "access": {"action": "redirect", "enforceRedirect": {"url": "https://example.com/go", "redirectMode": "notifyAndRedirect", "autoRedirect": true}, "mfaRequired": false},
	  "dataControls": {
	    "livePageScanning": {"action": "enable", "clipboardProtection": {"active": false}},
	    "promptInjectionProtection": {"action": "enable", "securityProfileName": "airs-default", "blockOnScanError": true},
	    "fileProtection": {
	      "fileDownload": {"action": "block", "applyOn": "specific", "fileMipLabelFilter": {"operator": "in", "labels": ["Confidential", "Legal"]}},
	      "fileUpload": {"action": "block", "applyOn": "specific", "fileMipLabelFilter": {"operator": "notIn", "labels": ["Public"]}}
	    }
	  },
	  "tracking": {"logLevel": "off", "shouldLogQueryParams": false, "dataSnippet": false, "evidenceStorage": false}
	}`)
}
