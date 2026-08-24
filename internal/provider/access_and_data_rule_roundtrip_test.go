// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_rule"
)

// Round-trips an API response through the conversions and back:
//
//	JSON -> accessAndDataRuleAPIResponse -> state model -> request body -> JSON
//
// and asserts the JSON comes back unchanged. No API, so it runs in milliseconds
// and can cover far more of the tree than the acceptance suite reasonably can.
//
// This exists for one failure mode in particular. Three shapes dominate the
// tree: {title, description, externalLink} appears at 17 paths, {label, url} at
// 17, and {mode, durationMinutes} at 14 — 48 of the resource's 129 generated
// object types between them. Codegen gives each occurrence its own Go type
// (CustomDialogText, CustomDialogText_, CustomDialogText__ ...), and the
// conversions pair those types to paths by hand. A wrong pairing puts one
// control's dialog text under a different control.
//
// Nothing else catches that. The values are structurally valid either way, the
// API accepts them, and an acceptance test that sets one dialog text sees
// nothing wrong. So every occurrence below carries a value naming its own path:
// if two are crossed, the diff says exactly which.

// dialog builds the {title, description, externalLink} shape, tagged with where
// it sits so a misplacement is self-identifying.
func dialog(where string) map[string]any {
	return map[string]any{
		"title":       "title@" + where,
		"description": "description@" + where,
		"externalLink": map[string]any{
			"label": "label@" + where,
			"url":   "https://example.com/" + where,
		},
	}
}

// prompt builds the {mode, durationMinutes} shape. Both fields are enums in the
// spec — durationMinutes is a *string* from a fixed set, not a number — so the
// distinguishing mark is which duration each path gets.
func prompt(minutes string) map[string]any {
	return map[string]any{"mode": "warnAndAllow", "durationMinutes": minutes}
}

func accessAndDataRoundTripFixture() map[string]any {
	return map[string]any{
		"name": "roundtrip",
		"mode": "active",
		"access": map[string]any{
			"action":                    "allow",
			"customDialogText":          dialog("access"),
			"enforceRedirectDialogText": dialog("access.enforceRedirectDialogText"),
			"userPrompt":                prompt("10"),
			"customLabel":               map[string]any{"color": "#F01370", "icon": "Bank", "name": "name@customLabel"},
			"enforceRedirect":           map[string]any{"url": "https://example.com/enforceRedirect", "autoRedirect": true},
			"webpageFrame":              map[string]any{"color": "#0094FF", "text": "text@webpageFrame"},
			"openInPrismaBrowser": map[string]any{
				"redirectToPrismaBrowser": true,
				"customDialogText":        dialog("access.openInPrismaBrowser"),
			},
		},
		// {accessMode, specific} is the fourth-most-reused shape, at five paths.
		//
		// tenantConditions is the other cross-wiring hazard in this resource: its
		// eight vendors reduce to three shapes, so google/googleCloudConsole are
		// indistinguishable by type, as are claudeai/openai. Each gets values
		// naming its own vendor.
		"applications": map[string]any{
			// Only saas.specific carries urls and webClassifications; the other
			// three are applicationIds alone, and applicationGroups keys on
			// applicationGroupIds instead.
			"saas": map[string]any{
				"accessMode": "specific",
				"specific": map[string]any{
					"applicationIds":     []any{"app@saas"},
					"urls":               []any{map[string]any{"url": "https://example.com/saas", "strict_mode": true}},
					"webClassifications": []any{"saas-classification"},
				},
			},
			"private":      map[string]any{"accessMode": "specific", "specific": map[string]any{"applicationIds": []any{"app@private"}}},
			"localDesktop": map[string]any{"accessMode": "specific", "specific": map[string]any{"applicationIds": []any{"app@localDesktop"}}},
			"nonWeb": map[string]any{
				"accessMode":            "specific",
				"allowManualConnection": true,
				"specific":              map[string]any{"applicationIds": []any{"app@nonWeb"}},
			},
			"applicationGroups": map[string]any{
				"accessMode": "specific",
				"specific":   map[string]any{"applicationGroupIds": []any{"group@applicationGroups"}},
			},
			"tenantConditions": map[string]any{
				"aws":                map[string]any{"accountIds": []any{"acct@aws"}, "regions": []any{"eu-west-1"}},
				"claudeai":           map[string]any{"accountIds": []any{"acct@claudeai"}, "domains": []any{"claudeai.example"}},
				"openai":             map[string]any{"accountIds": []any{"acct@openai"}, "domains": []any{"openai.example"}},
				"github":             map[string]any{"accountIds": []any{"acct@github"}},
				"google":             map[string]any{"domains": []any{"google.example"}},
				"googleCloudConsole": map[string]any{"domains": []any{"googleCloudConsole.example"}},
				"microsoft365":       map[string]any{"domains": []any{"microsoft365.example"}, "resourceHosts": []any{"host@microsoft365"}},
				"slack":              map[string]any{"workspaceNames": []any{"workspace@slack"}},
			},
		},
		"tracking": map[string]any{
			"logLevel": "on",
		},
		"dataControls": map[string]any{
			"print": map[string]any{
				"action":           "block",
				"customDialogText": dialog("print"),
				"userPrompt":       prompt("60"),
			},
			"typingGuard": map[string]any{
				"action":           "block",
				"customDialogText": dialog("typingGuard"),
				"userPrompt":       prompt("240"),
			},
			"readOnlyWebpage": map[string]any{
				"action":           "block",
				"customDialogText": dialog("readOnlyWebpage"),
				"userPrompt":       prompt("540"),
			},
			"dlpProfile": map[string]any{"id": "id@dlpProfile", "name": "name@dlpProfile"},
			"userAgent":  map[string]any{"mode": "custom", "additionalComponent": "component@userAgent"},
			"webUserInteraction": map[string]any{
				"action":    "disable",
				"selectors": []any{map[string]any{"name": "name@webUserInteraction", "selector": "selector@webUserInteraction"}},
			},
			"webpageWatermarking": map[string]any{
				"action": "enable",
				"settings": map[string]any{
					"densityLevel": "high", "logoColor": "white", "opacityPercentage": 42,
					"rotationDegrees": "45", "showCompanyLogo": true, "showQrCode": false,
					"showTextDetails": true,
				},
			},
			"customHttpHeader":         map[string]any{"mode": "custom", "customHeaderName": "name@customHttpHeader", "customHeaderValue": "value@customHttpHeader"},
			"developerToolsOnWebPages": map[string]any{"action": "block"},
			"microphone":               map[string]any{"action": "block"},
			"shareWithAiAssistant":     map[string]any{"action": "block"},
			"camera":                   map[string]any{"action": "block"},
			"genAIPrompt": map[string]any{
				"action":           "block",
				"customDialogText": dialog("genAIPrompt"),
			},
			"livePageScanning": map[string]any{
				"action":           "block",
				"customDialogText": dialog("livePageScanning"),
				"oauthProtection":  map[string]any{"active": true, "strictMode": false},
			},
			"maliciousFileProtection": map[string]any{
				"action":           "block",
				"customDialogText": dialog("maliciousFileProtection"),
			},
			"screenshot": map[string]any{
				"action":     "block",
				"userPrompt": prompt("20160"),
			},
			"webpageDataMasking": map[string]any{
				"action":     "block",
				"userPrompt": prompt("43200"),
			},
			// Two levels down, and the only userPrompt nested under a further
			// object rather than sitting directly on the control.
			"fileProtection": map[string]any{
				"fileDownload": map[string]any{
					"action":           "block",
					"customDialogText": dialog("fileProtection.fileDownload"),
					"fileSha256Filter": map[string]any{"operator": "allow", "hashes": []any{"hash@fileDownload"}},
					"fileSizeLimit":    map[string]any{"operator": "lessThan", "value": 10, "unit": "MB"},
					"fileTypeFilter":   map[string]any{"operator": "in", "customExtensions": []any{"ext@fileDownload"}},
					"beforeDownload": map[string]any{
						"mfaRequired": true,
						"userPrompt":  prompt("86400"),
					},
				},
				"fileUpload": map[string]any{
					"action":           "block",
					"customDialogText": dialog("fileProtection.fileUpload"),
					"fileSizeLimit":    map[string]any{"operator": "greaterThan", "value": 20, "unit": "KB"},
					"fileTypeFilter":   map[string]any{"operator": "notIn", "customExtensions": []any{"ext@fileUpload"}},
					"beforeUpload": map[string]any{
						"mfaRequired": false,
						"userPrompt":  prompt("129600"),
					},
				},
			},
			"clipboard": map[string]any{
				"dataIn": map[string]any{
					"active":           true,
					"action":           "allow",
					"customDialogText": dialog("clipboard.dataIn"),
					"userPrompt":       prompt("720"),
				},
				"dataOut": map[string]any{
					"active":           true,
					"action":           "block",
					"customDialogText": dialog("clipboard.dataOut"),
					"userPrompt":       prompt("1440"),
				},
			},
		},
		"loginControls": map[string]any{
			"formLogin": map[string]any{
				"action":           "block",
				"customDialogText": dialog("formLogin"),
				"userPrompt":       prompt("4320"),
			},
			"idpLogin": map[string]any{
				"action":           "block",
				"customDialogText": dialog("idpLogin"),
				"userPrompt":       prompt("10080"),
			},
			"passkeyLogin": map[string]any{
				"action":           "block",
				"customDialogText": dialog("passkeyLogin"),
				"userPrompt":       prompt("0"),
			},
			"socialLogin": map[string]any{
				"action":           "block",
				"customDialogText": dialog("socialLogin"),
				"userPrompt":       prompt("60"),
			},
		},
	}
}

func TestAccessAndDataRuleRoundTrip(t *testing.T) {
	t.Parallel()

	fixture := accessAndDataRoundTripFixture()
	raw, err := json.Marshal(fixture)
	if err != nil {
		t.Fatalf("marshalling fixture: %s", err)
	}

	var api accessAndDataRuleAPIResponse
	if err := json.Unmarshal(raw, &api); err != nil {
		t.Fatalf("decoding fixture as an API response: %s", err)
	}

	ctx := context.Background()
	var diags diag.Diagnostics

	// base is the zero model: this is the read path, where nothing is carried
	// over from a plan.
	state := accessAndDataRuleStateFromAPI(ctx, api, gen.AccessAndDataRuleModel{}, &diags)
	if diags.HasError() {
		t.Fatalf("response -> state: %v", diags.Errors())
	}

	body := accessAndDataRuleBodyFromPlan(ctx, state, &diags)
	if diags.HasError() {
		t.Fatalf("state -> body: %v", diags.Errors())
	}

	out, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshalling the rebuilt body: %s", err)
	}
	var got map[string]any
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("decoding the rebuilt body: %s", err)
	}

	// Compare only what the fixture set. The body carries other keys, and the
	// point here is that nothing set moved, changed or vanished.
	for _, tree := range []string{"access", "dataControls", "loginControls", "tracking", "applications"} {
		want, ok := fixture[tree]
		if !ok {
			continue
		}
		diffSubtree(t, tree, want, got[tree])
	}
}

// diffSubtree compares the fixture against the round-tripped result, reporting
// the full path of anything that differs. Extra keys in got are ignored: the
// body legitimately carries fields the fixture did not set.
func diffSubtree(t *testing.T, path string, want, got any) {
	t.Helper()

	switch w := want.(type) {
	case map[string]any:
		g, ok := got.(map[string]any)
		if !ok {
			t.Errorf("%s: expected an object, got %T (%v)", path, got, got)
			return
		}
		for k, wv := range w {
			gv, present := g[k]
			if !present {
				t.Errorf("%s.%s: dropped by the round trip (wanted %v)", path, k, wv)
				continue
			}
			diffSubtree(t, path+"."+k, wv, gv)
		}
	case int:
		// JSON numbers come back as float64.
		if g, ok := got.(float64); !ok || int(g) != w {
			t.Errorf("%s: got %v, want %d", path, got, w)
		}
	case []any:
		g, ok := got.([]any)
		if !ok {
			t.Errorf("%s: expected a list, got %T (%v)", path, got, got)
			return
		}
		if len(g) != len(w) {
			t.Errorf("%s: got %d elements, want %d", path, len(g), len(w))
			return
		}
		for i := range w {
			diffSubtree(t, fmt.Sprintf("%s[%d]", path, i), w[i], g[i])
		}
	default:
		if want != got {
			t.Errorf("%s: got %v, want %v", path, got, want)
		}
	}
}
