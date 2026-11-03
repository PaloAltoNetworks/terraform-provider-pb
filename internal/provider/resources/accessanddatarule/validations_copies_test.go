// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_rule"
)

// The validations are written out once per copy (file_download and file_upload,
// data_out and data_in, each login control, each application segment), so each
// copy gets its own cases here: a fix to one copy must not hide a gap in another.

// attrTypesOf returns the attribute types of the object attribute name inside parent.
func attrTypesOf(t *testing.T, parent map[string]attr.Type, name string) map[string]attr.Type {
	t.Helper()
	o, ok := parent[name].(basetypes.ObjectType)
	if !ok {
		t.Fatalf("%s is %T, want an object", name, parent[name])
	}
	return o.AttrTypes
}

// someValue builds a known, non-null value of any attribute type. The checks
// under test fire on presence, so what the value holds does not matter.
func someValue(t *testing.T, typ attr.Type) attr.Value {
	t.Helper()
	switch typed := typ.(type) {
	case basetypes.StringType:
		return types.StringValue("some-value")
	case basetypes.BoolType:
		return types.BoolValue(true)
	case basetypes.Int64Type:
		return types.Int64Value(1)
	case basetypes.ObjectType:
		return objectWith(t, typed.AttrTypes, nil)
	case basetypes.ListType:
		return types.ListValueMust(typed.ElemType, []attr.Value{someValue(t, typed.ElemType)})
	case basetypes.SetType:
		return types.SetValueMust(typed.ElemType, []attr.Value{someValue(t, typed.ElemType)})
	}
	// A codegen object type: build a known object with every attribute null.
	ctx := context.Background()
	if objType, ok := typ.TerraformType(ctx).(tftypes.Object); ok {
		attrs := make(map[string]tftypes.Value, len(objType.AttributeTypes))
		for name, attrType := range objType.AttributeTypes {
			attrs[name] = tftypes.NewValue(attrType, nil)
		}
		v, err := typ.ValueFromTerraform(ctx, tftypes.NewValue(objType, attrs))
		if err != nil {
			t.Fatalf("someValue %T: %s", typ, err)
		}
		return v
	}
	t.Fatalf("someValue: unsupported type %T", typ)
	return nil
}

// expectErrors fails unless diags holds exactly want errors and, when want > 0,
// one of them has the given summary.
func expectErrors(t *testing.T, diags diag.Diagnostics, want int, summary string) {
	t.Helper()
	if got := errorCount(diags); got != want {
		t.Fatalf("errors = %d, want %d: %v", got, want, diags.Errors())
	}
	if want == 0 {
		return
	}
	for _, e := range diags.Errors() {
		if e.Summary() == summary {
			return
		}
	}
	t.Fatalf("no error with summary %q among %v", summary, diags.Errors())
}

type copyCase struct {
	set        map[string]attr.Value
	wantErrors int
	summary    string
}

// --- file protection ------------------------------------------------------------

func TestValidateFileUploadCopy(t *testing.T) {
	t.Parallel()
	fpTypes := gen.FileProtectionValue{}.AttributeTypes(context.Background())
	upTypes := attrTypesOf(t, fpTypes, "file_upload")
	beforeTypes := attrTypesOf(t, upTypes, "before_upload")
	promptTypes := attrTypesOf(t, beforeTypes, "user_prompt")

	prompt := func(set map[string]attr.Value) attr.Value {
		return objectWith(t, beforeTypes, map[string]attr.Value{"user_prompt": objectWith(t, promptTypes, set)})
	}
	dialog := someValue(t, upTypes["custom_dialog_text"])

	cases := map[string]copyCase{
		"block with an active prompt is rejected": {
			set: map[string]attr.Value{
				"action": types.StringValue("block"), "before_upload": prompt(map[string]attr.Value{"mode": types.StringValue("warnAndAllow")}),
			},
			wantErrors: 1, summary: "Prompt on a blocked transfer",
		},
		"allow with an active prompt is accepted": {
			set: map[string]attr.Value{
				"action": types.StringValue("allow"), "before_upload": prompt(map[string]attr.Value{"mode": types.StringValue("warnAndAllow")}),
			},
		},
		"block with a prompt of mode none is accepted": {
			set: map[string]attr.Value{
				"action": types.StringValue("block"), "before_upload": prompt(map[string]attr.Value{"mode": types.StringValue("none")}),
			},
		},
		"duration under mode none is rejected": {
			set: map[string]attr.Value{
				"action": types.StringValue("allow"),
				"before_upload": prompt(map[string]attr.Value{
					"mode": types.StringValue("none"), "duration_minutes": types.StringValue("60"),
				}),
			},
			wantErrors: 1, summary: "Unused prompt duration",
		},
		"duration under warnAndAllow is rejected": {
			set: map[string]attr.Value{
				"action": types.StringValue("allow"),
				"before_upload": prompt(map[string]attr.Value{
					"mode": types.StringValue("warnAndAllow"), "duration_minutes": types.StringValue("60"),
				}),
			},
			wantErrors: 1, summary: "Unused prompt duration",
		},
		"duration under adminApproval is accepted": {
			set: map[string]attr.Value{
				"action": types.StringValue("allow"),
				"before_upload": prompt(map[string]attr.Value{
					"mode": types.StringValue("adminApproval"), "duration_minutes": types.StringValue("60"),
				}),
			},
		},
		"dialog under allow without a prompt is rejected": {
			set:        map[string]attr.Value{"action": types.StringValue("allow"), "custom_dialog_text": dialog},
			wantErrors: 1, summary: "Unused dialog text",
		},
		"dialog under block is accepted": {
			set: map[string]attr.Value{"action": types.StringValue("block"), "custom_dialog_text": dialog},
		},
		"dialog under allow with an active prompt is accepted": {
			set: map[string]attr.Value{
				"action": types.StringValue("allow"), "custom_dialog_text": dialog,
				"before_upload": prompt(map[string]attr.Value{"mode": types.StringValue("warnAndAllow")}),
			},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateFileUpload(context.Background(), objectWith(t, fpTypes, map[string]attr.Value{
				"file_upload": objectWith(t, upTypes, tc.set),
			}), &diags)
			expectErrors(t, diags, tc.wantErrors, tc.summary)
		})
	}
}

func TestValidateFileDownloadPromptDuration(t *testing.T) {
	t.Parallel()
	fpTypes := gen.FileProtectionValue{}.AttributeTypes(context.Background())
	dlTypes := attrTypesOf(t, fpTypes, "file_download")
	beforeTypes := attrTypesOf(t, dlTypes, "before_download")
	promptTypes := attrTypesOf(t, beforeTypes, "user_prompt")

	withPrompt := func(mode string) map[string]attr.Value {
		return map[string]attr.Value{
			"action": types.StringValue("allow"),
			"before_download": objectWith(t, beforeTypes, map[string]attr.Value{
				"user_prompt": objectWith(t, promptTypes, map[string]attr.Value{
					"mode": types.StringValue(mode), "duration_minutes": types.StringValue("60"),
				}),
			}),
		}
	}

	cases := map[string]copyCase{
		"duration under mode none is rejected":     {set: withPrompt("none"), wantErrors: 1, summary: "Unused prompt duration"},
		"duration under warnAndAllow is rejected":  {set: withPrompt("warnAndAllow"), wantErrors: 1, summary: "Unused prompt duration"},
		"duration under adminApproval is accepted": {set: withPrompt("adminApproval")},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateFileDownload(context.Background(), objectWith(t, fpTypes, map[string]attr.Value{
				"file_download": objectWith(t, dlTypes, tc.set),
			}), &diags)
			expectErrors(t, diags, tc.wantErrors, tc.summary)
		})
	}
}

func TestValidateFileUploadTypeFilterCopy(t *testing.T) {
	t.Parallel()
	fpTypes := gen.FileProtectionValue{}.AttributeTypes(context.Background())
	upTypes := attrTypesOf(t, fpTypes, "file_upload")
	filterTypes := attrTypesOf(t, upTypes, "file_type_filter")

	cases := map[string]struct {
		filter     attr.Value
		wantErrors int
		summary    string
	}{
		"filter omitted is accepted": {filter: nullOf(t, upTypes["file_type_filter"])},
		"neither list named is rejected": {
			filter: objectWith(t, filterTypes, nil), wantErrors: 1, summary: "Empty file type filter",
		},
		"predefined_types named is accepted": {
			filter: objectWith(t, filterTypes, map[string]attr.Value{
				"predefined_types": someValue(t, filterTypes["predefined_types"]),
			}),
		},
		"custom_extensions named is accepted": {
			filter: objectWith(t, filterTypes, map[string]attr.Value{
				"custom_extensions": someValue(t, filterTypes["custom_extensions"]),
			}),
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateFileUploadTypeFilter(context.Background(), objectWith(t, fpTypes, map[string]attr.Value{
				"file_upload": objectWith(t, upTypes, map[string]attr.Value{"file_type_filter": tc.filter}),
			}), &diags)
			expectErrors(t, diags, tc.wantErrors, tc.summary)
		})
	}
}

// --- application segments --------------------------------------------------------

func TestValidateEachApplicationSegment(t *testing.T) {
	t.Parallel()
	appTypes := gen.ApplicationsValue{}.AttributeTypes(context.Background())

	for _, segment := range []string{"private", "non_web", "local_desktop", "application_groups"} {
		segTypes := attrTypesOf(t, appTypes, segment)
		selection := someValue(t, segTypes["specific"])

		cases := map[string]copyCase{
			"specific without a selection is rejected": {
				set: map[string]attr.Value{"access_mode": types.StringValue("specific")}, wantErrors: 1, summary: "Missing application selection",
			},
			"specific with a selection is accepted": {
				set: map[string]attr.Value{"access_mode": types.StringValue("specific"), "specific": selection},
			},
			"any with a selection is rejected": {
				set: map[string]attr.Value{"access_mode": types.StringValue("any"), "specific": selection}, wantErrors: 1, summary: "Unused application selection",
			},
			"any without a selection is accepted": {
				set: map[string]attr.Value{"access_mode": types.StringValue("any")},
			},
		}
		for name, tc := range cases {
			t.Run(segment+" "+name, func(t *testing.T) {
				t.Parallel()
				var diags diag.Diagnostics
				validateApplicationSegments(context.Background(), objectWith(t, appTypes, map[string]attr.Value{
					segment: objectWith(t, segTypes, tc.set),
				}), &diags)
				expectErrors(t, diags, tc.wantErrors, tc.summary)
			})
		}
	}
}

// --- access -----------------------------------------------------------------------

func TestValidateAccessRemainingChecks(t *testing.T) {
	t.Parallel()
	accessTypes := gen.AccessValue{}.AttributeTypes(context.Background())
	promptTypes := attrTypesOf(t, accessTypes, "user_prompt")

	cases := map[string]copyCase{
		"redirect dialog text under allow is rejected": {
			set: map[string]attr.Value{
				"action": types.StringValue("allow"), "enforce_redirect_dialog_text": someValue(t, accessTypes["enforce_redirect_dialog_text"]),
			},
			wantErrors: 1, summary: "Unused access setting",
		},
		"redirect dialog text under redirect is accepted": {
			set: map[string]attr.Value{
				"action":                       types.StringValue("redirect"),
				"enforce_redirect":             someValue(t, accessTypes["enforce_redirect"]),
				"enforce_redirect_dialog_text": someValue(t, accessTypes["enforce_redirect_dialog_text"]),
			},
		},
		"prompt duration under mode none is rejected": {
			set: map[string]attr.Value{
				"action": types.StringValue("prompt"),
				"user_prompt": objectWith(t, promptTypes, map[string]attr.Value{
					"mode": types.StringValue("none"), "duration_minutes": types.StringValue("60"),
				}),
			},
			wantErrors: 1, summary: "Unused prompt duration",
		},
		"prompt duration under warnAndAllow is accepted": {
			set: map[string]attr.Value{
				"action": types.StringValue("prompt"),
				"user_prompt": objectWith(t, promptTypes, map[string]attr.Value{
					"mode": types.StringValue("warnAndAllow"), "duration_minutes": types.StringValue("60"),
				}),
			},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateAccess(context.Background(), objectWith(t, accessTypes, tc.set), &diags)
			expectErrors(t, diags, tc.wantErrors, tc.summary)
		})
	}
}

// --- pre-login --------------------------------------------------------------------

func TestValidatePreloginApplicationsEachSegment(t *testing.T) {
	t.Parallel()
	appTypes := gen.ApplicationsValue{}.AttributeTypes(context.Background())
	saasTypes := attrTypesOf(t, appTypes, "saas")
	saasAny := objectWith(t, saasTypes, map[string]attr.Value{"access_mode": types.StringValue("any")})

	cases := map[string]struct {
		segment    string
		set        map[string]attr.Value
		wantErrors int
		summary    string
	}{
		"private any is rejected": {
			segment: "private", set: map[string]attr.Value{"access_mode": types.StringValue("any")},
			wantErrors: 1, summary: "Non-SaaS application on a pre-login rule",
		},
		"private none is accepted": {
			segment: "private", set: map[string]attr.Value{"access_mode": types.StringValue("none")},
		},
		"non_web any is rejected": {
			segment: "non_web", set: map[string]attr.Value{"access_mode": types.StringValue("any")},
			wantErrors: 1, summary: "Non-SaaS application on a pre-login rule",
		},
		"non_web none with manual connection is rejected": {
			segment: "non_web", set: map[string]attr.Value{
				"access_mode": types.StringValue("none"), "allow_manual_connection": types.BoolValue(true),
			},
			wantErrors: 1, summary: "Non-SaaS application on a pre-login rule",
		},
		"non_web none is accepted": {
			segment: "non_web", set: map[string]attr.Value{
				"access_mode": types.StringValue("none"), "allow_manual_connection": types.BoolValue(false),
			},
		},
		"local_desktop any is rejected": {
			segment: "local_desktop", set: map[string]attr.Value{"access_mode": types.StringValue("any")},
			wantErrors: 1, summary: "Non-SaaS application on a pre-login rule",
		},
		"local_desktop none is accepted": {
			segment: "local_desktop", set: map[string]attr.Value{"access_mode": types.StringValue("none")},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validatePreloginApplications(context.Background(), objectWith(t, appTypes, map[string]attr.Value{
				"saas":     saasAny,
				tc.segment: objectWith(t, attrTypesOf(t, appTypes, tc.segment), tc.set),
			}), &diags)
			expectErrors(t, diags, tc.wantErrors, tc.summary)
		})
	}
}

func TestValidatePreloginWebClassifications(t *testing.T) {
	t.Parallel()
	appTypes := gen.ApplicationsValue{}.AttributeTypes(context.Background())
	saasTypes := attrTypesOf(t, appTypes, "saas")
	specificTypes := attrTypesOf(t, saasTypes, "specific")

	cases := map[string]copyCase{
		"web classifications are rejected": {
			set: map[string]attr.Value{
				"web_classifications": someValue(t, specificTypes["web_classifications"]),
			},
			wantErrors: 1, summary: "Web classifications on a pre-login rule",
		},
		"application ids alone are accepted": {
			set: map[string]attr.Value{
				"application_ids": someValue(t, specificTypes["application_ids"]),
			},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validatePreloginApplications(context.Background(), objectWith(t, appTypes, map[string]attr.Value{
				"saas": objectWith(t, saasTypes, map[string]attr.Value{
					"access_mode": types.StringValue("specific"), "specific": objectWith(t, specificTypes, tc.set),
				}),
			}), &diags)
			expectErrors(t, diags, tc.wantErrors, tc.summary)
		})
	}
}

func TestValidatePreloginAccessEachExtra(t *testing.T) {
	t.Parallel()
	accessTypes := gen.AccessValue{}.AttributeTypes(context.Background())

	t.Run("action alone is accepted", func(t *testing.T) {
		t.Parallel()
		var diags diag.Diagnostics
		validatePreloginAccess(context.Background(), objectWith(t, accessTypes, map[string]attr.Value{
			"action": types.StringValue("allow"),
		}), &diags)
		expectErrors(t, diags, 0, "")
	})
	t.Run("mfa_required false is accepted", func(t *testing.T) {
		t.Parallel()
		var diags diag.Diagnostics
		validatePreloginAccess(context.Background(), objectWith(t, accessTypes, map[string]attr.Value{
			"action": types.StringValue("allow"), "mfa_required": types.BoolValue(false),
		}), &diags)
		expectErrors(t, diags, 0, "")
	})

	for _, field := range []string{
		"address_bar_label", "authentication_duration_minutes", "custom_dialog_text", "custom_label",
		"enforce_redirect", "enforce_redirect_dialog_text", "mfa_required", "open_in_prisma_browser",
		"user_prompt", "webpage_frame",
	} {
		t.Run(field+" is rejected", func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validatePreloginAccess(context.Background(), objectWith(t, accessTypes, map[string]attr.Value{
				"action": types.StringValue("allow"), field: someValue(t, accessTypes[field]),
			}), &diags)
			expectErrors(t, diags, 1, "Access control on a pre-login rule")
			if !strings.Contains(diags.Errors()[0].Detail(), "access."+field) {
				t.Errorf("detail %q does not name access.%s", diags.Errors()[0].Detail(), field)
			}
		})
	}
}

func TestValidatePreloginTrackingEachSetting(t *testing.T) {
	t.Parallel()
	trackingTypes := gen.TrackingValue{}.AttributeTypes(context.Background())

	cases := map[string]copyCase{
		"off with session recording false is accepted": {
			set: map[string]attr.Value{"log_level": types.StringValue("off"), "session_recording": types.BoolValue(false)},
		},
		"log level on is rejected": {
			set: map[string]attr.Value{"log_level": types.StringValue("on")}, wantErrors: 1, summary: "Logging on a pre-login rule",
		},
		"session recording true is rejected": {
			set:        map[string]attr.Value{"log_level": types.StringValue("off"), "session_recording": types.BoolValue(true)},
			wantErrors: 1, summary: "Session recording on a pre-login rule",
		},
		"data_snippet false is rejected": {
			set:        map[string]attr.Value{"log_level": types.StringValue("off"), "data_snippet": types.BoolValue(false)},
			wantErrors: 1, summary: "Tracking setting on a pre-login rule",
		},
		"evidence_storage false is rejected": {
			set:        map[string]attr.Value{"log_level": types.StringValue("off"), "evidence_storage": types.BoolValue(false)},
			wantErrors: 1, summary: "Tracking setting on a pre-login rule",
		},
		"evidence_type is rejected": {
			set:        map[string]attr.Value{"log_level": types.StringValue("off"), "evidence_type": types.StringValue("screenshot")},
			wantErrors: 1, summary: "Tracking setting on a pre-login rule",
		},
		"should_log_gen_ai_prompt false is rejected": {
			set:        map[string]attr.Value{"log_level": types.StringValue("off"), "should_log_gen_ai_prompt": types.BoolValue(false)},
			wantErrors: 1, summary: "Tracking setting on a pre-login rule",
		},
		"should_log_query_params false is rejected": {
			set:        map[string]attr.Value{"log_level": types.StringValue("off"), "should_log_query_params": types.BoolValue(false)},
			wantErrors: 1, summary: "Tracking setting on a pre-login rule",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validatePreloginTracking(context.Background(), objectWith(t, trackingTypes, tc.set), &diags)
			expectErrors(t, diags, tc.wantErrors, tc.summary)
		})
	}
}

// --- login controls ---------------------------------------------------------------

func TestValidateEachLoginControlUserPrompt(t *testing.T) {
	t.Parallel()
	validators := map[string]func(context.Context, basetypes.ObjectValue, *diag.Diagnostics){
		"form_login":    validateFormLogin,
		"idp_login":     validateIdpLogin,
		"social_login":  validateSocialLogin,
		"passkey_login": validatePasskeyLogin,
	}

	for control, validate := range validators {
		promptTypes := attrTypesOf(t, loginControlTypesFor(t, control), "user_prompt")
		prompt := func(mode, duration string) map[string]attr.Value {
			return map[string]attr.Value{"user_prompt": objectWith(t, promptTypes, map[string]attr.Value{
				"mode": types.StringValue(mode), "duration_minutes": types.StringValue(duration),
			})}
		}

		cases := map[string]copyCase{
			"duration under mode none is rejected": {
				set: prompt("none", "60"), wantErrors: 1, summary: "Unused prompt duration",
			},
			"duration 0 is rejected": {
				set: prompt("warnAndAllow", "0"), wantErrors: 1, summary: "Unsupported prompt duration",
			},
			"duration 60 under warnAndAllow is accepted": {set: prompt("warnAndAllow", "60")},
		}
		for name, tc := range cases {
			t.Run(control+" "+name, func(t *testing.T) {
				t.Parallel()
				var diags diag.Diagnostics
				validate(context.Background(), loginControlsWith(t, control, tc.set), &diags)
				expectErrors(t, diags, tc.wantErrors, tc.summary)
			})
		}
	}
}

func TestValidateIdpAndSocialLoginAllowAllExtras(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		control    string
		validate   func(context.Context, basetypes.ObjectValue, *diag.Diagnostics)
		set        func(map[string]attr.Type) map[string]attr.Value
		wantErrors int
		summary    string
	}{
		"idp_login allowAll with a prompt is rejected": {
			control: "idp_login", validate: validateIdpLogin,
			set: func(ty map[string]attr.Type) map[string]attr.Value {
				return map[string]attr.Value{"action": types.StringValue("allowAll"), "user_prompt": someValue(t, ty["user_prompt"])}
			},
			wantErrors: 1, summary: "Unused idp_login setting",
		},
		"idp_login allowAll with a dialog is rejected": {
			control: "idp_login", validate: validateIdpLogin,
			set: func(ty map[string]attr.Type) map[string]attr.Value {
				return map[string]attr.Value{"action": types.StringValue("allowAll"), "custom_dialog_text": someValue(t, ty["custom_dialog_text"])}
			},
			wantErrors: 1, summary: "Unused idp_login setting",
		},
		"idp_login blockSpecific with a prompt and a dialog is accepted": {
			control: "idp_login", validate: validateIdpLogin,
			set: func(ty map[string]attr.Type) map[string]attr.Value {
				return map[string]attr.Value{
					"action": types.StringValue("blockSpecific"), "providers": strings1("okta.com"),
					"user_prompt": someValue(t, ty["user_prompt"]), "custom_dialog_text": someValue(t, ty["custom_dialog_text"]),
				}
			},
		},
		"social_login allowAll with a prompt is rejected": {
			control: "social_login", validate: validateSocialLogin,
			set: func(ty map[string]attr.Type) map[string]attr.Value {
				return map[string]attr.Value{"action": types.StringValue("allowAll"), "user_prompt": someValue(t, ty["user_prompt"])}
			},
			wantErrors: 1, summary: "Unused social_login setting",
		},
		"social_login allowAll with a dialog is rejected": {
			control: "social_login", validate: validateSocialLogin,
			set: func(ty map[string]attr.Type) map[string]attr.Value {
				return map[string]attr.Value{"action": types.StringValue("allowAll"), "custom_dialog_text": someValue(t, ty["custom_dialog_text"])}
			},
			wantErrors: 1, summary: "Unused social_login setting",
		},
		"social_login blockSpecific with a prompt and a dialog is accepted": {
			control: "social_login", validate: validateSocialLogin,
			set: func(ty map[string]attr.Type) map[string]attr.Value {
				return map[string]attr.Value{
					"action": types.StringValue("blockSpecific"), "providers": strings1("google"),
					"user_prompt": someValue(t, ty["user_prompt"]), "custom_dialog_text": someValue(t, ty["custom_dialog_text"]),
				}
			},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			tc.validate(context.Background(), loginControlsWith(t, tc.control, tc.set(loginControlTypesFor(t, tc.control))), &diags)
			expectErrors(t, diags, tc.wantErrors, tc.summary)
		})
	}
}

// --- clipboard ----------------------------------------------------------------------

func TestValidateEachClipboardDirection(t *testing.T) {
	t.Parallel()
	clipTypes := dataControlTypesFor(t, "clipboard")
	directions := map[string]struct {
		validate     func(context.Context, basetypes.ObjectValue, *diag.Diagnostics)
		promptAction string
		otherAction  string
	}{
		"data_out": {validateClipboardDataOut, "block", "allow"},
		"data_in":  {validateClipboardDataIn, "allow", "block"},
	}

	for direction, d := range directions {
		sideTypes := attrTypesOf(t, clipTypes, direction)
		promptTypes := attrTypesOf(t, sideTypes, "user_prompt")
		prompt := func(mode string) attr.Value {
			return objectWith(t, promptTypes, map[string]attr.Value{
				"mode": types.StringValue(mode), "duration_minutes": types.StringValue("60"),
			})
		}

		cases := map[string]copyCase{
			"inactive with a prompt is rejected": {
				set:        map[string]attr.Value{"active": types.BoolValue(false), "user_prompt": someValue(t, sideTypes["user_prompt"])},
				wantErrors: 1, summary: "Unused clipboard setting",
			},
			"inactive with a dialog is rejected": {
				set:        map[string]attr.Value{"active": types.BoolValue(false), "custom_dialog_text": someValue(t, sideTypes["custom_dialog_text"])},
				wantErrors: 1, summary: "Unused clipboard setting",
			},
			"inactive with an action is rejected": {
				set:        map[string]attr.Value{"active": types.BoolValue(false), "action": types.StringValue("block")},
				wantErrors: 1, summary: "Unused clipboard setting",
			},
			"inactive with exclude_omnibox is rejected": {
				set:        map[string]attr.Value{"active": types.BoolValue(false), "exclude_omnibox": types.BoolValue(false)},
				wantErrors: 1, summary: "Unused clipboard setting",
			},
			"inactive alone is accepted": {
				set: map[string]attr.Value{"active": types.BoolValue(false)},
			},
			"active without an action is rejected": {
				set: map[string]attr.Value{"active": types.BoolValue(true)}, wantErrors: 1, summary: "Missing clipboard action",
			},
			"exclude_omnibox under allow is rejected": {
				set: map[string]attr.Value{
					"active": types.BoolValue(true), "action": types.StringValue("allow"), "exclude_omnibox": types.BoolValue(true),
				},
				wantErrors: 1, summary: "Unused clipboard exclusion",
			},
			"exclude_omnibox under block is accepted": {
				set: map[string]attr.Value{
					"active": types.BoolValue(true), "action": types.StringValue("block"), "exclude_omnibox": types.BoolValue(true),
				},
			},
			"prompt duration under mode none is rejected": {
				set: map[string]attr.Value{
					"active": types.BoolValue(true), "action": types.StringValue(d.promptAction), "user_prompt": prompt("none"),
				},
				wantErrors: 1, summary: "Unused prompt duration",
			},
			"prompt duration under warnAndAllow is rejected": {
				set: map[string]attr.Value{
					"active": types.BoolValue(true), "action": types.StringValue(d.promptAction), "user_prompt": prompt("warnAndAllow"),
				},
				wantErrors: 1, summary: "Unused prompt duration",
			},
			"prompt duration under adminApproval is accepted": {
				set: map[string]attr.Value{
					"active": types.BoolValue(true), "action": types.StringValue(d.promptAction), "user_prompt": prompt("adminApproval"),
				},
			},
			"prompt on the other action is rejected": {
				set: map[string]attr.Value{
					"active": types.BoolValue(true), "action": types.StringValue(d.otherAction), "user_prompt": prompt("adminApproval"),
				},
				wantErrors: 1, summary: "Unused clipboard prompt",
			},
		}
		for name, tc := range cases {
			t.Run(direction+" "+name, func(t *testing.T) {
				t.Parallel()
				var diags diag.Diagnostics
				d.validate(context.Background(), objectWith(t, sideTypes, tc.set), &diags)
				expectErrors(t, diags, tc.wantErrors, tc.summary)
			})
		}
	}
}

// --- data controls ------------------------------------------------------------------

func TestValidateMaliciousFileProtectionDisabledSettings(t *testing.T) {
	t.Parallel()
	controlTypes := dataControlTypesFor(t, "malicious_file_protection")

	t.Run("disable alone is accepted", func(t *testing.T) {
		t.Parallel()
		var diags diag.Diagnostics
		validateMaliciousFileProtection(context.Background(), dataControlsWith(t, "malicious_file_protection", map[string]attr.Value{
			"action": types.StringValue("disable"),
		}), &diags)
		expectErrors(t, diags, 0, "")
	})
	for _, field := range []string{"detection_action", "provider", "scan_configuration_id", "custom_dialog_text"} {
		t.Run("disable with "+field+" is rejected", func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateMaliciousFileProtection(context.Background(), dataControlsWith(t, "malicious_file_protection", map[string]attr.Value{
				"action": types.StringValue("disable"), field: someValue(t, controlTypes[field]),
			}), &diags)
			expectErrors(t, diags, 1, "Unused control setting")
		})
	}
}

func TestValidateScreenshotPrompt(t *testing.T) {
	t.Parallel()
	promptTypes := attrTypesOf(t, dataControlTypesFor(t, "screenshot"), "user_prompt")
	prompt := func(mode string) attr.Value {
		return objectWith(t, promptTypes, map[string]attr.Value{
			"mode": types.StringValue(mode), "duration_minutes": types.StringValue("60"),
		})
	}

	cases := map[string]copyCase{
		"prompt under block is rejected": {
			set: map[string]attr.Value{"action": types.StringValue("block"), "user_prompt": prompt("adminApproval")}, wantErrors: 1, summary: "Unused prompt",
		},
		"duration under warnAndAllow is rejected": {
			set: map[string]attr.Value{"action": types.StringValue("allow"), "user_prompt": prompt("warnAndAllow")}, wantErrors: 1, summary: "Unused prompt duration",
		},
		"duration under adminApproval is accepted": {
			set: map[string]attr.Value{"action": types.StringValue("allow"), "user_prompt": prompt("adminApproval")},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateScreenshot(context.Background(), dataControlsWith(t, "screenshot", tc.set), &diags)
			expectErrors(t, diags, tc.wantErrors, tc.summary)
		})
	}
}

func TestValidateDataMaskingRemainingChecks(t *testing.T) {
	t.Parallel()
	controlTypes := dataControlTypesFor(t, "webpage_data_masking")
	promptTypes := attrTypesOf(t, controlTypes, "user_prompt")
	prompt := func(mode string) attr.Value {
		return objectWith(t, promptTypes, map[string]attr.Value{
			"mode": types.StringValue(mode), "duration_minutes": types.StringValue("60"),
		})
	}

	cases := map[string]copyCase{
		"disable alone is accepted": {set: map[string]attr.Value{"action": types.StringValue("disable")}},
		"disable with mask_type is rejected": {
			set:        map[string]attr.Value{"action": types.StringValue("disable"), "mask_type": types.StringValue("maskAll")},
			wantErrors: 1, summary: "Unused control setting",
		},
		"disable with visible_character_count is rejected": {
			set: map[string]attr.Value{
				"action": types.StringValue("disable"), "visible_character_count": someValue(t, controlTypes["visible_character_count"]),
			},
			wantErrors: 1, summary: "Unused control setting",
		},
		"disable with a prompt is rejected twice": {
			set:        map[string]attr.Value{"action": types.StringValue("disable"), "user_prompt": prompt("adminApproval")},
			wantErrors: 2, summary: "Unused prompt",
		},
		"enable with a prompt duration under warnAndAllow is rejected": {
			set:        map[string]attr.Value{"action": types.StringValue("enable"), "user_prompt": prompt("warnAndAllow")},
			wantErrors: 1, summary: "Unused prompt duration",
		},
		"enable with a prompt duration under adminApproval is accepted": {
			set: map[string]attr.Value{"action": types.StringValue("enable"), "user_prompt": prompt("adminApproval")},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateDataMasking(context.Background(), dataControlsWith(t, "webpage_data_masking", tc.set), &diags)
			expectErrors(t, diags, tc.wantErrors, tc.summary)
		})
	}
}

func TestValidateSimpleControlsRemainingChecks(t *testing.T) {
	t.Parallel()
	promptWith := func(control, mode string) attr.Value {
		promptTypes := attrTypesOf(t, dataControlTypesFor(t, control), "user_prompt")
		return objectWith(t, promptTypes, map[string]attr.Value{
			"mode": types.StringValue(mode), "duration_minutes": types.StringValue("60"),
		})
	}
	dialogFor := func(control string) attr.Value {
		return someValue(t, dataControlTypesFor(t, control)["custom_dialog_text"])
	}
	selectorsFor := func() attr.Value {
		return someValue(t, dataControlTypesFor(t, "web_user_interaction")["selectors"])
	}

	cases := map[string]struct {
		control    string
		set        map[string]attr.Value
		wantErrors int
		summary    string
	}{
		"typing_guard disable with a dialog is rejected": {
			control: "typing_guard", set: map[string]attr.Value{"action": types.StringValue("disable"), "custom_dialog_text": dialogFor("typing_guard")},
			wantErrors: 1, summary: "Unused control setting",
		},
		"typing_guard enable with a dialog is accepted": {
			control: "typing_guard", set: map[string]attr.Value{"action": types.StringValue("enable"), "custom_dialog_text": dialogFor("typing_guard")},
		},
		"typing_guard prompt duration under warnAndAllow is rejected": {
			control: "typing_guard", set: map[string]attr.Value{"action": types.StringValue("enable"), "user_prompt": promptWith("typing_guard", "warnAndAllow")},
			wantErrors: 1, summary: "Unused prompt duration",
		},
		"typing_guard prompt duration under adminApproval is accepted": {
			control: "typing_guard", set: map[string]attr.Value{"action": types.StringValue("enable"), "user_prompt": promptWith("typing_guard", "adminApproval")},
		},
		"live_page_scanning disable with a dialog is rejected": {
			control: "live_page_scanning", set: map[string]attr.Value{"action": types.StringValue("disable"), "custom_dialog_text": dialogFor("live_page_scanning")},
			wantErrors: 1, summary: "Unused control setting",
		},
		"live_page_scanning enable with a dialog is accepted": {
			control: "live_page_scanning", set: map[string]attr.Value{"action": types.StringValue("enable"), "custom_dialog_text": dialogFor("live_page_scanning")},
		},
		"print block with a prompt is rejected": {
			control: "print", set: map[string]attr.Value{"action": types.StringValue("block"), "user_prompt": promptWith("print", "adminApproval")},
			wantErrors: 1, summary: "Unused prompt",
		},
		"print allow with a prompt duration under warnAndAllow is rejected": {
			control: "print", set: map[string]attr.Value{"action": types.StringValue("allow"), "user_prompt": promptWith("print", "warnAndAllow")},
			wantErrors: 1, summary: "Unused prompt duration",
		},
		"print allow with a prompt duration under adminApproval is accepted": {
			control: "print", set: map[string]attr.Value{"action": types.StringValue("allow"), "user_prompt": promptWith("print", "adminApproval")},
		},
		"web_user_interaction disable with selectors is rejected": {
			control: "web_user_interaction", set: map[string]attr.Value{"action": types.StringValue("disable"), "selectors": selectorsFor()},
			wantErrors: 1, summary: "Unused selectors",
		},
		"web_user_interaction enable with selectors is accepted": {
			control: "web_user_interaction", set: map[string]attr.Value{"action": types.StringValue("enable"), "selectors": selectorsFor()},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateSimpleControls(context.Background(), dataControlsWith(t, tc.control, tc.set), &diags)
			expectErrors(t, diags, tc.wantErrors, tc.summary)
		})
	}
}
