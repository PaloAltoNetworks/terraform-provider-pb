// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customizationrule

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/core/testkit"
	gen "github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/generated/resource_customization_rule"
)

// The payload is asserted as JSON rather than as a Go struct, because the
// mistakes worth catching are mistakes in the encoding: a framework type left
// in the body marshals as its internal struct, an unconfigured attribute
// emitted as null instead of omitted clears the field server-side, and a json
// tag that does not match the API's camelCase is silently dropped.

// controlsWith builds a controls value carrying only the named controls.
func controlsWith(t *testing.T, set map[string]attr.Value) gen.ControlsValue {
	t.Helper()
	ctx := context.Background()
	attrTypes := gen.ControlsValue{}.AttributeTypes(ctx)

	attrs := make(map[string]attr.Value, len(attrTypes))
	for name, typ := range attrTypes {
		v, err := typ.ValueFromTerraform(ctx, tftypesNull(t, typ))
		if err != nil {
			t.Fatalf("null %s: %s", name, err)
		}
		attrs[name] = v
	}
	for name, v := range set {
		if _, ok := attrTypes[name]; !ok {
			t.Fatalf("%s is not a control", name)
		}
		attrs[name] = v
	}

	out, d := gen.NewControlsValue(attrTypes, attrs)
	if d.HasError() {
		t.Fatalf("building controls: %v", d.Errors())
	}
	return out
}

// control builds one control object of the named control's own shape.
func control(t *testing.T, name string, set map[string]attr.Value) attr.Value {
	t.Helper()
	ctx := context.Background()
	typ, ok := gen.ControlsValue{}.AttributeTypes(ctx)[name]
	if !ok {
		t.Fatalf("%s is not a control", name)
	}
	return object(t, typ, set)
}

// attributesOf reads the attribute types of an object, whether it is a plain
// basetypes.ObjectType or one of the named object types codegen emits.
func attributesOf(t *testing.T, typ attr.Type) map[string]attr.Type {
	t.Helper()
	// The generated object types embed basetypes.ObjectType, so they carry its
	// no-argument AttributeTypes; a bare ObjectType has the same. Match the
	// method, not the concrete type.
	switch o := typ.(type) {
	case interface{ AttributeTypes() map[string]attr.Type }:
		return o.AttributeTypes()
	case interface {
		AttributeTypes(context.Context) map[string]attr.Type
	}:
		return o.AttributeTypes(context.Background())
	}
	t.Fatalf("%T is not an object", typ)
	return nil
}

// object builds a nested object of the given type's own shape. The result
// carries that type, not a bare ObjectValue, so it can sit in a list whose
// element type is one of the generated ones.
func object(t *testing.T, typ attr.Type, set map[string]attr.Value) attr.Value {
	t.Helper()
	ctx := context.Background()
	attrTypes := attributesOf(t, typ)

	attrs := make(map[string]attr.Value, len(attrTypes))
	for n, at := range attrTypes {
		v, err := at.ValueFromTerraform(ctx, tftypesNull(t, at))
		if err != nil {
			t.Fatalf("null %s: %s", n, err)
		}
		attrs[n] = v
	}
	for n, v := range set {
		if _, ok := attrTypes[n]; !ok {
			t.Fatalf("%s is not an attribute here", n)
		}
		attrs[n] = v
	}

	obj := types.ObjectValueMust(attrTypes, attrs)
	typable, ok := typ.(basetypes.ObjectTypable)
	if !ok {
		return obj
	}
	v, d := typable.ValueFromObject(ctx, obj)
	if d.HasError() {
		t.Fatalf("building %T: %v", typ, d.Errors())
	}
	return v
}

// attrTypeOf resolves a dotted path under controls to its attr.Type.
func attrTypeOf(t *testing.T, path ...string) attr.Type {
	t.Helper()
	ctx := context.Background()
	var typ attr.Type = basetypes.ObjectType{AttrTypes: gen.ControlsValue{}.AttributeTypes(ctx)}
	for _, p := range path {
		// Step through a list transparently: "rules.filter" means the filter
		// of a rules element.
		if lt, ok := typ.(basetypes.ListType); ok {
			typ = lt.ElemType
		}
		next, ok := attributesOf(t, typ)[p]
		if !ok {
			t.Fatalf("%s is not an attribute", p)
		}
		typ = next
	}
	return typ
}

func TestBodyFromPlan(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		plan func() gen.CustomizationRuleModel
		want string
	}{
		{
			// Nothing optional configured: everything unset must be absent from
			// the payload, not present and null.
			name: "minimal",
			plan: func() gen.CustomizationRuleModel {
				return gen.CustomizationRuleModel{
					Name:     types.StringValue("example"),
					Mode:     types.StringValue("disabled"),
					Controls: gen.NewControlsValueNull(),
					Scope:    gen.NewScopeValueNull(),
				}
			},
			want: `{"name":"example","mode":"disabled"}`,
		},
		{
			// An unknown is an attribute the practitioner did not configure. It
			// must be omitted, exactly like a null.
			name: "unknown optionals are omitted",
			plan: func() gen.CustomizationRuleModel {
				return gen.CustomizationRuleModel{
					Name:        types.StringValue("example"),
					Mode:        types.StringValue("disabled"),
					Description: types.StringUnknown(),
					Controls:    gen.NewControlsValueUnknown(),
					Scope:       gen.NewScopeValueUnknown(),
				}
			},
			want: `{"name":"example","mode":"disabled"}`,
		},
		{
			name: "description",
			plan: func() gen.CustomizationRuleModel {
				return gen.CustomizationRuleModel{
					Name:        types.StringValue("example"),
					Mode:        types.StringValue("active"),
					Description: types.StringValue("corporate branding"),
					Controls:    gen.NewControlsValueNull(),
					Scope:       gen.NewScopeValueNull(),
				}
			},
			want: `{"name":"example","mode":"active","description":"corporate branding"}`,
		},
		{
			// One control, and only that control: the other 38 are null and
			// must not appear.
			name: "a single control",
			plan: func() gen.CustomizationRuleModel {
				return gen.CustomizationRuleModel{
					Name: types.StringValue("example"),
					Mode: types.StringValue("disabled"),
					Controls: controlsWith(t, map[string]attr.Value{
						"incognito": control(t, "incognito", map[string]attr.Value{
							"action": types.StringValue("block"),
						}),
					}),
					Scope: gen.NewScopeValueNull(),
				}
			},
			want: `{"name":"example","mode":"disabled","controls":{"incognito":{"action":"block"}}}`,
		},
		{
			// Attribute names that differ from the wire's camelCase, which is
			// where a bad json tag shows up.
			name: "camelCase tags",
			plan: func() gen.CustomizationRuleModel {
				return gen.CustomizationRuleModel{
					Name: types.StringValue("example"),
					Mode: types.StringValue("disabled"),
					Controls: controlsWith(t, map[string]attr.Value{
						"page_translation_google_translate": control(t,
							"page_translation_google_translate", map[string]attr.Value{
								"action": types.StringValue("alwaysOfferTranslation"),
							}),
						"prisma_browser_desktop_extender": control(t,
							"prisma_browser_desktop_extender", map[string]attr.Value{
								"action": types.StringValue("enable"),
							}),
					}),
					Scope: gen.NewScopeValueNull(),
				}
			},
			want: `{"name":"example","mode":"disabled","controls":{` +
				`"pageTranslationGoogleTranslate":{"action":"alwaysOfferTranslation"},` +
				`"prismaBrowserDesktopExtender":{"action":"enable"}}}`,
		},
		{
			// A control carrying a list of objects, and one carrying a bool
			// that must survive as false rather than being dropped.
			name: "a list of objects, and a false boolean",
			plan: func() gen.CustomizationRuleModel {
				extType := attrTypeOf(t, "extension_force_install", "extensions")
				listType, ok := extType.(basetypes.ListType)
				if !ok {
					t.Fatalf("extensions is %T, not a list", extType)
				}
				return gen.CustomizationRuleModel{
					Name: types.StringValue("example"),
					Mode: types.StringValue("disabled"),
					Controls: controlsWith(t, map[string]attr.Value{
						"extension_force_install": control(t, "extension_force_install",
							map[string]attr.Value{
								"extensions": types.ListValueMust(listType.ElemType, []attr.Value{
									object(t, listType.ElemType, map[string]attr.Value{
										"id":                   types.StringValue("abcdefghijklmnopabcdefghijklmnop"),
										"source":               types.StringValue("chromeWebstore"),
										"pinned":               types.BoolValue(false),
										"install_in_incognito": types.BoolValue(true),
									}),
								}),
							}),
					}),
					Scope: gen.NewScopeValueNull(),
				}
			},
			want: `{"name":"example","mode":"disabled","controls":{"extensionForceInstall":{"extensions":[` +
				`{"id":"abcdefghijklmnopabcdefghijklmnop","installInIncognito":true,"pinned":false,` +
				`"source":"chromeWebstore"}]}}}`,
		},
		{
			// jsonencode(true) is the text `true` in the plan and must go out as
			// the boolean, not the string "true", which the API rejects.
			name: "enterprise policy values are raw JSON",
			plan: func() gen.CustomizationRuleModel {
				polType := attrTypeOf(t, "enterprise_browser_policies", "policies")
				listType, ok := polType.(basetypes.ListType)
				if !ok {
					t.Fatalf("policies is %T, not a list", polType)
				}
				return gen.CustomizationRuleModel{
					Name: types.StringValue("example"),
					Mode: types.StringValue("disabled"),
					Controls: controlsWith(t, map[string]attr.Value{
						"enterprise_browser_policies": control(t, "enterprise_browser_policies",
							map[string]attr.Value{
								"mode": types.StringValue("enabled"),
								"policies": types.ListValueMust(listType.ElemType, []attr.Value{
									object(t, listType.ElemType, map[string]attr.Value{
										"policy": types.StringValue("HighEfficiencyModeEnabled"),
										"value":  types.StringValue(`true`),
									}),
									object(t, listType.ElemType, map[string]attr.Value{
										"policy": types.StringValue("URLBlocklist"),
										"value":  types.StringValue(`["a.example.com"]`),
									}),
								}),
							}),
					}),
					Scope: gen.NewScopeValueNull(),
				}
			},
			want: `{"name":"example","mode":"disabled","controls":{"enterpriseBrowserPolicies":{` +
				`"mode":"enabled","policies":[{"policy":"HighEfficiencyModeEnabled","value":true},` +
				`{"policy":"URLBlocklist","value":["a.example.com"]}]}}}`,
		},
		{
			// Three levels of nesting, where a wrong tag on an inner object is
			// easiest to miss. "import" is a Go keyword, so the field is Import
			// and only the tag carries the wire name.
			name: "nested objects",
			plan: func() gen.CustomizationRuleModel {
				stepsType := attrTypeOf(t, "onboarding_wizard", "steps")
				welcomeType := attrTypeOf(t, "onboarding_wizard", "steps", "welcome")
				importType := attrTypeOf(t, "onboarding_wizard", "steps", "import")
				return gen.CustomizationRuleModel{
					Name: types.StringValue("example"),
					Mode: types.StringValue("disabled"),
					Controls: controlsWith(t, map[string]attr.Value{
						"onboarding_wizard": control(t, "onboarding_wizard", map[string]attr.Value{
							"enabled": types.BoolValue(true),
							"steps": object(t, stepsType, map[string]attr.Value{
								"welcome": object(t, welcomeType, map[string]attr.Value{
									"enabled": types.BoolValue(true),
									"title":   types.StringValue("Welcome"),
								}),
								"import": object(t, importType, map[string]attr.Value{
									"enabled": types.BoolValue(false),
								}),
							}),
						}),
					}),
					Scope: gen.NewScopeValueNull(),
				}
			},
			want: `{"name":"example","mode":"disabled","controls":{"onboardingWizard":{"enabled":true,` +
				`"steps":{"import":{"enabled":false},"welcome":{"enabled":true,"title":"Welcome"}}}}}`,
		},
		{
			// The controls and the setting added with the November 2026 spec.
			name: "eula, network error popover, web app force list, admin message push",
			plan: func() gen.CustomizationRuleModel {
				appsType, ok := attrTypeOf(t, "web_app_force_list", "web_apps").(basetypes.ListType)
				if !ok {
					t.Fatal("web_apps is not a list")
				}
				iconType := attrTypeOf(t, "web_app_force_list", "web_apps", "web_app_icon")
				messagesType, ok := attrTypeOf(t, "admin_messages", "messages").(basetypes.ListType)
				if !ok {
					t.Fatal("messages is not a list")
				}
				return gen.CustomizationRuleModel{
					Name: types.StringValue("example"),
					Mode: types.StringValue("disabled"),
					Controls: controlsWith(t, map[string]attr.Value{
						"eula": control(t, "eula", map[string]attr.Value{
							"enabled":    types.BoolValue(true),
							"title":      types.StringValue("Terms"),
							"content_id": types.StringValue("0b6f4c1e-2a3d-4e5f-8a9b-0c1d2e3f4a5b.html"),
						}),
						"network_error_popover": control(t, "network_error_popover", map[string]attr.Value{
							"action": types.StringValue("enable"),
						}),
						"web_app_force_list": control(t, "web_app_force_list", map[string]attr.Value{
							"web_apps": types.ListValueMust(appsType.ElemType, []attr.Value{
								object(t, appsType.ElemType, map[string]attr.Value{
									"url":                     types.StringValue("https://app.example.com"),
									"launch_container":        types.StringValue("window"),
									"create_desktop_shortcut": types.BoolValue(true),
									"web_app_icon": object(t, iconType, map[string]attr.Value{
										"web_app_icon_id": types.StringValue("icon-1"),
									}),
								}),
							}),
						}),
						"admin_messages": control(t, "admin_messages", map[string]attr.Value{
							"mode": types.StringValue("enabled"),
							"messages": types.ListValueMust(messagesType.ElemType, []attr.Value{
								object(t, messagesType.ElemType, map[string]attr.Value{
									"title":        types.StringValue("Hi"),
									"description":  types.StringValue("Hello"),
									"push_message": types.BoolValue(true),
								}),
							}),
						}),
					}),
					Scope: gen.NewScopeValueNull(),
				}
			},
			want: `{"name":"example","mode":"disabled","controls":{` +
				`"adminMessages":{"mode":"enabled","messages":[{"title":"Hi","description":"Hello","pushMessage":true}]},` +
				`"eula":{"enabled":true,"title":"Terms","contentId":"0b6f4c1e-2a3d-4e5f-8a9b-0c1d2e3f4a5b.html"},` +
				`"networkErrorPopover":{"action":"enable"},` +
				`"webAppForceList":{"webApps":[{"url":"https://app.example.com","launchContainer":"window",` +
				`"createDesktopShortcut":true,"webAppIcon":{"webAppIconId":"icon-1"}}]}}}`,
		},
		{
			// An empty list is how the API says no app is force-installed, so it must be sent.
			name: "web app force list with no apps",
			plan: func() gen.CustomizationRuleModel {
				appsType, ok := attrTypeOf(t, "web_app_force_list", "web_apps").(basetypes.ListType)
				if !ok {
					t.Fatal("web_apps is not a list")
				}
				return gen.CustomizationRuleModel{
					Name: types.StringValue("example"),
					Mode: types.StringValue("disabled"),
					Controls: controlsWith(t, map[string]attr.Value{
						"web_app_force_list": control(t, "web_app_force_list", map[string]attr.Value{
							"web_apps": types.ListValueMust(appsType.ElemType, []attr.Value{}),
						}),
					}),
					Scope: gen.NewScopeValueNull(),
				}
			},
			want: `{"name":"example","mode":"disabled","controls":{"webAppForceList":{"webApps":[]}}}`,
		},
		{
			// Scope has no tfsdk tags on its shared types, so it is the one
			// subtree BodyFromPlan converts by hand.
			name: "scope",
			plan: func() gen.CustomizationRuleModel {
				ctx := context.Background()
				scopeTypes := gen.ScopeValue{}.AttributeTypes(ctx)
				usersType, ok := scopeTypes["users"].(basetypes.ObjectType)
				if !ok {
					t.Fatalf("users is %T, not an object", scopeTypes["users"])
				}
				attrs := map[string]attr.Value{}
				for n, at := range scopeTypes {
					v, err := at.ValueFromTerraform(ctx, tftypesNull(t, at))
					if err != nil {
						t.Fatalf("null %s: %s", n, err)
					}
					attrs[n] = v
				}
				attrs["users"] = types.ObjectValueMust(usersType.AttrTypes, map[string]attr.Value{
					"is_any":      types.BoolValue(true),
					"users":       types.SetNull(types.StringType),
					"user_groups": types.SetNull(types.StringType),
				})
				scope, d := gen.NewScopeValue(scopeTypes, attrs)
				if d.HasError() {
					t.Fatalf("building scope: %v", d.Errors())
				}
				return gen.CustomizationRuleModel{
					Name:     types.StringValue("example"),
					Mode:     types.StringValue("disabled"),
					Controls: gen.NewControlsValueNull(),
					Scope:    scope,
				}
			},
			want: `{"name":"example","mode":"disabled","scope":{"users":{"isAny":true}}}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var diags diag.Diagnostics
			body := BodyFromPlan(context.Background(), tc.plan(), &diags)
			if diags.HasError() {
				t.Fatalf("unexpected diagnostics: %v", diags)
			}
			testkit.AssertBodyJSON(t, body, tc.want)
		})
	}
}

// tftypesNull is the typed null for any attr.Type, including the custom types
// codegen emits.
func tftypesNull(t *testing.T, typ attr.Type) tftypes.Value {
	t.Helper()
	return tftypes.NewValue(typ.TerraformType(context.Background()), nil)
}

// tftypesUnknown is the typed unknown for any attr.Type.
func tftypesUnknown(t *testing.T, typ attr.Type) tftypes.Value {
	t.Helper()
	return tftypes.NewValue(typ.TerraformType(context.Background()), tftypes.UnknownValue)
}
