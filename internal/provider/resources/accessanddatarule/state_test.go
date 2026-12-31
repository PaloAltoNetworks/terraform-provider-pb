// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	gen "github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/generated/resource_access_and_data_rule"
	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/shared"
)

// ptr takes the address of a literal, which Go has no syntax for. The wire
// types use pointers for every optional field.
func ptr[T any](v T) *T { return &v }

// A real GET from the staging tenant, as a Response literal.
//
// action = allow, so the API rejects and omits customDialogText,
// enforceRedirect, enforceRedirectDialogText and userPrompt; log_level off, so
// tracking carries only those two fields. One fixture, both the populated and
// the null paths.
func exampleResponse() Response {
	return Response{
		Id:          "0RL01M43NC2EJENMY9H1RT7ZKEPQ2",
		Name:        "tf-dev-access-state-test",
		Mode:        "active",
		Priority:    1,
		Description: ptr("Hand-created to exercise StateFromAPI access mapping"),
		Scope: shared.ScopeAPI{
			// Empty, non-nil: the API sends [], and core.StringList maps nil to a
			// null list and [] to an empty one.
			Users:        shared.UsersAPI{IsAny: true, Users: shared.EntityRefs{}, UserGroups: shared.EntityRefs{}},
			DeviceGroups: shared.DeviceGroupsAPI{IsAny: true, DeviceGroups: shared.EntityRefs{}},
			PublicIps:    shared.PublicIpsAPI{IsAny: true, PublicIps: shared.EntityRefs{}},
			PrivateIps:   shared.PrivateIpsAPI{IsAny: true, PrivateIps: shared.EntityRefs{}},
			Locations:    shared.LocationsAPI{IsAny: true, Locations: shared.EntityRefs{}},
		},
		Applications: &ApplicationsAPI{
			Saas:              &SaasAPI{AccessMode: "any"},
			Private:           &PrivateAPI{AccessMode: "none"},
			NonWeb:            &NonWebAPI{AccessMode: "none"},
			LocalDesktop:      &LocalDesktopAPI{AccessMode: "none"},
			ApplicationGroups: &ApplicationGroupsAPI{AccessMode: "none"},
		},
		Access: &Access{
			Action:                        "allow",
			MfaRequired:                   ptr(true),
			AuthenticationDurationMinutes: ptr("60"),
			AddressBarLabel:               ptr("custom"),
			OpenInPrismaBrowser: &OpenInPrismaBrowser{
				RedirectToPrismaBrowser:     ptr(true),
				AutoRedirectToPrismaBrowser: ptr(false),
				CustomDialogText: &AccessDialogText{
					Title:       "Open in Prisma Browser",
					Description: ptr("This site must be opened in Prisma Browser."),
					ExternalLink: &AccessDialogTextExternalLink{
						Label: "Learn more",
						URL:   "https://example.com/help",
					},
				},
			},
			CustomLabel:  &CustomLabel{Name: ptr("TF Test"), Color: "#0094FF", Icon: "Policy"},
			WebpageFrame: &WebpageFrame{Color: "#F01370", Text: ptr("Regulated environment")},
		},
		Tracking: &Tracking{LogLevel: "off", SessionRecording: ptr(false)},
	}
}

// TestStateFromAPIGeneralResponse covers the response -> state direction.
func TestStateFromAPIGeneralResponse(t *testing.T) {
	t.Parallel()

	var diags diag.Diagnostics
	state := StateFromAPI(context.Background(), exampleResponse(), gen.AccessAndDataRuleModel{}, &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}

	if state.Id.ValueString() != "0RL01M43NC2EJENMY9H1RT7ZKEPQ2" {
		t.Errorf("id = %q, want 00000000000", state.Id.ValueString())
	}

	if state.Description.ValueString() != "Hand-created to exercise StateFromAPI access mapping" {
		t.Errorf("Description = %q, want 00000000000", state.Description.ValueString())
	}

	testAccess(t, state.Access)
	testApplications(t, state.Applications)
	testTracking(t, state.Tracking)
}

// The API returns a different set of tracking fields per log level, and the
// set is not additive: `enhanced` drops should_log_query_params, which `on`
// returns. Each test below uses the shape staging actually returned.

func TestStateFromAPITrackingOff(t *testing.T) {
	t.Parallel()

	// The API rejects session recording at this level.
	response := &Tracking{LogLevel: "off", SessionRecording: ptr(false)}

	var diags diag.Diagnostics
	tracking := trackingState(context.Background(), response, &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}

	testTracking(t, tracking)

	if tracking.LogLevel.ValueString() != "off" {
		t.Errorf("tracking.log_level = %q, want off", tracking.LogLevel.ValueString())
	}

	// Equal, not ValueBool: a null would also read as false.
	if !tracking.SessionRecording.Equal(types.BoolValue(false)) {
		t.Errorf("tracking.session_recording = %v, want false", tracking.SessionRecording)
	}

	if !tracking.ShouldLogQueryParams.IsNull() {
		t.Errorf("tracking.should_log_query_params = %v, want null", tracking.ShouldLogQueryParams)
	}

	if !tracking.EvidenceType.IsNull() {
		t.Errorf("tracking.evidence_type = %v, want null", tracking.EvidenceType)
	}
}

func TestStateFromAPITrackingAnonymized(t *testing.T) {
	t.Parallel()

	response := &Tracking{LogLevel: "anonymized", SessionRecording: ptr(true)}

	var diags diag.Diagnostics
	tracking := trackingState(context.Background(), response, &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}

	testTracking(t, tracking)

	if tracking.LogLevel.ValueString() != "anonymized" {
		t.Errorf("tracking.log_level = %q, want anonymized", tracking.LogLevel.ValueString())
	}

	if !tracking.SessionRecording.Equal(types.BoolValue(true)) {
		t.Errorf("tracking.session_recording = %v, want true", tracking.SessionRecording)
	}

	if !tracking.ShouldLogQueryParams.IsNull() {
		t.Errorf("tracking.should_log_query_params = %v, want null", tracking.ShouldLogQueryParams)
	}

	if !tracking.EvidenceType.IsNull() {
		t.Errorf("tracking.evidence_type = %v, want null", tracking.EvidenceType)
	}
}

func TestStateFromAPITrackingOn(t *testing.T) {
	t.Parallel()

	// should_log_query_params is accepted at this level only.
	response := &Tracking{LogLevel: "on", SessionRecording: ptr(true), ShouldLogQueryParams: ptr(true)}

	var diags diag.Diagnostics
	tracking := trackingState(context.Background(), response, &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}

	testTracking(t, tracking)

	if tracking.LogLevel.ValueString() != "on" {
		t.Errorf("tracking.log_level = %q, want on", tracking.LogLevel.ValueString())
	}

	if !tracking.ShouldLogQueryParams.Equal(types.BoolValue(true)) {
		t.Errorf("tracking.should_log_query_params = %v, want true", tracking.ShouldLogQueryParams)
	}

	if !tracking.EvidenceType.IsNull() {
		t.Errorf("tracking.evidence_type = %v, want null", tracking.EvidenceType)
	}
}

func TestStateFromAPITrackingEnhanced(t *testing.T) {
	t.Parallel()

	// evidence_type is server-assigned; the create sent no such field.
	response := &Tracking{LogLevel: "enhanced", SessionRecording: ptr(true), EvidenceType: ptr("eventRecording")}

	var diags diag.Diagnostics
	tracking := trackingState(context.Background(), response, &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}

	testTracking(t, tracking)

	if tracking.LogLevel.ValueString() != "enhanced" {
		t.Errorf("tracking.log_level = %q, want enhanced", tracking.LogLevel.ValueString())
	}

	if tracking.EvidenceType.ValueString() != "eventRecording" {
		t.Errorf("tracking.evidence_type = %q, want eventRecording", tracking.EvidenceType.ValueString())
	}

	// Not additive: `on` returns this field, `enhanced` does not.
	if !tracking.ShouldLogQueryParams.IsNull() {
		t.Errorf("tracking.should_log_query_params = %v, want null", tracking.ShouldLogQueryParams)
	}
}

// testTracking asserts what holds at every log level: the subtree is present,
// and the three attributes the API never returns for these rules are null
// rather than false. The GET varies its tracking fields by logLevel and omits
// ones it holds values for.
// The data source shares the conversions with the resource but not the types,
// so a field added to one and forgotten in the other shows up here.
func TestDataSourceStateFromAPI(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	var diags diag.Diagnostics
	state := DataSourceStateFromAPI(ctx, exampleResponse(), &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}

	for _, c := range []struct {
		name string
		got  string
		want string
	}{
		{"id", state.Id.ValueString(), "0RL01M43NC2EJENMY9H1RT7ZKEPQ2"},
		{"name", state.Name.ValueString(), "tf-dev-access-state-test"},
		{"mode", state.Mode.ValueString(), "active"},
		{"description", state.Description.ValueString(), "Hand-created to exercise StateFromAPI access mapping"},
		{"authentication_state", state.AuthenticationState.ValueString(), "authenticated"},
		{"access.action", state.Access.Action.ValueString(), "allow"},
		{"tracking.log_level", state.Tracking.LogLevel.ValueString(), "off"},
	} {
		if c.got != c.want {
			t.Errorf("%s = %q, want %q", c.name, c.got, c.want)
		}
	}

	// Every subtree must be present, not just the scalars.
	for name, v := range map[string]interface{ IsNull() bool }{
		"access":       state.Access,
		"applications": state.Applications,
		"scope":        state.Scope,
		"tracking":     state.Tracking,
	} {
		if v.IsNull() {
			t.Errorf("%s is null, want the object the API returned", name)
		}
	}

	// The response carries neither, and the data source has no plan to fold.
	if !state.DataControls.IsNull() {
		t.Errorf("data_controls = %v, want null", state.DataControls)
	}

	if !state.LoginControls.IsNull() {
		t.Errorf("login_controls = %v, want null", state.LoginControls)
	}

	if state.Scope.Users.IsNull() {
		t.Error("scope.users is null, want the dimension the API returned")
	}
}

// dlp.profile_id is folded out of the read-only dlp.profile for the data source
// too, since both go through the same wire types.
func TestDataSourceStateFromAPIDlpProfile(t *testing.T) {
	t.Parallel()

	api := exampleResponse()
	if err := json.Unmarshal([]byte(`{"profile": {"id": "11995009", "name": "Healthcare"}, "detectionConfidence": "relaxed"}`), &api.Dlp); err != nil {
		t.Fatalf("decoding: %v", err)
	}

	var diags diag.Diagnostics
	state := DataSourceStateFromAPI(context.Background(), api, &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}

	if state.Dlp.ProfileId.ValueString() != "11995009" {
		t.Errorf("dlp.profile_id = %v, want 11995009", state.Dlp.ProfileId)
	}
	if state.Dlp.DetectionConfidence.ValueString() != "relaxed" {
		t.Errorf("dlp.detection_confidence = %v, want relaxed", state.Dlp.DetectionConfidence)
	}
}

func TestStateFromAPIDlp(t *testing.T) {
	t.Parallel()

	api := exampleResponse()
	api.Dlp = &Dlp{ProfileId: ptr("11995009"), DetectionConfidence: ptr("strict")}

	var diags diag.Diagnostics
	state := StateFromAPI(context.Background(), api, gen.AccessAndDataRuleModel{}, &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}

	if state.Dlp.ProfileId.ValueString() != "11995009" {
		t.Errorf("dlp.profile_id = %v, want 11995009", state.Dlp.ProfileId)
	}
	if state.Dlp.DetectionConfidence.ValueString() != "strict" {
		t.Errorf("dlp.detection_confidence = %v, want strict", state.Dlp.DetectionConfidence)
	}

	api.Dlp = nil
	state = StateFromAPI(context.Background(), api, gen.AccessAndDataRuleModel{}, &diags)
	if !state.Dlp.IsNull() {
		t.Errorf("dlp = %v, want null when the response has none", state.Dlp)
	}
}

func testTracking(t *testing.T, tracking gen.TrackingValue) {
	t.Helper()

	if tracking.IsNull() {
		t.Fatalf("tracking is null, want the object the API returned")
	}

	if !tracking.DataSnippet.IsNull() {
		t.Errorf("tracking.data_snippet = %v, want null", tracking.DataSnippet)
	}

	if !tracking.EvidenceStorage.IsNull() {
		t.Errorf("tracking.evidence_storage = %v, want null", tracking.EvidenceStorage)
	}

	if !tracking.ShouldLogGenAiPrompt.IsNull() {
		t.Errorf("tracking.should_log_gen_ai_prompt = %v, want null", tracking.ShouldLogGenAiPrompt)
	}
}

func TestStateFromAPIAccessBlock(t *testing.T) {
	t.Parallel()

	// custom_dialog_text is only valid at action = block. mfa_required comes
	// back false although the create never sent it.
	response := &Access{
		Action:      "block",
		MfaRequired: ptr(false),
		CustomDialogText: &AccessDialogText{
			Title:        "Blocked",
			Description:  ptr("Not allowed here."),
			ExternalLink: &AccessDialogTextExternalLink{Label: "Policy", URL: "https://example.com/policy"},
		},
	}

	var diags diag.Diagnostics
	access := accessState(context.Background(), response, &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}

	if access.Action.ValueString() != "block" {
		t.Errorf("access.action = %q, want block", access.Action.ValueString())
	}

	if !access.MfaRequired.Equal(types.BoolValue(false)) {
		t.Errorf("access.mfa_required = %v, want false", access.MfaRequired)
	}

	if access.CustomDialogText.IsNull() {
		t.Fatalf("access.custom_dialog_text is null, want the object the API returned")
	}
	dialog := access.CustomDialogText.Attributes()

	if !dialog["title"].Equal(types.StringValue("Blocked")) {
		t.Errorf("access.custom_dialog_text.title = %v, want Blocked", dialog["title"])
	}

	if !dialog["description"].Equal(types.StringValue("Not allowed here.")) {
		t.Errorf("access.custom_dialog_text.description = %v, want Not allowed here.", dialog["description"])
	}

	link, _ := dialog["external_link"].(types.Object)
	if link.IsNull() {
		t.Fatalf("access.custom_dialog_text.external_link is null, want the object the API returned")
	}

	if !link.Attributes()["label"].Equal(types.StringValue("Policy")) {
		t.Errorf("access.custom_dialog_text.external_link.label = %v, want Policy", link.Attributes()["label"])
	}

	if !link.Attributes()["url"].Equal(types.StringValue("https://example.com/policy")) {
		t.Errorf("access.custom_dialog_text.external_link.url = %v, want https://example.com/policy",
			link.Attributes()["url"])
	}

	// One action, one dialog: the rest stay null.
	if !access.EnforceRedirect.IsNull() {
		t.Errorf("access.enforce_redirect = %v, want null", access.EnforceRedirect)
	}

	if !access.EnforceRedirectDialogText.IsNull() {
		t.Errorf("access.enforce_redirect_dialog_text = %v, want null", access.EnforceRedirectDialogText)
	}

	if !access.UserPrompt.IsNull() {
		t.Errorf("access.user_prompt = %v, want null", access.UserPrompt)
	}
}

func TestStateFromAPIAccessRedirect(t *testing.T) {
	t.Parallel()

	// enforce_redirect is required at action = redirect and rejected elsewhere.
	response := &Access{
		Action:          "redirect",
		MfaRequired:     ptr(false),
		EnforceRedirect: &EnforceRedirect{URL: "https://example.com/go", AutoRedirect: ptr(true)},
		EnforceRedirectDialogText: &AccessDialogText{
			Title:        "Blocked",
			Description:  ptr("Not allowed here."),
			ExternalLink: &AccessDialogTextExternalLink{Label: "Policy", URL: "https://example.com/policy"},
		},
	}

	var diags diag.Diagnostics
	access := accessState(context.Background(), response, &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}

	if access.Action.ValueString() != "redirect" {
		t.Errorf("access.action = %q, want redirect", access.Action.ValueString())
	}

	if access.EnforceRedirect.IsNull() {
		t.Fatalf("access.enforce_redirect is null, want the object the API returned")
	}
	redirect := access.EnforceRedirect.Attributes()

	if !redirect["url"].Equal(types.StringValue("https://example.com/go")) {
		t.Errorf("access.enforce_redirect.url = %v, want https://example.com/go", redirect["url"])
	}

	if !redirect["auto_redirect"].Equal(types.BoolValue(true)) {
		t.Errorf("access.enforce_redirect.auto_redirect = %v, want true", redirect["auto_redirect"])
	}

	if access.EnforceRedirectDialogText.IsNull() {
		t.Fatalf("access.enforce_redirect_dialog_text is null, want the object the API returned")
	}

	if !access.EnforceRedirectDialogText.Attributes()["title"].Equal(types.StringValue("Blocked")) {
		t.Errorf("access.enforce_redirect_dialog_text.title = %v, want Blocked",
			access.EnforceRedirectDialogText.Attributes()["title"])
	}

	// The block page's dialog is a different attribute and stays null.
	if !access.CustomDialogText.IsNull() {
		t.Errorf("access.custom_dialog_text = %v, want null", access.CustomDialogText)
	}
}

func TestStateFromAPIAccessPrompt(t *testing.T) {
	t.Parallel()

	// user_prompt is only valid at action = prompt.
	response := &Access{
		Action:      "prompt",
		MfaRequired: ptr(false),
		UserPrompt:  &AccessUserPrompt{Mode: "warnAndAllow", DurationMinutes: ptr("240")},
	}

	var diags diag.Diagnostics
	access := accessState(context.Background(), response, &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}

	if access.Action.ValueString() != "prompt" {
		t.Errorf("access.action = %q, want prompt", access.Action.ValueString())
	}

	if access.UserPrompt.IsNull() {
		t.Fatalf("access.user_prompt is null, want the object the API returned")
	}
	prompt := access.UserPrompt.Attributes()

	if !prompt["mode"].Equal(types.StringValue("warnAndAllow")) {
		t.Errorf("access.user_prompt.mode = %v, want warnAndAllow", prompt["mode"])
	}

	if !prompt["duration_minutes"].Equal(types.StringValue("240")) {
		t.Errorf("access.user_prompt.duration_minutes = %v, want 240", prompt["duration_minutes"])
	}

	if !access.CustomDialogText.IsNull() {
		t.Errorf("access.custom_dialog_text = %v, want null", access.CustomDialogText)
	}

	if !access.EnforceRedirect.IsNull() {
		t.Errorf("access.enforce_redirect = %v, want null", access.EnforceRedirect)
	}
}

func TestStateFromAPIAccessAbsent(t *testing.T) {
	t.Parallel()

	var diags diag.Diagnostics
	access := accessState(context.Background(), nil, &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}

	if !access.IsNull() {
		t.Errorf("access = %v, want null when the response omits it", access)
	}
}

func TestStateFromAPIApplicationsSpecific(t *testing.T) {
	t.Parallel()

	response := &ApplicationsAPI{
		Saas: &SaasAPI{AccessMode: "specific", Specific: &SaasSpecificAPI{
			ApplicationIds:     shared.EntityRefs{"0AP01", "0AP02"},
			Urls:               []string{"*://example.com/*", "https://b.test/*"},
			WebClassifications: []string{"news"},
		}},
		Private: &PrivateAPI{AccessMode: "specific", Specific: &PrivateSpecificAPI{
			ApplicationIds: shared.EntityRefs{"0AP03"},
		}},
		NonWeb:       &NonWebAPI{AccessMode: "any", AllowManualConnection: ptr(true)},
		LocalDesktop: &LocalDesktopAPI{AccessMode: "none"},
		ApplicationGroups: &ApplicationGroupsAPI{AccessMode: "specific", Specific: &ApplicationGroupsSpecificAPI{
			ApplicationGroupIds: shared.EntityRefs{"0AG01"},
		}},
	}

	var diags diag.Diagnostics
	applications := applicationsState(context.Background(), response, &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}

	saas := applications.Saas.Attributes()
	if saas["specific"].IsNull() {
		t.Fatalf("applications.saas.specific is null, want the object the API returned")
	}
	saasSpecific, _ := saas["specific"].(types.Object)
	specific := saasSpecific.Attributes()

	// A plain list of strings, not objects: scripts/transforms/flatten_saas_urls.py
	// drops strict_mode, which the read never returns anyway.
	wantUrls := types.ListValueMust(types.StringType, []attr.Value{
		types.StringValue("*://example.com/*"),
		types.StringValue("https://b.test/*"),
	})
	if !specific["urls"].Equal(wantUrls) {
		t.Errorf("applications.saas.specific.urls = %v, want %v", specific["urls"], wantUrls)
	}

	// shared.EntityRefs is a []string, and the schema makes id collections
	// sets, so the ids arrive as a set of strings.
	wantIds := types.SetValueMust(types.StringType, []attr.Value{
		types.StringValue("0AP01"),
		types.StringValue("0AP02"),
	})
	if !specific["application_ids"].Equal(wantIds) {
		t.Errorf("applications.saas.specific.application_ids = %v, want %v", specific["application_ids"], wantIds)
	}

	wantClassifications := types.SetValueMust(types.StringType, []attr.Value{types.StringValue("news")})
	if !specific["web_classifications"].Equal(wantClassifications) {
		t.Errorf("applications.saas.specific.web_classifications = %v, want %v",
			specific["web_classifications"], wantClassifications)
	}

	nonWeb := applications.NonWeb.Attributes()
	if !nonWeb["allow_manual_connection"].Equal(types.BoolValue(true)) {
		t.Errorf("applications.non_web.allow_manual_connection = %v, want true", nonWeb["allow_manual_connection"])
	}

	// access_mode any, so there is no selection to report.
	if !nonWeb["specific"].IsNull() {
		t.Errorf("applications.non_web.specific = %v, want null", nonWeb["specific"])
	}

	groups, _ := applications.ApplicationGroups.Attributes()["specific"].(types.Object)
	if groups.IsNull() {
		t.Fatalf("applications.application_groups.specific is null, want the object the API returned")
	}

	wantGroupIds := types.SetValueMust(types.StringType, []attr.Value{types.StringValue("0AG01")})
	if !groups.Attributes()["application_group_ids"].Equal(wantGroupIds) {
		t.Errorf("applications.application_groups.specific.application_group_ids = %v, want %v",
			groups.Attributes()["application_group_ids"], wantGroupIds)
	}
}

func TestStateFromAPIApplicationsTenantConditions(t *testing.T) {
	t.Parallel()

	response := &ApplicationsAPI{
		Saas: &SaasAPI{AccessMode: "any"},
		TenantConditions: &TenantConditionsAPI{
			Google: &GoogleTenantConditionAPI{Domains: []string{"corp.example"}},
			AWS:    &AwsTenantConditionAPI{AccountIds: []string{"1234"}, Regions: []string{"us-east-1"}},
		},
	}

	var diags diag.Diagnostics
	applications := applicationsState(context.Background(), response, &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}

	if applications.TenantConditions.IsNull() {
		t.Fatalf("applications.tenant_conditions is null, want the object the API returned")
	}
	conditions := applications.TenantConditions.Attributes()

	google, _ := conditions["google"].(types.Object)
	if google.IsNull() {
		t.Fatalf("applications.tenant_conditions.google is null, want the object the API returned")
	}

	wantDomains := types.ListValueMust(types.StringType, []attr.Value{types.StringValue("corp.example")})
	if !google.Attributes()["domains"].Equal(wantDomains) {
		t.Errorf("applications.tenant_conditions.google.domains = %v, want %v",
			google.Attributes()["domains"], wantDomains)
	}

	aws, _ := conditions["aws"].(types.Object)
	wantRegions := types.ListValueMust(types.StringType, []attr.Value{types.StringValue("us-east-1")})
	if !aws.Attributes()["regions"].Equal(wantRegions) {
		t.Errorf("applications.tenant_conditions.aws.regions = %v, want %v",
			aws.Attributes()["regions"], wantRegions)
	}

	// The six providers the response omits must be null, not empty objects.
	for _, name := range []string{"claudeai", "github", "google_cloud_console", "microsoft365", "openai", "slack"} {
		if !conditions[name].IsNull() {
			t.Errorf("applications.tenant_conditions.%s = %v, want null", name, conditions[name])
		}
	}
}

func TestStateFromAPIApplicationsAbsent(t *testing.T) {
	t.Parallel()

	var diags diag.Diagnostics
	applications := applicationsState(context.Background(), nil, &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}

	if !applications.IsNull() {
		t.Errorf("applications = %v, want null when the response omits it", applications)
	}
}

func TestStateFromAPIDataControls(t *testing.T) {
	t.Parallel()

	dialog := &CustomDialogText{Title: "Not permitted", Description: ptr("Blocked by policy."),
		ExternalLink: &CustomDialogTextExternalLink{Label: "Policy", URL: "https://example.com/policy"}}

	response := &DataControls{
		Camera:                   &AllowBlockControl{Action: "block"},
		Microphone:               &AllowBlockControl{Action: "allow"},
		DeveloperToolsOnWebPages: &AllowBlockControl{Action: "block"},
		// allow_browser_snipping_tool is only accepted at allowSpecific.
		Screenshot: &ScreenshotControl{Action: "allowSpecific",
			AllowBrowserSnippingTool: ptr(true), AllowSpecificScreenShareApps: ptr(false)},
		WebUserInteraction: &WebUserInteractionControl{Action: "enable",
			Selectors: []WebUserInteractionControlSelectorsItem{{Name: "hide-banner", Selector: ".banner"}}},
		ReadOnlyWebpage: &FormSubmissionControl{Action: "enable", AllowLoginForms: ptr(true), CustomDialogText: dialog},
		WebpageWatermarking: &WatermarkControl{Action: "enable", Settings: &WatermarkControlSettings{
			OpacityPercentage: ptr(int64(40)), RotationDegrees: ptr("45"), DensityLevel: ptr("high"),
			LogoColor: ptr("standard"), ShowCompanyLogo: ptr(true), ShowTextDetails: ptr(true), ShowQrCode: ptr(false)}},
		Clipboard: &ClipboardControl{
			DataIn:  &ClipboardControlOptions{Active: true, Action: ptr("block"), ExcludeOmnibox: ptr(true), CustomDialogText: dialog},
			DataOut: &ClipboardControlOptions{Active: true, Action: ptr("block"), ExcludeOmnibox: ptr(false)},
		},
	}

	var diags diag.Diagnostics
	controls := dataControlsState(context.Background(), response, &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}

	if controls.IsNull() {
		t.Fatalf("data_controls is null, want the object the API returned")
	}

	if !controls.Camera.Attributes()["action"].Equal(types.StringValue("block")) {
		t.Errorf("data_controls.camera.action = %v, want block", controls.Camera.Attributes()["action"])
	}

	screenshot := controls.Screenshot.Attributes()
	if !screenshot["allow_browser_snipping_tool"].Equal(types.BoolValue(true)) {
		t.Errorf("data_controls.screenshot.allow_browser_snipping_tool = %v, want true",
			screenshot["allow_browser_snipping_tool"])
	}

	// allowed_application_ids was not sent, so it must be a null list rather
	// than an empty one.
	if !screenshot["allowed_application_ids"].IsNull() {
		t.Errorf("data_controls.screenshot.allowed_application_ids = %v, want null",
			screenshot["allowed_application_ids"])
	}

	// The only list of objects in this subtree. Its elements are the generated
	// SelectorsValue, not plain objects.
	selectorList, _ := controls.WebUserInteraction.Attributes()["selectors"].(types.List)
	selectors := selectorList.Elements()
	if len(selectors) != 1 {
		t.Fatalf("data_controls.web_user_interaction.selectors has %d elements, want 1", len(selectors))
	}

	selector, ok := selectors[0].(gen.SelectorsValue)
	if !ok {
		t.Fatalf("selectors[0] is %T, want gen.SelectorsValue", selectors[0])
	}

	if selector.Name.ValueString() != "hide-banner" {
		t.Errorf("selectors[0].name = %q, want hide-banner", selector.Name.ValueString())
	}

	if selector.Selector.ValueString() != ".banner" {
		t.Errorf("selectors[0].selector = %q, want .banner", selector.Selector.ValueString())
	}

	// opacity_percentage is the subtree's only integer.
	settings, _ := controls.WebpageWatermarking.Attributes()["settings"].(types.Object)
	if settings.IsNull() {
		t.Fatalf("data_controls.webpage_watermarking.settings is null, want the object the API returned")
	}

	if !settings.Attributes()["opacity_percentage"].Equal(types.Int64Value(40)) {
		t.Errorf("data_controls.webpage_watermarking.settings.opacity_percentage = %v, want 40",
			settings.Attributes()["opacity_percentage"])
	}

	if !settings.Attributes()["density_level"].Equal(types.StringValue("high")) {
		t.Errorf("data_controls.webpage_watermarking.settings.density_level = %v, want high",
			settings.Attributes()["density_level"])
	}

	dataIn, _ := controls.Clipboard.Attributes()["data_in"].(types.Object)
	if dataIn.IsNull() {
		t.Fatalf("data_controls.clipboard.data_in is null, want the object the API returned")
	}

	// active is a bool: the wire type said string until the schema disagreed.
	if !dataIn.Attributes()["active"].Equal(types.BoolValue(true)) {
		t.Errorf("data_controls.clipboard.data_in.active = %v, want true", dataIn.Attributes()["active"])
	}

	if !dataIn.Attributes()["exclude_omnibox"].Equal(types.BoolValue(true)) {
		t.Errorf("data_controls.clipboard.data_in.exclude_omnibox = %v, want true",
			dataIn.Attributes()["exclude_omnibox"])
	}

	dataOut, _ := controls.Clipboard.Attributes()["data_out"].(types.Object)
	if !dataOut.Attributes()["custom_dialog_text"].IsNull() {
		t.Errorf("data_controls.clipboard.data_out.custom_dialog_text = %v, want null",
			dataOut.Attributes()["custom_dialog_text"])
	}

	// Controls the response omits are null, not zero-valued objects.
	if !controls.MaliciousFileProtection.IsNull() {
		t.Errorf("data_controls.malicious_file_protection = %v, want null", controls.MaliciousFileProtection)
	}

	if !controls.FileProtection.IsNull() {
		t.Errorf("data_controls.file_protection = %v, want null", controls.FileProtection)
	}
}

func TestStateFromAPIDataControlsFileProtection(t *testing.T) {
	t.Parallel()

	// File filters require apply_on specific; the API rejects them otherwise.
	response := &DataControls{
		FileProtection: &FileProtectionControl{
			FileDownload: &FileDownloadControl{Action: "block", ApplyOn: ptr("specific"),
				FileTypeFilter:   &FileTypeFilter{Operator: "in", PredefinedTypes: []string{"archives"}, CustomExtensions: []string{"iso"}},
				FileSizeLimit:    &FileSizeLimit{Operator: "greaterThan", Value: 10, Unit: "MB"},
				FileSha256Filter: &FileSha256Filter{Operator: "in", Hashes: []string{"2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881"}}},
			FileUpload: &FileUploadControl{Action: "block", ApplyOn: ptr("specific"),
				FileTypeFilter: &FileTypeFilter{Operator: "notIn", PredefinedTypes: []string{"documents"}, CustomExtensions: []string{}}},
		},
	}

	var diags diag.Diagnostics
	controls := dataControlsState(context.Background(), response, &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}

	if controls.FileProtection.IsNull() {
		t.Fatalf("data_controls.file_protection is null, want the object the API returned")
	}

	download, _ := controls.FileProtection.Attributes()["file_download"].(types.Object)
	if download.IsNull() {
		t.Fatalf("data_controls.file_protection.file_download is null, want the object the API returned")
	}

	// file_size_limit.value is an integer; the wire type said string until the
	// spec settled it.
	sizeLimit, _ := download.Attributes()["file_size_limit"].(types.Object)
	if !sizeLimit.Attributes()["value"].Equal(types.Int64Value(10)) {
		t.Errorf("file_download.file_size_limit.value = %v, want 10", sizeLimit.Attributes()["value"])
	}

	if !sizeLimit.Attributes()["unit"].Equal(types.StringValue("MB")) {
		t.Errorf("file_download.file_size_limit.unit = %v, want MB", sizeLimit.Attributes()["unit"])
	}

	// The generator spells this file_sha256filter, not file_sha256_filter.
	sha, _ := download.Attributes()["file_sha256filter"].(types.Object)
	if sha.IsNull() {
		t.Fatalf("file_download.file_sha256filter is null, want the object the API returned")
	}

	wantHashes := types.ListValueMust(types.StringType, []attr.Value{
		types.StringValue("2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881")})
	if !sha.Attributes()["hashes"].Equal(wantHashes) {
		t.Errorf("file_download.file_sha256filter.hashes = %v, want %v", sha.Attributes()["hashes"], wantHashes)
	}

	typeFilter, _ := download.Attributes()["file_type_filter"].(types.Object)
	wantTypes := types.ListValueMust(types.StringType, []attr.Value{types.StringValue("archives")})
	if !typeFilter.Attributes()["predefined_types"].Equal(wantTypes) {
		t.Errorf("file_download.file_type_filter.predefined_types = %v, want %v",
			typeFilter.Attributes()["predefined_types"], wantTypes)
	}

	// before_download was not sent and must stay null.
	if !download.Attributes()["before_download"].IsNull() {
		t.Errorf("file_download.before_download = %v, want null", download.Attributes()["before_download"])
	}

	upload, _ := controls.FileProtection.Attributes()["file_upload"].(types.Object)

	// The API echoes customExtensions as [] here, which is an empty list, not
	// a null one.
	uploadFilter, _ := upload.Attributes()["file_type_filter"].(types.Object)
	if !uploadFilter.Attributes()["custom_extensions"].Equal(types.ListValueMust(types.StringType, []attr.Value{})) {
		t.Errorf("file_upload.file_type_filter.custom_extensions = %v, want an empty list",
			uploadFilter.Attributes()["custom_extensions"])
	}
}

func TestStateFromAPIDataControlsAbsent(t *testing.T) {
	t.Parallel()

	var diags diag.Diagnostics
	controls := dataControlsState(context.Background(), nil, &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}

	if !controls.IsNull() {
		t.Errorf("data_controls = %v, want null when the response omits it", controls)
	}
}

func testApplications(t *testing.T, applications gen.ApplicationsValue) {
	t.Helper()

	// Without this a regression that drops the subtree panics on a nil map
	// rather than reporting which attribute is wrong.
	if applications.IsNull() {
		t.Fatalf("applications is null, want the object the API returned")
	}

	saas := applications.Saas.Attributes()

	if !saas["access_mode"].Equal(types.StringValue("any")) {
		t.Errorf("applications.saas.access_mode = %v, want any", saas["access_mode"])
	}

	// accessMode came back alone, so the selection must be null rather than an
	// empty object.
	if !saas["specific"].IsNull() {
		t.Errorf("applications.saas.specific = %v, want null", saas["specific"])
	}

	private := applications.Private.Attributes()

	if !private["access_mode"].Equal(types.StringValue("none")) {
		t.Errorf("applications.private.access_mode = %v, want none", private["access_mode"])
	}

	if !private["specific"].IsNull() {
		t.Errorf("applications.private.specific = %v, want null", private["specific"])
	}

	nonWeb := applications.NonWeb.Attributes()

	if !nonWeb["access_mode"].Equal(types.StringValue("none")) {
		t.Errorf("applications.non_web.access_mode = %v, want none", nonWeb["access_mode"])
	}

	if !nonWeb["allow_manual_connection"].IsNull() {
		t.Errorf("applications.non_web.allow_manual_connection = %v, want null",
			nonWeb["allow_manual_connection"])
	}

	if !nonWeb["specific"].IsNull() {
		t.Errorf("applications.non_web.specific = %v, want null", nonWeb["specific"])
	}

	localDesktop := applications.LocalDesktop.Attributes()

	if !localDesktop["access_mode"].Equal(types.StringValue("none")) {
		t.Errorf("applications.local_desktop.access_mode = %v, want none", localDesktop["access_mode"])
	}

	if !localDesktop["specific"].IsNull() {
		t.Errorf("applications.local_desktop.specific = %v, want null", localDesktop["specific"])
	}

	applicationGroups := applications.ApplicationGroups.Attributes()

	if !applicationGroups["access_mode"].Equal(types.StringValue("none")) {
		t.Errorf("applications.application_groups.access_mode = %v, want none",
			applicationGroups["access_mode"])
	}

	if !applicationGroups["specific"].IsNull() {
		t.Errorf("applications.application_groups.specific = %v, want null",
			applicationGroups["specific"])
	}

	if !applications.TenantConditions.IsNull() {
		t.Errorf("applications.tenant_conditions = %v, want null", applications.TenantConditions)
	}
}

func testAccess(t *testing.T, access gen.AccessValue) {
	t.Helper()

	if access.IsNull() {
		t.Fatalf("access is null, want the object the API returned")
	}

	if access.Action.ValueString() != "allow" {
		t.Errorf("access = %q, want allow", access.Action.ValueString())
	}

	if access.AddressBarLabel.ValueString() != "custom" {
		t.Errorf("access.address_bar_label = %q, want custom", access.AddressBarLabel.ValueString())
	}

	if access.AuthenticationDurationMinutes.ValueString() != "60" {
		t.Errorf("access.authentication_duration_minutes = %q, want 60",
			access.AuthenticationDurationMinutes.ValueString())
	}

	if !access.MfaRequired.ValueBool() {
		t.Errorf("access.mfa_required = %v, want true", access.MfaRequired)
	}

	customLabel := access.CustomLabel.Attributes()

	if !customLabel["name"].Equal(types.StringValue("TF Test")) {
		t.Errorf("access.custom_label.name = %v, want TF Test", customLabel["name"])
	}

	if !customLabel["color"].Equal(types.StringValue("#0094FF")) {
		t.Errorf("access.custom_label.color = %v, want #0094FF", customLabel["color"])
	}

	if !customLabel["icon"].Equal(types.StringValue("Policy")) {
		t.Errorf("access.custom_label.icon = %v, want Policy", customLabel["icon"])
	}

	webpageFrame := access.WebpageFrame.Attributes()

	if !webpageFrame["color"].Equal(types.StringValue("#F01370")) {
		t.Errorf("access.webpage_frame.color = %v, want #F01370", webpageFrame["color"])
	}

	if !webpageFrame["text"].Equal(types.StringValue("Regulated environment")) {
		t.Errorf("access.webpage_frame.text = %v, want Regulated environment", webpageFrame["text"])
	}

	prisma := access.OpenInPrismaBrowser.Attributes()
	wantedRedirect_to_prisma_browser := types.BoolValue(true)

	if !prisma["redirect_to_prisma_browser"].Equal(wantedRedirect_to_prisma_browser) {
		t.Errorf("redirect_to_prisma_browser = %v, want %v",
			prisma["redirect_to_prisma_browser"], wantedRedirect_to_prisma_browser)
	}

	if !prisma["auto_redirect_to_prisma_browser"].Equal(types.BoolValue(false)) {
		t.Errorf("access.open_in_prisma_browser.auto_redirect_to_prisma_browser = %v, want false",
			prisma["auto_redirect_to_prisma_browser"])
	}

	// Two levels down, and the deepest the response goes.
	prismaDialog, _ := prisma["custom_dialog_text"].(types.Object)
	if prismaDialog.IsNull() {
		t.Fatalf("access.open_in_prisma_browser.custom_dialog_text is null, want the object the API returned")
	}
	dialog := prismaDialog.Attributes()

	if !dialog["title"].Equal(types.StringValue("Open in Prisma Browser")) {
		t.Errorf("access.open_in_prisma_browser.custom_dialog_text.title = %v, want Open in Prisma Browser",
			dialog["title"])
	}

	if !dialog["description"].Equal(types.StringValue("This site must be opened in Prisma Browser.")) {
		t.Errorf("access.open_in_prisma_browser.custom_dialog_text.description = %v, want This site must be opened in Prisma Browser.",
			dialog["description"])
	}

	dialogLink, _ := dialog["external_link"].(types.Object)
	if dialogLink.IsNull() {
		t.Fatalf("access.open_in_prisma_browser.custom_dialog_text.external_link is null, want the object the API returned")
	}
	link := dialogLink.Attributes()

	if !link["label"].Equal(types.StringValue("Learn more")) {
		t.Errorf("access.open_in_prisma_browser.custom_dialog_text.external_link.label = %v, want Learn more",
			link["label"])
	}

	if !link["url"].Equal(types.StringValue("https://example.com/help")) {
		t.Errorf("access.open_in_prisma_browser.custom_dialog_text.external_link.url = %v, want https://example.com/help",
			link["url"])
	}

	// The API rejects these alongside action = allow and omits them. They must be
	// null objects, not zero-valued ones, or state holds empty strings the
	// configuration never set.
	if !access.CustomDialogText.IsNull() {
		t.Errorf("access.custom_dialog_text = %v, want null", access.CustomDialogText)
	}

	if !access.EnforceRedirect.IsNull() {
		t.Errorf("access.enforce_redirect = %v, want null", access.EnforceRedirect)
	}

	if !access.EnforceRedirectDialogText.IsNull() {
		t.Errorf("access.enforce_redirect_dialog_text = %v, want null", access.EnforceRedirectDialogText)
	}

	if !access.UserPrompt.IsNull() {
		t.Errorf("access.user_prompt = %v, want null", access.UserPrompt)
	}

}
