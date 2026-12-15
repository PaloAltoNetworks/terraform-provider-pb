// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package securityrule

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_security_rule"
)

// Schema is the generated schema plus overrides. Give each override a comment
// saying what breaks without it — CONTRIBUTING.md explains the two the generator
// gets wrong most often.
func Schema(ctx context.Context) schema.Schema {
	s := gen.SecurityRuleResourceSchema(ctx)

	// TODO: core.Optional for the other attributes that must be clearable.

	core.Optional(&s,
		"description",

		// Under byDeviceType a null limit means "no limit for this device type".
		// With Computed, removing the line keeps the old value in state, plans no
		// change, and the limit stays on the server.
		"controls.concurrent_number_of_devices.max_desktop_devices",
		"controls.concurrent_number_of_devices.max_mobile_devices",

		// Returned only when sent, so Computed would leave an omitted one unknown at apply.
		"controls.allowed_or_blocked_extensions.risk_level",

		"controls.allowed_printers.allowed_printers",

		"controls.authentication_factor.identity_provider",
		"controls.authentication_factor.identity_provider.auth_profile_id",
		"controls.authentication_factor.passkey",
		"controls.authentication_factor.pin_code",

		"controls.authentication_server_allowlist.included_domains",

		"controls.block_extensions_by_permissions.blocked_permissions",

		"controls.browser_self_protection.enforcement",

		"controls.concurrent_number_of_devices.limit_mode",
		"controls.concurrent_number_of_devices.max_total_devices",

		"controls.cookies.excluded_domains",
		"controls.cookies.included_domains",

		"controls.dns_over_https.failure_mode",
		"controls.dns_over_https.resolver_url",

		"controls.flush_browser_data.data_types",
		"controls.flush_browser_data.interval_hours",
		"controls.flush_browser_data.trigger",

		"controls.force_https.excluded_domains",

		"controls.java_script_v8jit_and_web_assembly.excluded_domains",

		"controls.kerberos_delegation_allowlist.included_domains",

		"controls.launching_external_applications.exceptions",

		"controls.notifications.excluded_domains",

		"controls.open_links_in_external_apps.allowed_apps",

		"controls.pages_with_insecure_content.excluded_domains",

		"controls.popups.excluded_domains",

		"controls.restrict_extension_host_permissions.included_domains",

		"controls.session_refresh.inactivity_timeout",

		"controls.trusted_certificate_authorities.additional_certificates.content",
		"controls.trusted_certificate_authorities.additional_certificates.name",

		"controls.web_rtc.excluded_domains",
	)

	// Assigned once and never changed. Do not do this to a value the server
	// recomputes — the apply then contradicts the plan.
	core.UseStateForUnknown(&s, "id")

	// The GET returns "" for both an unset description and "", and state maps "" to null, so "" could never
	// apply. TW-<>: the API should reject "" or return it as sent.
	description, ok := s.Attributes["description"].(schema.StringAttribute)
	if !ok {
		panic("schema override: description is not a string attribute")
	}
	description.Validators = append(description.Validators, stringvalidator.LengthAtLeast(1))
	s.Attributes["description"] = description

	return s
}
