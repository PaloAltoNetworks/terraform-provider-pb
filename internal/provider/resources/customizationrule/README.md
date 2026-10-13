# `pb_customization_rule`

A customization policy rule: branding, onboarding, browser defaults and the
like, expressed as 39 independent controls over a scope.

| | |
| --- | --- |
| Endpoint | `/v1/policy/customization/rules` |
| Resource | `pb_customization_rule` |
| Data source | `pb_customization_rule` (same endpoint, so it lives here) |

## Files

| File | Contents |
| --- | --- |
| `types.go` | `Body` (request) and `Response` (GET) |
| `client.go` | the four HTTP calls, implementing `core.API` |
| `schema.go` | generated schema plus overrides |
| `body.go` | `BodyFromPlan`: planned model → request |
| `state.go` | `StateFromAPI`: response → state |
| `resource.go` | the `core.Definition` |
| `datasource.go` | the singular data source |

Tests: `schema_test.go`, `body_test.go` and `state_test.go` need no credentials;
`resource_test.go` holds the acceptance tests and is in `package customizationrule_test`.

The general guide to adding a resource or an attribute is in the repository's
`CONTRIBUTING.md`. What follows is only what is specific to this one.

## What is specific to this resource

Measured against staging, 2026-10-12, with `tf-acc-test-` prefixed rules
deleted by id. Recorded so nobody has to measure it twice.

### Two controls are in the spec but cannot be used

`customHttpHeader` and `userAgent` reject every write:

    this control has migrated to Access & Data Controls;
    create and manage header modification rules there

Tried with a bare required field and with a populated body, for both. They are
ignored in `generator_config.yml`, which takes the control count from 41 to 39.

### No attribute carries a spec `Default`

Zero across all 227, so there is nothing for `strip_unreliable_defaults.py`
here — unlike `security_rule` (7) and `access_and_data_rule` (13).

### A control the practitioner omits is not returned

A rule created with only `incognito` reads back with exactly `incognito`. That
is why the 39 controls are plain Optional, which `optionalize_controls.py`
already does for every container's direct children.

### Three attributes further down are plain Optional too

`theme_color.color`, `brand_color.color` and `new_tab_page.custom_url`. Each
`ToDTO` in cloud-apps writes the attribute only when a value is stored, and no
`ToDBO` applies a default, so an omitted one is absent from the response every
time. Done with `core.Optional` in `schema.go`.

### What looks optional and is not

These are filled in by the handler, so they stay Optional+Computed. The
`ToDBO`/`ToDTO` pattern that settles each one:

| attribute | why |
| --- | --- |
| `home_page.recommended`, `.show_home_page_button` | `.Or(false)` on write *and* an unconditional `SetTo` on read |
| `default_search_provider.recommended` | `.Or(false)` on write |
| `deployment_upgrade.grace_period_hours` | hard-coded `= 4` on three branches |
| `background_image.invert_logo_color` | unconditional `SetTo` |
| `on_browser_startup.recommended` | unconditional `SetTo` |
| `extension_force_install.extensions[].pinned`, `.install_in_incognito` | unconditional `SetTo` |
| `sidebar.shortcuts[].open_in_sideview` | unconditional `SetTo` |

`onboarding_wizard.steps` deserves singling out: the handler builds **all
eight** steps whenever `enabled` is true, so configuring one returns the other
seven. Each step looks independently conditional and none of them is.

The children of the 22 controls whose required field forces a second field
(`companyLogo` needs `companyLogoId`, `adminMessages` needs `messages`, and so
on) were never reached, so nothing is known about them either way.

### One boolean is reported only when false is omitted

`internal_network_detection.agent_detection` sent as `false` comes back with
the key absent; sent as `true` it is echoed. That needs reconstructing at
decode — the `falsebooleans.go` approach from `access_and_data_rule` — or the
apply fails with `was cty.False, but now null`. It is a decode fixup, not a
schema change.

### The delay days are an enum

`deployment_upgrade.patch_delay_days` and `.major_release_delay_days` accept
only `{0, 1, 2, 3, 5, 7, 14, 21, 28}`, which the generated schema does enforce
with `int64validator.OneOf`. What it cannot enforce, and validation will have
to, is `patch_delay_days <= major_release_delay_days`.
