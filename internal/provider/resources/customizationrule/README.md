# `prismabrowser_customization_rule`

A customization policy rule: branding, onboarding, browser defaults and the
like, expressed as 39 independent controls over a scope.

| | |
| --- | --- |
| Endpoint | `/v1/policy/customization/rules` |
| Resource | `prismabrowser_customization_rule` |
| Data source | `prismabrowser_customization_rule` (same endpoint, so it lives here) |

## Files

| File | Contents |
| --- | --- |
| `types.go` | `Body` (request) and `Response` (GET) |
| `client.go` | the HTTP calls; writes and dry runs go through `shared.RuleWriter` |
| `schema.go` | generated schema plus overrides |
| `body.go` | `BodyFromPlan`: model (plan, configuration or prior state) → request |
| `state.go` | `StateFromAPI`: response → state |
| `resource.go` | the lifecycle; planning comes from `shared.DryRunRule`, and state is the GET |
| `datasource.go` | the singular data source |

Tests: `schema_test.go`, `body_test.go`, `state_test.go`, `modifyplan_test.go`, `read_test.go` and
`resolved_test.go` need no credentials; `resource_test.go` and `dryrun_test.go` hold the acceptance
tests and are in `package customizationrule_test`.

The general guide to adding a resource or an attribute is in the repository's
`CONTRIBUTING.md`. What follows is only what is specific to this one.

## What is specific to this resource

### Planning from the server's dry run

Every plan is resolved by the server, the same way as `prismabrowser_access_and_data_rule`: see the section of the
same name in `../accessanddatarule/README.md` for the mechanics (plan, unknown configuration, apply,
refresh, import, errors). The sequencing is `shared.DryRunRule` and the writes are `shared.RuleWriter`;
this package supplies only `BodyFromPlan`, `StateFromAPI` and its dry-run calls.

What differs here:

- **No `toGetShape`.** On staging (2026-11-27) the dry-run response and the write response were
  identical for every rule probed, and both converted to the same state as the GET. The only byte
  difference is `scope.locations`: a write echoes the order sent and GET sorts it, which a set ignores.
  Scope is already resolved (TW-57458), so `ResolveEchoedScope` is not called. `resolved_test.go` holds
  the captured bodies and fails if a dry run stops converting to the same state as its GET; that is when
  a gap method is needed.
- **No schema defaults to remove.** `customization_rule` is in `RESOLVED_BY_DRY_RUN` so that none is
  added later; the spec has none today, so the generated schema did not change.
- **No pinning.** `scope` used to be pinned to the prior state when left out; now a removed `scope` resets
  to "any". `description` is plain Optional: removing it plans null.
- **`description = ""` is rejected at plan.** The GET returns `""` for both an unset description and `""`,
  and state maps `""` to null, so `""` could never apply (TW-61036).
- **An update replaces each control.** Removing a value inside a configured control resets it: with
  `deployment_upgrade = { mode = "lts" }` after `patch_delay_days = 3`, the server stores no
  `patch_delay_days` and the plan says so. This differs from `prismabrowser_security_rule`, where some controls
  keep a stored value the PUT leaves out.
- **Only controls you configure are planned.** The 39 controls are plain Optional (below), so a
  control left out stays null; the dry run fills values only inside the controls the configuration
  sets, such as `deployment_upgrade.grace_period_hours = 4` under `mode = "default"`.

Decode fixups that also run on write and dry-run responses now: `falsebooleans.go` (below) and
`PolicyValue`. Both still apply: the dry run drops `agent_detection = false` just as the GET does.

Measured against staging, 2026-10-12, with `tf-acc-test-` prefixed rules
deleted by id. Recorded so nobody has to measure it twice.

### Two controls are in the spec but cannot be used

`customHttpHeader` and `userAgent` reject every write:

    this control has migrated to Access & Data Controls;
    create and manage header modification rules there

Tried with a bare required field and with a populated body, for both. They are
ignored in `generator_config.yml`, which takes the control count from 41 to 39.

### No attribute carries a spec `Default`

Zero across all 227, so there is nothing for `strip_unreliable_defaults.py` to
strip here (the resource is in its `RESOLVED_BY_DRY_RUN` anyway, see above) — unlike `security_rule` (7) and `access_and_data_rule` (13).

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
