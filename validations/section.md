# `pb_access_and_data_section` / `pb_sign_in_section` — API handler validations

Handler-logic validations only. Spec-level constraints are excluded — the generator already
carried those into the provider schema.

Both section resources share one handler implementation. The provider creates with
`POST /v1/policy/{access-and-data|sign-in}/sections`, updates with
`PATCH .../sections/{id}`, and deletes with `DELETE .../sections/{id}`.

**The section schema has three attributes: `id`, `name`, `priority`** (checked against
`internal/generated/resource_access_and_data_section/`). There is no positioning block, no
`section_id`, no anchor. That makes most of the handler's section validations unreachable
from the provider.

Source: `handlers/policy/post_section_common.go`, `policy_patch_section.go`,
`policy_put_section.go`, `policy_delete_section.go`, `common/constants.go`.

## Category legend

| Category | Meaning |
|---|---|
| **declarative** | Expressible with `resourcevalidator` via `ConfigValidators` — all presence-based (`AtLeastOneOf`, `Conflicting`, `ExactlyOneOf`, `RequiredTogether`, …). |
| **imperative** | Needs hand-written `ValidateConfig`: conditioned on a value, length, or string format. |
| **impossible** | Cannot be done in the provider — needs server state or tenant context, which config validation (offline, no API client) does not have. |
| **n/a** | Unreachable: the attribute does not exist in the section schema. |
| *(empty)* | Not sure. |

Verification status is separate: `[ ]` means not yet confirmed against the live API.

---

## 1. Name (POST)

| # | Category | Validation | Message |
|---|---|---|---|
| [ ] | imperative | `name` must not be blank | `name cannot be blank` |
| [ ] | imperative | `name` must not contain C0 control characters (U+0000–U+001F) or DEL (U+007F) | `name contains invalid characters` |

Both are string-content checks. `stringvalidator.LengthAtLeast(1)` plus a regex validator
at the attribute level would be a better home than `ValidateConfig` — a single-attribute
rule does not need to see the rest of the config.

## 2. Name (PATCH)

| # | Category | Validation | Message |
|---|---|---|---|
| [ ] | n/a | At least one field must be present in the body | `At least one field must be provided` |
| [ ] | imperative | `name`, when present, must not be empty or whitespace-only | `Section name must not be empty or whitespace-only` |
| [ ] | imperative | `name` must not contain control characters | `name contains invalid characters` |

The "at least one field" rule is n/a because Terraform always sends the full configured
attribute set on update — the provider's `BodyFromPlan` cannot produce an empty PATCH body.

Worth resolving during verification: POST says `name cannot be blank` and PATCH says
`Section name must not be empty or whitespace-only`. Whether POST also rejects a
whitespace-only name (`"   "`) is not clear from the code — they are separate checks. If
POST is laxer, that is a real asymmetry a practitioner could hit.

## 3. Nesting — all n/a

| # | Category | Validation | Message |
|---|---|---|---|
| [ ] | n/a | A section cannot be nested inside another section (PATCH) | `Sections cannot be nested inside another section` |
| [ ] | n/a | `sectionId` may not be supplied when creating a section | `sectionId is not allowed when creating a section` |

The schema has no `section_id` attribute, so no configuration can nest a section.

## 4. Positioning — all n/a

| # | Category | Validation | Message |
|---|---|---|---|
| [ ] | n/a | `anchor` required when `position` is `before`/`after` | `anchor is required when position is 'before' or 'after'` |
| [ ] | n/a | `anchor` forbidden when `position` is `top`/`bottom` | `anchor must not be provided when position is 'top' or 'bottom'` |
| [ ] | n/a | `anchor.id` must be a well-formed id | `anchor id has an invalid   format` (two spaces, verbatim) |
| [ ] | n/a | Anchor must exist | `anchor item not found` |
| [ ] | n/a | A default rule cannot be used as an anchor | `Default rule <id> cannot be used as an anchor` |
| [ ] | n/a | Anchor must not split a section from its rules | `cannot position relative to this anchor: ...` |
| [ ] | n/a | `sectionId` must be a well-formed id | `sectionId has an invalid format` |
| [ ] | n/a | `sectionId` must exist | `sectionId not found` |
| [ ] | n/a | `sectionId` must match the anchor's container | `sectionId does not match the anchor's container` |

The section resource exposes `priority`, not a positioning object — ordering is owned by
`pb_policy_positions`. None of these are reachable. Had they been, the first two would be
imperative and the rest impossible.

## 5. Section id

| # | Category | Validation | Message |
|---|---|---|---|
| [ ] | n/a | The path `{id}` must be a well-formed section id (PATCH) | `Invalid section ID format` |
| [ ] | n/a | The path `{id}` must be a well-formed section id (DELETE) | `Invalid section ID format` |
| [ ] | impossible | Section must exist (DELETE) | `Section not found` |

`id` is `Computed` — it comes from the API's own create response, never from
configuration, so a malformed id cannot be configured. (On `terraform import` the
practitioner does supply it, but import does not run config validation.)

## 6. Delete behaviour

| # | Category | Validation | Message |
|---|---|---|---|
| [ ] | impossible | Deleting a section that still holds rules — confirm cascade vs rejection | `Failed to delete rules in section` on failure |
| [ ] | impossible | Insufficient permissions → **403** | `Insufficient permissions to delete section` |

This is the row that matters most operationally. The sweeper in
`accessanddatarule/sweep_test.go` declares `Dependencies: ["pb_access_and_data_rule"]` on
the section sweeper, assuming a section holding rules cannot be deleted cleanly. That
assumption is still unverified — confirming it either justifies the dependency or lets it
be dropped.

## 7. PUT (not used by the provider)

| # | Category | Validation | Message |
|---|---|---|---|
| [ ] | n/a | `name` must not be empty or whitespace-only | `Section name must not be empty or whitespace-only` |
| [ ] | n/a | `name` must not contain control characters | `name contains invalid characters` |
| [ ] | n/a | The path `{id}` must be a well-formed section id | `Invalid section ID format` |
| [ ] | n/a | Insufficient permissions → **403** | `Insufficient permissions to update section` |

n/a only because the provider never calls PUT; the rules themselves duplicate sections 1
and 2.

## 8. Other

| # | Category | Validation | Message |
|---|---|---|---|
| [ ] | impossible | Sign-in sections are EA-gated → **403** | `This endpoint is not yet available` |
| [ ] | n/a | Duplicate JSON keys in the body are rejected | — |

---

## Summary

| Category | Count |
|---|---|
| declarative | 0 |
| imperative | 4 |
| impossible | 5 |
| n/a | 18 |

Nothing here is declarative, and there is very little to validate at all. With three
attributes and only one of them practitioner-supplied, the entire client-side surface is
**`name` must be non-blank, non-whitespace-only, and free of control characters** — three
rules on one string, all of which belong in attribute-level `stringvalidator`s rather than
in `ConfigValidators` or `ValidateConfig`. Neither interface is worth implementing for this
resource.

The large n/a count is not a gap: it reflects that the section schema deliberately omits
positioning, which `pb_policy_positions` owns instead.
