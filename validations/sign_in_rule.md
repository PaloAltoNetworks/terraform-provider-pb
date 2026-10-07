# `pb_sign_in_rule` — API handler validations

Handler-logic validations only. Spec-level constraints are excluded — the generator already
carried those into the provider schema.

The provider creates with `POST /v1/policy/sign-in/rules` and updates with
`PUT .../rules/{id}`.

**The sign-in rule has no policy-specific validation of its own.**
`SignInContentHandler.ValidateRequest` returns `nil` unconditionally and `PrepareRequest`
is a no-op (`signin_policy/signin_policy_post_rule.go:21-30`). Everything below comes from
the shared rule-write path in `policy_rule_write_common.go`, which sign-in and
access-and-data both run through — so these rows duplicate sections 1, 2 and 11 of
`access_and_data_rule.md`.

That duplication is the one place in this whole exercise where `ConfigValidators` earns its
keep as a *reuse* mechanism rather than a declarative one: any shared scope validator
written for access-and-data can be returned from both resources' `ConfigValidators`, even
when the validator itself is hand-written (a custom type implementing
`resource.ConfigValidator`, rather than something from `resourcevalidator`).

## Category legend

| Category | Meaning |
|---|---|
| **declarative** | Expressible with `resourcevalidator` via `ConfigValidators` — `AtLeastOneOf`, `Conflicting`, `ExactlyOneOf`, `RequiredTogether`, `All`, `Any`, `AnyWithAllWarnings`, `PreferWriteOnlyAttribute`. All test **presence** (null vs non-null) at a path; none inspect a value. |
| **imperative** | Needs hand-written `ValidateConfig`: conditioned on a value, a list length, list contents, or string format. |
| **impossible** | Cannot be done in the provider. Config validation runs offline — no API client — so server state and tenant context are unavailable. |
| **n/a** | Unreachable: the provider schema cannot express the offending input. |
| *(empty)* | Not sure. |

Verification status is separate: `[ ]` means not yet confirmed against the live API.

---

## 1. Name and description

| # | Category | Validation | Message |
|---|---|---|---|
| [ ] | imperative | `name` must not contain C0 control characters (U+0000–U+001F) or DEL (U+007F) | `name contains invalid characters` |
| [ ] | imperative | `description`, when provided, must not contain the same control characters | `description contains invalid characters` |
| [ ] | imperative | No directive value may contain a NUL (U+0000) | `<path> contains an invalid NUL character (U+0000)` |

String-content checks; better suited to attribute-level `stringvalidator`s in the generator
config than to `ValidateConfig`.

## 2. Scope — already implemented

`maxScopeItems = 1000`. All from `policy_rule_write_common.go:786-945`.

**This whole section is already covered.** `signinrule/resource.go:41` implements
`ValidateConfig` and delegates to `shared.ValidateScope`
(`internal/provider/shared/scope_validation.go`), which enforces the `is_any` conflicts,
the `is_any = false` emptiness rule, the 1000-item cap, and IPv4 validity including the
public/private split, the `/8../32` prefix range and duplicate detection. It also adds one
rule the API has but the generator dropped: `scope` set with no dimension at all
(`minProperties: 1`). Rows below are marked ✅ accordingly.

`shared.ValidateScope` is the model for everything else in these files: hand-written,
value-aware, and careful to skip unknown values (`isAny` returns false for unknown,
`rejectIds` treats unknown as "says nothing yet").

| # | Category | Validation | Message | Covered |
|---|---|---|---|---|
| [ ] | imperative | `scope.users.isAny = true` cannot be combined with a non-empty `users` or `userGroups` | `while 'isAny' is set to true, it cannot be combined with other user scope fields` | ✅ |
| [ ] | imperative | `scope.users.isAny = false` requires at least one user or user group | `'isAny' set to false requires at least one user or user group in the scope` | ✅ |
| [ ] | imperative | `scope.users.users` max 1000 entries | `exceeded max scope items for entity type User` | ✅ |
| [ ] | imperative | `scope.users.userGroups` max 1000 entries | `exceeded max scope items for entity type UserGroup` | ✅ |
| [ ] | imperative | `scope.deviceGroups.isAny = true` cannot be combined with a non-empty `deviceGroups` | `while 'isAny' is set to true, it cannot be combined with other device group scope fields` | ✅ |
| [ ] | imperative | `scope.deviceGroups.isAny = false` requires at least one device group | `'isAny' set to false requires at least one device group in the scope` | ✅ |
| [ ] | imperative | `scope.deviceGroups.deviceGroups` max 1000 entries | `exceeded max scope items for entity type DeviceGroup` | ✅ |
| [ ] | imperative | `scope.publicIps.isAny = true` cannot be combined with a non-empty `publicIps` | `while 'isAny' is set to true, it cannot be combined with other public ip scope fields` | ✅ |
| [ ] | imperative | `scope.publicIps.isAny = false` requires at least one public IP | `'isAny' set to false requires at least one public IP in the scope` | ✅ |
| [ ] | imperative | `scope.publicIps.publicIps` max 1000 entries | `exceeded max scope items for entity type public ip` | ✅ |
| [ ] | imperative | Each public IP must parse and be a public-origin address | `IP '<ip>': <errType>` | ✅ |
| [ ] | imperative | `scope.privateIps.isAny = true` cannot be combined with a non-empty `privateIps` | `while 'isAny' is set to true, it cannot be combined with other private ip scope fields` | ✅ |
| [ ] | imperative | `scope.privateIps.isAny = false` requires at least one private IP | `'isAny' set to false requires at least one private IP in the scope` | ✅ |
| [ ] | imperative | `scope.privateIps.privateIps` max 1000 entries | `exceeded max scope items for entity type private ip` | ✅ |
| [ ] | imperative | Each private IP must parse and be a private-origin address | `IP '<ip>': <errType>` | ✅ |
| [ ] | imperative | `scope.locations.isAny = true` cannot be combined with a non-empty `locations` | `while 'isAny' is set to true, it cannot be combined with other location scope fields` | ✅ |
| [ ] | imperative | `scope.locations.isAny = false` requires at least one location | `'isAny' set to false requires at least one location in the scope` | ✅ |
| [ ] | imperative | `scope.locations.locations` max 1000 entries | `exceeded max scope items for entity type location` | ✅ |
| [ ] | impossible | Every country code must exist in the location table | `location '<code>' not found` | — |

The `isAny` rows resist `Conflicting` for two reasons: `isAny` is a boolean whose **`false`
value carries meaning** (not mere presence), and an **empty array alongside `isAny: true`
is explicitly legal** — it round-trips from the GET "any" output (TW-46445).
`Conflicting(is_any, users)` would reject that legal form.

The max-1000 rows would sit better as `listvalidator.SizeAtMost(1000)` at the attribute
level than in `ValidateConfig`.

### Scope entity existence

| # | Category | Validation | Message |
|---|---|---|---|
| [ ] | impossible | Every user in `scope.users.users` must exist and belong to the caller's tenant | `ErrUserNotFoundOrWrongTenant` |
| [ ] | impossible | Every user group must exist and belong to the tenant | `ErrUserGroupNotFoundOrWrongTenant` |
| [ ] | impossible | Every device group entity id must resolve | `device group entity id '<id>' not found` |

## 3. Positioning (PUT only)

| # | Category | Validation | Message |
|---|---|---|---|
| [ ] | imperative | `anchor` required when `position` is `before`/`after` | `anchor is required when position is 'before' or 'after'` |
| [ ] | imperative | `anchor` forbidden when `position` is `top`/`bottom` | `anchor must not be provided when position is 'top' or 'bottom'` |
| [ ] | imperative | A rule cannot be its own anchor | `<prefix>: rule cannot be its own anchor` |
| [ ] | impossible | The default (baseline) rule cannot be repositioned | `Failed to validate put rule: default rule cannot be repositioned` |
| [ ] | impossible | Anchor must exist | `anchor item not found` |
| [ ] | impossible | A default rule cannot be used as an anchor | `Default rule <id> cannot be used as an anchor` |
| [ ] | impossible | Anchor must not split a section from its rules | `cannot position relative to this anchor: ...` |
| [ ] | impossible | `sectionId` must exist | `sectionId not found` |
| [ ] | impossible | `sectionId` must match the anchor's container | `sectionId does not match the anchor's container` |

The self-anchor check is imperative in principle but near-worthless in practice: on create
the rule's own `id` is unknown at validate time, and on update config validation cannot see
prior state either.

## 4. Other

| # | Category | Validation | Message |
|---|---|---|---|
| [ ] | impossible | Endpoint is EA-gated → **403** when the tenant lacks the flag | `This endpoint is not yet available` |
| [ ] | impossible | Concurrent write on the same rule → **409** | `Rule is being modified by another request, please retry` |
| [ ] | impossible | The default rule cannot be deleted | `Cannot delete default rule` |
| [ ] | n/a | Duplicate JSON keys in the body are rejected | — |

Duplicate JSON keys are n/a: the provider serialises from a Go struct and cannot emit one.

---

## Summary

| Category | Count |
|---|---|
| declarative | 0 |
| imperative | 21 |
| impossible | 11 |
| n/a | 1 |

**Nothing on this resource is declarative.** There is no `AtLeastOneOf`-shaped rule in the
shared scope path, because every scope segment is independently optional — the API never
requires that at least one of them be present.

Of the 21 imperative rows, **18 are already implemented** — the whole of section 2, via
`shared.ValidateScope`. What remains unimplemented for this resource:

- the three name/description string-content checks (section 1)
- the three positioning shape checks (section 3), which are low value anyway

So `pb_sign_in_rule` is close to done. The real finding is the asymmetry:
`shared.ValidateScope` is a resource-agnostic function taking a `basetypes.ObjectValue`,
and `pb_access_and_data_rule` has the same `scope` attribute but **does not call it** —
`accessanddatarule/resource.go` implements `ResourceWithModifyPlan` but not
`ResourceWithValidateConfig`. Wiring the existing helper into that resource is a handful of
lines and closes 18 rows of `access_and_data_rule.md` at once.
