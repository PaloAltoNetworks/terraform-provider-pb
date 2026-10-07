# `pb_access_and_data_rule` — API handler validations

Handler-logic validations only. Spec-level constraints (`enum`, `maxLength`, `minProperties`,
`required`, `pattern`, `format`) are excluded — the generator already carried those into the
provider schema.

The provider creates with `POST /v1/policy/access-and-data/rules` and updates with
`PUT .../rules/{id}`. PUT is a full replace and reuses the same validation path as POST
(`validateFullScopeAndPolicy`, `validateProtectedContentForPost`), so unless a row says
otherwise every validation below applies to both.

Source: `apps/services/device-service/internal/controllers/mtlsopenapi/handlers/policy/`
(`policy_rule_write_common.go`, `access_and_data_policy/`).

## Category legend

| Category | Meaning |
|---|---|
| **declarative** | Expressible with `resourcevalidator` via `ConfigValidators`. That package offers only `AtLeastOneOf`, `Conflicting`, `ExactlyOneOf`, `RequiredTogether`, `All`, `Any`, `AnyWithAllWarnings`, `PreferWriteOnlyAttribute` — all of which test **presence** (null vs non-null) at a path expression. None of them inspect a value. |
| **imperative** | Needs hand-written `ValidateConfig`. Anything conditioned on an attribute's *value* (`action == "block"`), on list length or contents, or on string format lands here. |
| **impossible** | Cannot be done in the provider. Config validation runs offline — `Configure` has not been called and there is no API client — so anything needing server state (does this id exist? is this rule the baseline? is this profile cloud-assisted?) or tenant context (feature flags, licence) is out. |
| **n/a** | Unreachable: the attribute does not exist in the provider schema, so no configuration can trigger the validation. |
| *(empty)* | Not sure. |

Verification status is separate: `[ ]` means not yet confirmed against the live API.

## Verification results — login and data controls (2026-10-07, staging)

78 further probes, after the login and data-control rules were implemented. **76 behaved
exactly as the implementation assumes.** Every probe that created a rule was deleted by id;
the tenant is clean.

Confirmed, among others:

- The **clipboard prompt asymmetry** is real in both directions: `data_out` + `allow` +
  prompt is rejected, `data_out` + `block` + prompt is accepted, and `data_in` is the
  mirror image. This was the rule I was least sure of.
- The **login `"0"` window** is rejected (`shortest supported window`) while the same
  `durationMinutes: "0"` on a *data* control's prompt is accepted — the asymmetry is real.
- The **malware provider split** behaves as coded: `votiro` without `scanConfigurationId`
  is rejected, `advancedWildFire` *with* one is rejected.
- `passkeyLogin` is **not** feature-gated on this tenant — the 403 path did not trigger.

Two deviations, neither a validation bug:

1. `socialLogin.googleAllowedDomains` `@`-prefix is enforced by the **spec**
   (`pattern: ^@[^@]+$`), not the handler. But the generator **does not** translate
   item-level patterns into element validators — the generated schema carries only
   `listvalidator.UniqueValues()`. So the hand-written check is the only client-side
   enforcement and stays. Worth knowing generally: `pattern` on a scalar string becomes a
   `stringvalidator.RegexMatches`, `pattern` on an array *item* is dropped.
2. `webpageDataMasking` with `maskType: "showFirst"` and no data profile is rejected by the
   protected-content rule (`the selected data profile is not compatible ...`). That is
   section 10 behaving as catalogued — it needs the profile's server-side classification,
   so it stays impossible.

Shape correction: `web_user_interaction.selectors` entries need **both** `name` and
`selector`; neither alone decodes.

## Verification results — scope, pre-login, applications, access, tracking (2026-10-07, staging)

60 probes against `POST /v1/policy/access-and-data/rules`. Sections 2–8 are verified and
their rows are ticked; sections 9–12 were not probed in this pass. Every probe that
unexpectedly returned 201 was deleted immediately by id — two rules were created
(`isAny`-with-empty-arrays and the valid pre-login case) and both are gone.

### Confirmed as catalogued

- **All 18 scope rows.** Both `isAny` directions, both IP origin splits, entity existence.
- **All 12 pre-login constraints**, plus a valid pre-login rule creating successfully.
- **All 7 applications `accessMode`/`specific` pairs**, including `nonWeb.allowManualConnection`.
- **8 of 11 access rows** (the other three were my malformed probes or spec-level, below).
- **All 9 tracking rows** behave as catalogued, with an ordering caveat below.
- **The 6 declarative candidates** — but only in their all-null form; see below.
- `cloudStorageProviderName` and `dataControls.dlpProfile` read-only rejections both fire,
  confirming the schema is right to omit them.

### The one that mattered most

`scope.users = {isAny: true, users: [], userGroups: []}` returns **201**. The empty-array
allowance (TW-46445) is real, which settles the categorization: `resourcevalidator.Conflicting`
would reject a configuration the API accepts. Every `isAny` row stays imperative.

### Recategorize: spec decode pre-empts the handler

Six validations I listed as handler logic never reach the handler — ogen rejects them at
decode, which means the generated provider schema **already enforces them** and they need
no provider work at all:

| Validation | Actually enforced by |
|---|---|
| location country codes | enum → `invalid value: ZZ` |
| `saas.specific.webClassifications` values | enum |
| `tracking.evidenceType` values | enum |
| `access.enforceRedirect.url` is http(s) | `pattern: ^https?://` |
| any `{}` control object | `minProperties: 1` |

That last one is the subtle one. `loginControls: {}` is a spec rejection, but
`loginControls: {formLogin: null, passkeyLogin: null, ...}` reaches the handler and gets
`must contain at least one non-null control`. **The all-null form is what Terraform
produces for an empty block**, so the `AtLeastOneOf` validators are still the right answer
— they just map to the handler check, not the spec one. The six declarative rows stand.

**Correction (later in the same session).** I first recorded the 1000-item cap here as
schema-enforced, and concluded `limitIds` in `shared.ValidateScope` was redundant. That was
wrong: the probe response I read it from is the *server's* validation, and the constraint
had never reached the provider schema. The scope lists carried **no validators at all**.

The cause was a codegen bug. Scope's lists are `allOf: [{$ref: PulidArray}, {description}]`,
and `PulidArray` is where `maxItems: 1000` and `uniqueItems` live, but
`scripts/transforms/flatten_allof.py` had no `maxItems`/`minItems`/`uniqueItems` in its
`SCALAR_KEYS` allowlist, so both were dropped when the `allOf` was flattened. Inline
constraints were unaffected, which is why some lists had a cap and the shared ones did not.
47 references across the spec were affected, over four array schemas.

Fixed by adding the three keywords and regenerating. The cap and the uniqueness rule are
now in the schema, so `limitIds` *has* become redundant — but by changing the generator,
not because it ever was.

### Handler ordering differs from source order

Two tracking rules fire in a different order than `access_and_data_policy_post_rule.go`
reads top to bottom:

- `{logLevel: "off", shouldLogGenAiPrompt: true}` → `tracking.shouldLogGenAiPrompt requires
  dataControls.genAIPrompt`, **not** the `only applicable when logLevel is 'on' or 'enhanced'`
  message.
- `{logLevel: "off", dataSnippet: true}` → `require a linked data profile (dlpProfileId) or
  inline content`, **not** the logLevel message.

Both still reject; only the message differs. Worth knowing before asserting on message text
in a test.

### Shape corrections to the catalogue

- `fileProtection` filters are **flat fields** (`fileTypeFilter`, `fileSizeLimit`,
  `fileSha256Filter`) on `fileDownload`/`fileUpload`, not a `filters` array.
- `fileTypeFilter.customExtensions` must match `^\w+$` — **no leading dot**. `exe`, not `.exe`.
- `access.customLabel` is an **object**, not a string; `access.customDialogText` has no `body` field.
- All entity ids are `minLength: 29`. A short bogus id fails at decode and masks the
  handler check underneath.
- `applyOn` is a real, accepted request field and both its validations fire. The provider
  cannot reach them (schema excludes it), so those rows remain n/a — correctly.
- The server treats `applyOn` as defaulting to `any`, so sending any filter without
  `applyOn: "specific"` returns `filters are not allowed when applyOn is 'any'`.


---

## 1. Name and description

| # | Category | Validation | Message |
|---|---|---|---|
| [ ] | imperative | `name` must not contain C0 control characters (U+0000–U+001F) or DEL (U+007F) | `name contains invalid characters` |
| [ ] | imperative | `description`, when provided, must not contain the same control characters | `description contains invalid characters` |
| [ ] | imperative | No directive value anywhere in the rule may contain a NUL (U+0000) | `<path> contains an invalid NUL character (U+0000)` |

All three are string-content checks, so `resourcevalidator` cannot express them. The NUL
check would have to walk every string in the model, which argues for doing these three as
attribute-level `stringvalidator`s in the generator config instead of in `ValidateConfig`.

## 2. Scope — a helper already exists but is not wired in

`maxScopeItems = 1000`. All from `policy_rule_write_common.go:786-945`.

**Implemented** (`validations.go`, `ValidateConfig` → `shared.ValidateScope`).

The helper was already in the repo and only needed wiring: `internal/provider/shared/scope_validation.go` provides `ValidateScope`, a
resource-agnostic function taking a `basetypes.ObjectValue`, which enforces the `is_any`
conflicts, the `is_any = false` emptiness rule, the 1000-item cap and IPv4 validity
(public/private split, `/8../32` prefix range, duplicate detection). It also catches
`scope` set with no dimension at all — the spec's `minProperties: 1`, which the generator
drops.

`pb_sign_in_rule` already called it; `pb_access_and_data_rule` now does too.

| # | Category | Validation | Message |
|---|---|---|---|
| [x] | imperative | `scope.users.isAny = true` cannot be combined with a non-empty `users` or `userGroups` | `while 'isAny' is set to true, it cannot be combined with other user scope fields` |
| [x] | imperative | `scope.users.isAny = false` requires at least one user or user group | `'isAny' set to false requires at least one user or user group in the scope` |
| [x] | imperative | `scope.users.users` max 1000 entries | `exceeded max scope items for entity type User` |
| [x] | imperative | `scope.users.userGroups` max 1000 entries | `exceeded max scope items for entity type UserGroup` |
| [x] | imperative | `scope.deviceGroups.isAny = true` cannot be combined with a non-empty `deviceGroups` | `while 'isAny' is set to true, it cannot be combined with other device group scope fields` |
| [x] | imperative | `scope.deviceGroups.isAny = false` requires at least one device group | `'isAny' set to false requires at least one device group in the scope` |
| [x] | imperative | `scope.deviceGroups.deviceGroups` max 1000 entries | `exceeded max scope items for entity type DeviceGroup` |
| [x] | imperative | `scope.publicIps.isAny = true` cannot be combined with a non-empty `publicIps` | `while 'isAny' is set to true, it cannot be combined with other public ip scope fields` |
| [x] | imperative | `scope.publicIps.isAny = false` requires at least one public IP | `'isAny' set to false requires at least one public IP in the scope` |
| [x] | imperative | `scope.publicIps.publicIps` max 1000 entries | `exceeded max scope items for entity type public ip` |
| [x] | imperative | Each public IP must parse and be a public-origin address | `IP '<ip>': <errType>` |
| [x] | imperative | `scope.privateIps.isAny = true` cannot be combined with a non-empty `privateIps` | `while 'isAny' is set to true, it cannot be combined with other private ip scope fields` |
| [x] | imperative | `scope.privateIps.isAny = false` requires at least one private IP | `'isAny' set to false requires at least one private IP in the scope` |
| [x] | imperative | `scope.privateIps.privateIps` max 1000 entries | `exceeded max scope items for entity type private ip` |
| [x] | imperative | Each private IP must parse and be a private-origin address | `IP '<ip>': <errType>` |
| [x] | imperative | `scope.locations.isAny = true` cannot be combined with a non-empty `locations` | `while 'isAny' is set to true, it cannot be combined with other location scope fields` |
| [x] | imperative | `scope.locations.isAny = false` requires at least one location | `'isAny' set to false requires at least one location in the scope` |
| [x] | imperative | `scope.locations.locations` max 1000 entries | `exceeded max scope items for entity type location` |
| [x] | impossible | Every country code must exist in the location table | `location '<code>' not found` |

Every `isAny` row is imperative rather than `Conflicting`, for two reasons: `isAny` is a
**boolean whose `false` value carries meaning** (not mere presence), and an **empty array
alongside `isAny: true` is explicitly allowed** — it round-trips from the GET "any" output
(TW-46445). `Conflicting(is_any, users)` would reject the legal empty-array form.

The max-1000 rows are list-length checks; `listvalidator.SizeAtMost(1000)` at the attribute
level would be the cleaner home for them than `ValidateConfig`.

### Scope entity existence

| # | Category | Validation | Message |
|---|---|---|---|
| [x] | impossible | Every user in `scope.users.users` must exist and belong to the caller's tenant | `ErrUserNotFoundOrWrongTenant` |
| [x] | impossible | Every user group must exist and belong to the tenant | `ErrUserGroupNotFoundOrWrongTenant` |
| [x] | impossible | Every device group entity id must resolve | `device group entity id '<id>' not found` |

## 3. Pre-login rules (`authenticationState = "unauthenticated"`)

Every row is conditioned on the **value** of `authentication_state`, so none is declarative.
This block is the strongest argument for `ValidateConfig` on this resource.

| # | Category | Validation | Message |
|---|---|---|---|
| [x] | imperative | `scope` may not carry any concrete condition | `scope cannot be set when authenticationState is 'unauthenticated'. Pre-login rules apply to all users with no scope conditions.` |
| [x] | imperative | `mode` may not be `monitor` | `Monitor mode is not allowed for pre-login rules. Use 'active' or 'disabled'.` |
| [x] | imperative | Must scope at least one saas app, `saas.accessMode = any`, or `applicationGroups` | `A pre-login rule must scope at least one saas application, set saas.accessMode to 'any', or set applicationGroups.` |
| [x] | imperative | `applications.private` / `nonWeb` / `localDesktop` must be `none`; `nonWeb.allowManualConnection` must be false | `Only saas applications and applicationGroups can be configured when authenticationState is 'unauthenticated'. Omit private, localDesktop, and nonWeb.` |
| [x] | imperative | `applications.tenantConditions` and `saas.specific.webClassifications` are forbidden | `webClassifications and tenantConditions are not allowed when authenticationState is 'unauthenticated'.` |
| [x] | imperative | `access.action` may not be `prompt` | `access.action must be 'allow' or 'block' for pre-login rules; 'prompt' is not allowed.` |
| [x] | imperative | `access.action` may not be `redirect` | `access.action must be 'allow' or 'block' for pre-login rules; 'redirect' is not allowed.` |
| [x] | imperative | No `access` field other than `action` may be set | `Only access.action may be set for pre-login rules; access controls (...) are not allowed.` |
| [x] | imperative | `loginControls` forbidden entirely | `loginControls are not allowed for pre-login rules.` |
| [x] | imperative | `dataControls` forbidden entirely | `dataControls are not allowed for pre-login rules.` |
| [x] | imperative | `tracking.logLevel` must be `off` | `logLevel must be 'off' for pre-login rules.` |
| [x] | imperative | No tracking field other than `logLevel` and a false `sessionRecording` | `For pre-login rules, tracking may only set logLevel to 'off' and sessionRecording to false.` |

## 4. Applications

| # | Category | Validation | Message |
|---|---|---|---|
| [x] | **declarative** | At least one segment must be configured | `applications: must configure at least one segment (saas, private, nonWeb, localDesktop, applicationGroups, or externalDynamicLists)` |
| [x] | imperative | `saas.accessMode = specific` requires `saas.specific` | `saas: accessMode 'specific' requires the 'specific' object` |
| [x] | imperative | `saas.specific` only allowed when `accessMode = specific` | `saas: 'specific' object is only allowed when accessMode is 'specific'` |
| [x] | imperative | Same pair for `private` | `private: ...` |
| [x] | imperative | Same pair for `nonWeb` | `nonWeb: ...` |
| [x] | imperative | `nonWeb.allowManualConnection` cannot be true when `accessMode = none` | `nonWeb: allowManualConnection cannot be true when accessMode is 'none'` |
| [x] | imperative | Same pair for `localDesktop` | `localDesktop: ...` |
| [x] | imperative | Same pair for `applicationGroups` | `applicationGroups: ...` |
| [x] | imperative | Same pair for `externalDynamicLists` | `externalDynamicLists: ...` |
| [x] | impossible | Every application id must exist in the tenant | `<segment> application with ID <id> not found` |
| [x] | impossible | Every application group id must exist | `<segment> application group with ID <id> not found` |
| [x] | impossible | Every external dynamic list id must exist | — |
| [x] | impossible | `localDesktop.accessMode = any` is feature-flag gated | `ErrMsgLocalDesktopAnyNotAvailable` |

`AtLeastOneOf(saas, private, non_web, local_desktop, application_groups, external_dynamic_lists)`
covers the first row exactly — it is pure presence across six sibling paths.

The nine `accessMode`/`specific` pairs are the classic near-miss: they look like
`RequiredTogether(access_mode, specific)`, but `access_mode` is always set, so
`RequiredTogether` would demand `specific` on every segment. The condition is on
`access_mode`'s *value*.

### Tenant conditions

| # | Category | Validation | Message |
|---|---|---|---|
| [x] | **declarative** | `tenantConditions` must contain at least one provider section | `applications.tenantConditions must contain at least one provider section` |
| [x] | imperative | Each domain must be a registrable domain, no `www` prefix, lowercase TLD | `applications.tenantConditions.<provider>.domains contains an invalid domain "<d>": ...` |
| [x] | imperative | Slack workspace names: lowercase, digits, hyphens, 1–63 chars | `applications.tenantConditions.slack.workspaceNames contains an invalid workspace name "<w>": ...` |

## 5. Access

All value-conditional on `action`, `mfa_required` or `address_bar_label`.

| # | Category | Validation | Message fragment |
|---|---|---|---|
| [x] | imperative | `userPrompt` only when `action = prompt` | `userPrompt is only valid when action is 'prompt'` |
| [x] | imperative | `userPrompt.durationMinutes` not allowed when `mode = none` | `userPrompt.durationMinutes is not valid when userPrompt.mode is 'none'` |
| [x] | imperative | `customDialogText` only when `action = block` | `customDialogText is only valid when action is 'block'` |
| [x] | imperative | `enforceRedirect` required when `action = redirect` | `enforceRedirect is required when action is 'redirect'` |
| [x] | imperative | `enforceRedirect` only when `action = redirect` | `enforceRedirect is only valid when action is 'redirect'` |
| [x] | imperative | `enforceRedirect.url` must be a valid http or https URL | `enforceRedirect.url must be a valid http or https URL` |
| [x] | imperative | `enforceRedirectDialogText` only when `action = redirect` | `enforceRedirectDialogText is only valid when action is 'redirect'` |
| [x] | imperative | `authenticationDurationMinutes` only when `mfaRequired = true` | `authenticationDurationMinutes is only valid when mfaRequired is true` |
| [x] | imperative | `openInPrismaBrowser.autoRedirectToPrismaBrowser` requires `redirectToPrismaBrowser = true` | `... requires redirectToPrismaBrowser to be true` |
| [x] | imperative | `customLabel` requires `addressBarLabel = custom` | `customLabel requires addressBarLabel to be 'custom'` |
| [x] | imperative | `customLabel` required when `addressBarLabel = custom` | `customLabel is required when addressBarLabel is 'custom'` |

The last two together look like `RequiredTogether(custom_label, address_bar_label)`, but
that is wrong: `address_bar_label` may legally be set to `default` with no `custom_label`.
Both directions hinge on the literal value `custom`.

## 6. Login controls

| # | Category | Validation | Message |
|---|---|---|---|
| [x] | **declarative** | `loginControls` must contain at least one non-null control | `loginControls must contain at least one non-null control` |

`AtLeastOneOf(form_login, passkey_login, idp_login, social_login)`.

### Shared login `userPrompt` (`userprompt.go:76-90`)

Folded into each control's error list, so these surface inside `invalid <control>: ...`.

| # | Category | Validation | Message fragment |
|---|---|---|---|
| [x] | imperative | `durationMinutes` not allowed when `mode = none` | `userPrompt.durationMinutes is not valid when userPrompt.mode is 'none'` |
| [x] | imperative | `durationMinutes = "0"` rejected for a **login** prompt (data controls still accept `"0"`) | `userPrompt.durationMinutes '0' is not valid for a login prompt; the shortest supported window is '10' (10 minutes)` |

The `"0"` asymmetry is real and easy to trip: the same `durationMinutes` enum is shared
with data controls, where `"0"` ("Once") is legal. Only login controls reject it.

### `formLogin` (`form_login_control.go:225-278`)

| # | Category | Validation | Message fragment |
|---|---|---|---|
| [x] | imperative | `domains` required when `action` is `allowSpecificDomains`/`blockSpecificDomains` | `domains are required when action is ...` |
| [x] | imperative | `domains` forbidden when `action` is `allowAll`/`blockAll` | `domains are not allowed when action is ...` |
| [x] | imperative | Each domain, **after normalization**, ≤ 255 runes | `domains entry "<d>" is longer than 255 characters` |
| [x] | imperative | Each domain `@`-prefixed, with a TLD, no label ending `www` before the final two | `domains entry "<d>" is not a valid domain: expected '@' followed by a domain with a top-level domain (e.g. @company.com) and no label ending in "www" before the final two labels` |
| [x] | imperative | `customDialogText` forbidden when `action = allowAll` | `customDialogText is not allowed when action is 'allowAll'` |
| [x] | imperative | `userPrompt` forbidden when `action = allowAll` | `userPrompt is not allowed when action is 'allowAll'` |
| [x] | imperative | `mfaRequired = true` forbidden when `action = blockAll` | `mfaRequired is not allowed when action is 'blockAll'` |
| [x] | imperative | `accountProtection = true` forbidden when `action = blockAll` | `accountProtection is not allowed when action is 'blockAll'` |
| [x] | imperative | `sharedAccountProtection = true` requires `accountProtection = true` | `sharedAccountProtection requires accountProtection=true` |

The length cap is measured **after** `normalizeFormLoginDomain`, which is why it is Go code
and not a schema `maxLength` — a schema cap would measure the raw string and reject values
the console accepts. A provider-side `stringvalidator.LengthAtMost` would have the same
bug; this one must be imperative.

`mfaRequired`/`accountProtection`/`sharedAccountProtection` all test the literal value
`true`, so `false` is always legal and `RequiredTogether`/`Conflicting` cannot express them.

### `passkeyLogin` (`passkey_login_control.go:138-157`)

| # | Category | Validation | Message fragment |
|---|---|---|---|
| [x] | imperative | `mfaRequired = true` forbidden when `action = block` | `mfaRequired is not allowed when action is 'block'` |
| [x] | imperative | `userPrompt` forbidden when `action = allow` | `userPrompt is not allowed when action is 'allow'` |
| [x] | imperative | `customDialogText` forbidden when `action = allow` | `customDialogText is not allowed when action is 'allow'` |
| [x] | impossible | The whole control is feature-flag gated → **403** | `passkeyLogin is not available for this tenant` |

### `idpLogin` (`idp_login_control.go:196-245`)

| # | Category | Validation | Message fragment |
|---|---|---|---|
| [x] | imperative | `providers` required when `action` is `allowSpecific`/`blockSpecific` | `providers are required when action is ...` |
| [x] | imperative | `providers` forbidden when `action` is `allowAll`/`blockAll` | `providers are not allowed when action is ...` |
| [x] | imperative | Each provider, **after trimming**, within `idpProviderMaxLength` | `providers entry "<d>" is longer than <n> characters` |
| [x] | imperative | Each provider a bare domain, no label ending `www` before the final two | `providers entry "<d>" is not a valid domain: expected a domain (e.g. okta.com) ...` |
| [x] | imperative | No duplicates **after trim + lowercase** | `providers entry "<d>" duplicates an earlier entry; domains are compared after trimming whitespace and lowercasing` |
| [x] | imperative | `userPrompt` forbidden when `action = allowAll` | `userPrompt is not allowed when action is 'allowAll'` |
| [x] | imperative | `customDialogText` forbidden when `action = allowAll` | `customDialogText is not allowed when action is 'allowAll'` |

Note the dedup is normalized, so `["Okta.com", " okta.com "]` is a duplicate. A schema
`uniqueItems` would not catch it.

### `socialLogin` (`social_login_control.go:255-300`)

| # | Category | Validation | Message fragment |
|---|---|---|---|
| [x] | imperative | `providers` required when `action = blockSpecific` | `providers are required when action is 'blockSpecific'` |
| [x] | imperative | `providers` forbidden when `action = allowAll` | `providers are not allowed when action is 'allowAll'` |
| [x] | imperative | `googleAllowedDomains` only when `"google"` ∈ `providers` | `googleAllowedDomains is only allowed when 'google' is in providers` |
| [x] | imperative | Each entry `@`-prefixed and ≥ 2 chars | `googleAllowedDomains entry "<d>" must be an @-prefixed domain` |
| [x] | imperative | Each entry a fully qualified Google Workspace domain | `googleAllowedDomains entry "<d>" must be an @-prefixed fully qualified domain name, for example @company.com` |
| [x] | imperative | `userPrompt` forbidden when `action = allowAll` | `userPrompt is not allowed when action is 'allowAll'` |
| [x] | imperative | `customDialogText` forbidden when `action = allowAll` | `customDialogText is not allowed when action is 'allowAll'` |
| [x] | imperative | `mfaRequired = true` forbidden when `action = blockSpecific` | `mfaRequired is not allowed when action is 'blockSpecific'` |

`googleAllowedDomains` is conditioned on **list membership**, which no path-expression
validator can express.

## 7. Data controls

| # | Category | Validation | Message |
|---|---|---|---|
| [x] | **declarative** | `dataControls` must contain at least one non-null control | `dataControls must contain at least one non-null control` |
| [x] | imperative | `dlpProfileId` cannot be set without inline data controls | `dlpProfileId cannot be set without inline data controls` |
| [x] | n/a | `dataControls.dlpProfile` is read-only | `dataControls.dlpProfile is a read-only field and cannot be set on requests` |

### Validation happens in two places

Each control has a `Validate<X>Input` function that runs in `ValidateRequest`, **and** a
`ToDBO` conversion that runs later during apply and can also reject. The `ToDBO` errors are
the ones my first pass missed: they include every feature-flag gate and every
enum-to-internal mapping failure. Rows below are tagged with which stage they come from.

### `clipboard` (`clipboard_control.go:90-158`)

| # | Category | Validation | Message | Stage |
|---|---|---|---|---|
| [x] | imperative | At least one of `dataIn.active` / `dataOut.active` must be **true** | `at least one of dataIn.active or dataOut.active must be true` | Validate |
| [x] | imperative | When `active = false`, none of `action`, `excludeOmnibox`, `excludeElements`, `userPrompt`, `customDialogText` may be set | `<dataIn\|dataOut> fields are not allowed when active is false` | Validate |
| [x] | imperative | `action` required when `active = true` | `<name>.action is required when active is true` | Validate |
| [x] | imperative | `excludeOmnibox` only when `action = block` | `<name>.excludeOmnibox is only allowed when action is block` | Validate |
| [x] | imperative | `excludeElements` only on `dataOut` | `<name>.excludeElements is only allowed for dataOut` | Validate |
| [x] | imperative | `excludeElements` only when `action = block` | `<name>.excludeElements is only allowed when action is block` | Validate |
| [x] | imperative | `dataOut.userPrompt` requires `action = block`; `dataIn.userPrompt` requires `action = allow` | `<name>.userPrompt is not allowed when action is <action>` | Validate |
| [x] | imperative | `userPrompt.durationMinutes` not allowed when `mode = none` | `<name>.userPrompt.durationMinutes is not allowed when mode is 'none'` | Validate |
| [x] | imperative | `userPrompt.durationMinutes` only when `mode = adminApproval` | `<name>.userPrompt.durationMinutes is only valid when mode is 'adminApproval'` | Validate |
| [x] | impossible | `excludeElements` is feature-flag gated | `excludeElements is not available` | ToDBO |

The prompt rule is **direction-asymmetric** and my first pass stated it vaguely. `dataOut`
allows a prompt only on `block` (bypass unlocks a blocked copy-out); `dataIn` allows one
only on `allow` (prompt before an allowed paste-in). Getting this backwards is an easy
practitioner mistake and a good candidate for client-side rejection.

### `fileProtection` (`file_protection_validation.go`)

| # | Category | Validation | Message | Stage |
|---|---|---|---|---|
| [x] | **declarative** | At least one of `fileDownload` / `fileUpload` | `at least one of fileDownload or fileUpload must be present` | Validate |
| [x] | **declarative** | `fileTypeFilter` needs `predefinedTypes` or `customExtensions` | `<name>.fileTypeFilter: at least one of predefinedTypes or customExtensions is required` | Validate |
| [x] | n/a | `fileDownload.cloudStorageProviderName` is read-only | `<name>.cloudStorageProviderName is a read-only field and cannot be set on requests` | Validate |
| [x] | imperative | `allowOpenOutsideBrowser = true` only when `action = useInPrismaBrowserOnly` | `<name>.allowOpenOutsideBrowser is only valid when action is 'useInPrismaBrowserOnly'` | Validate |
| [x] | imperative | `cloudStorageProvider` required (and non-empty) when `action = saveToOrganizationStorage` | `<name>.cloudStorageProvider is required when action is 'saveToOrganizationStorage'` | Validate |
| [x] | imperative | `cloudStorageProvider` only when `action = saveToOrganizationStorage` | `<name>.cloudStorageProvider is only valid when action is 'saveToOrganizationStorage'` | Validate |
| [x] | n/a | Any filter forbidden when `applyOn ≠ specific` | `<name>: filters are not allowed when applyOn is 'any'; set applyOn to 'specific' or remove the filters` | Validate |
| [x] | n/a | At least one filter required when `applyOn = specific` | `<name>: at least one filter is required when applyOn is 'specific'` | Validate |
| [x] | imperative | No duplicate `predefinedTypes` | `<name>.fileTypeFilter.predefinedTypes: duplicate entry "<t>"` | Validate |
| [x] | imperative | No duplicate `customExtensions`, **case-insensitive** | `<name>.fileTypeFilter.customExtensions: duplicate entry "<e>" (case-insensitive)` | Validate |
| [x] | imperative | No duplicate `fileSha256Filter.hashes`, **case-insensitive** | `<name>.fileSha256Filter.hashes: duplicate entry "<h>" (after lowercase normalization)` | Validate |
| [x] | imperative | `before*.userPrompt` (mode ≠ none) forbidden when `action = block` | `<name>.<beforeDownload\|beforeUpload>.userPrompt is not allowed when action is 'block'` | Validate |
| [x] | imperative | `customDialogText` only when `action = block` **or** a non-none `userPrompt` is defined | `<name>.customDialogText is only allowed when action is 'block' or a userPrompt is defined` | Validate |
| [x] | imperative | `before*.userPrompt.durationMinutes` not allowed when `mode = none` | `<name>.<before>.userPrompt.durationMinutes is not allowed when mode is 'none'` | Validate |
| [x] | imperative | `before*.userPrompt.durationMinutes` only when `mode = adminApproval` | `<name>.<before>.userPrompt.durationMinutes is only valid when mode is 'adminApproval'` | Validate |

The `applyOn` rows stay **n/a** — the attribute is excluded from the schema. But note the
consequence, confirmed by probe: the server treats absent `applyOn` as `any`, so **any
filter the provider sends is rejected** unless something sets `applyOn: "specific"`. That is
what `setFileProtectionApplyOn` in `body.go` exists for; it is the only reason filters work
at all.

`customDialogText`'s rule is a three-way condition (`action = block` OR a non-none prompt
exists), which is beyond any declarative validator.

### `maliciousFileProtection` (`malicious_file_protection_control.go:50-112`)

| # | Category | Validation | Message |
|---|---|---|---|
| [x] | imperative | Nine fields individually forbidden when `action = disable`: `detectionAction`, `provider`, `scanConfigurationId`, `scanDownloads`, `scanUploads`, `blockOnScanError`, `blockOversizedFiles`, `blockUnsupportedFileTypes`, `customDialogText` | `<field> is not allowed when action is disable` |
| [x] | imperative | `detectionAction` required when `action = enable` | `detectionAction is required when action is enable` |
| [x] | imperative | `provider` required when `action = enable` | `provider is required when action is enable` |
| [x] | imperative | At least one of `scanDownloads` / `scanUploads` must be **true** | `at least one of scanDownloads or scanUploads must be true` |
| [x] | imperative | `scanConfigurationId` required and non-empty for `opswatMetaDefenderCore`, `yazamtech`, `votiro` | `scanConfigurationId is required for provider "<p>"` |
| [x] | imperative | `scanConfigurationId` forbidden for every other provider (e.g. `advancedWildFire`) | `scanConfigurationId is not allowed for provider "<p>"` |
| [x] | imperative | `blockOnScanError` forbidden when `detectionAction = detectOnly` | `blockOnScanError is not allowed when detectionAction is detectOnly` |
| [x] | imperative | `blockOversizedFiles` forbidden when `detectionAction = detectOnly` | `blockOversizedFiles is not allowed when detectionAction is detectOnly` |
| [x] | imperative | `blockUnsupportedFileTypes` forbidden when `detectionAction = detectOnly` | `blockUnsupportedFileTypes is not allowed when detectionAction is detectOnly` |

The provider→`scanConfigurationId` split is a **fixed list in the handler**
(`providerRequiresProfile`), not a tenant lookup — so it is imperative, not impossible.
This answers the open question from the first pass.

### `screenshot` (`screenshot.go:45-80`)

| # | Category | Validation | Message |
|---|---|---|---|
| [x] | imperative | `userPrompt` only when `action = allow` | `userPrompt is only valid when action is 'allow'` |
| [x] | imperative | `userPrompt.durationMinutes` only when `mode = adminApproval` | `userPrompt.durationMinutes is only valid when userPrompt.mode is 'adminApproval'` |
| [x] | imperative | `action = allowSpecific` requires `allowBrowserSnippingTool` or `allowSpecificScreenShareApps` to be **true** | `action 'allowSpecific' requires at least one of allowBrowserSnippingTool or allowSpecificScreenShareApps to be true` |
| [x] | imperative | `allowedApplicationIds` non-empty when `allowSpecificScreenShareApps = true` | `allowedApplicationIds is required when allowSpecificScreenShareApps is true` |
| [x] | imperative | `allowBrowserSnippingTool` forbidden unless `action = allowSpecific` | `allowBrowserSnippingTool is only valid when action is 'allowSpecific'` |
| [x] | imperative | `allowSpecificScreenShareApps` forbidden unless `action = allowSpecific` | `allowSpecificScreenShareApps is only valid when action is 'allowSpecific'` |
| [x] | imperative | `allowedApplicationIds` non-empty forbidden unless `action = allowSpecific` | `allowedApplicationIds is only valid when action is 'allowSpecific'` |
| [x] | impossible | Each `allowedApplicationIds` entry must exist | — |

### `webpageWatermarking` (`watermark_control.go:45-150`)

| # | Category | Validation | Message | Stage |
|---|---|---|---|---|
| [x] | imperative | `settings` forbidden when `action ≠ enable` | `settings is not allowed when action is disable` | Validate |
| [x] | imperative | At least one of `showCompanyLogo`, `showTextDetails`, `showQrCode` **true** | `at least one of showCompanyLogo, showTextDetails, showQrCode must be true` | ToDBO |
| [x] | impossible | `showCompanyLogo` is feature-flag gated when set | not-available (403) | ToDBO |
| [x] | impossible | `showTextDetails` is feature-flag gated when set | not-available (403) | ToDBO |
| [x] | impossible | `showQrCode` is feature-flag gated when set | not-available (403) | ToDBO |
| [x] | imperative | `rotationDegrees` must map to a known value | `invalid rotationDegrees value "<v>"` | ToDBO |

**The "at least one true" check runs on the merged value**, not the request: `ToDBO` seeds
each flag from the existing directive before applying the body. So a PUT that sets only
`showCompanyLogo: false` can fail if the stored rule already had the other two false. A
provider-side validator sees only the config and cannot reproduce that — it would have to
be conservative and check only the all-three-false-in-config case.

### `webpageDataMasking` (`webpage_data_masking_control.go:27-120`)

| # | Category | Validation | Message | Stage |
|---|---|---|---|---|
| [x] | imperative | `maskType` forbidden when `action = disable` | `maskType is not allowed when action is disable` | Validate |
| [x] | imperative | `visibleCharacterCount` forbidden when `action = disable` | `visibleCharacterCount is not allowed when action is disable` | Validate |
| [x] | imperative | `userPrompt` forbidden when `action = disable` | `userPrompt is not allowed when action is disable` | Validate |
| [x] | imperative | `visibleCharacterCount` forbidden when `maskType = maskAll` | `visibleCharacterCount is not allowed when maskType is maskAll` | Validate |
| [x] | imperative | `visibleCharacterCount` forbidden when `maskType` is unset | `visibleCharacterCount is not allowed when maskType is unset` | Validate |
| [x] | imperative | `userPrompt.durationMinutes` only when `mode = adminApproval` | `userPrompt.durationMinutes is only valid when userPrompt.mode is 'adminApproval'` | Validate |
| [x] | imperative | `visibleCharacterCount` must parse as an integer | `cannot parse visibleCharacterCount "<v>"` | ToDBO |

### `readOnlyWebpage` / form submission (`form_submission_control.go:32-100`)

| # | Category | Validation | Message | Stage |
|---|---|---|---|---|
| [x] | imperative | `allowLoginForms` forbidden when `action = disable` | `allowLoginForms is not allowed when action is disable` | Validate |
| [x] | imperative | `customDialogText` forbidden when `action = disable` | `customDialogText is not allowed when action is disable` | Validate |
| [x] | imperative | `userPrompt` forbidden when `action = disable` | `userPrompt is not allowed when action is disable` | Validate |
| [x] | imperative | `userPrompt.durationMinutes` only when `mode = adminApproval` | `userPrompt.durationMinutes is only valid when userPrompt.mode is 'adminApproval'` | Validate |
| [x] | impossible | A non-none `userPrompt` is feature-flag gated, unless it exactly matches the stored one | `userPrompt is not available for this tenant` | ToDBO |

### `livePageScanning` (`live_page_scanning_control.go:50-95`)

| # | Category | Validation | Message | Stage |
|---|---|---|---|---|
| [x] | imperative | `customDialogText` forbidden when `action = disable` | `customDialogText is not allowed when action is disable` | Validate |
| [x] | imperative | `oauthProtection` forbidden when `action = disable` | `oauthProtection is not allowed when action is disable` | Validate |
| [x] | impossible | `oauthProtection` is feature-flag gated, unless it matches the stored value | `oauthProtection is not available for this tenant` | ToDBO |

### `typingGuard` / sanitizing content (`sanitizing_content_control.go:29-48`)

| # | Category | Validation | Message |
|---|---|---|---|
| [x] | imperative | `userPrompt` forbidden when `action = disable` | `userPrompt is not allowed when action is disable` |
| [x] | imperative | `customDialogText` forbidden when `action = disable` | `customDialogText is not allowed when action is disable` |
| [x] | imperative | `userPrompt.durationMinutes` only when `mode = adminApproval` | `userPrompt.durationMinutes is only valid when userPrompt.mode is 'adminApproval'` |

### `print` (`print_control.go:28-45`)

| # | Category | Validation | Message |
|---|---|---|---|
| [x] | imperative | `userPrompt` forbidden when `action = block` | `userPrompt is not allowed when action is block` |
| [x] | imperative | `userPrompt.durationMinutes` only when `mode = adminApproval` | `userPrompt.durationMinutes is only valid when userPrompt.mode is 'adminApproval'` |

### `genAIPrompt` (`gen_ai_prompt_control.go:28-34`)

| # | Category | Validation | Message |
|---|---|---|---|
| [x] | imperative | `customDialogText` forbidden when `action = allow` | `customDialogText is not allowed when action is allow` |

### `webUserInteraction` / element removal (`webpage_element_removal.go:26-35`)

| # | Category | Validation | Message |
|---|---|---|---|
| [x] | imperative | `selectors` required and non-empty when `action = enable` | `selectors is required and must not be empty when action is enable` |
| [x] | imperative | `selectors` must be empty when `action = disable` | `selectors must be empty when action is disable` |

### Controls missed entirely in the first pass

These nine were not in the original catalogue. Schema presence checked against
`internal/generated/resource_access_and_data_rule/`.

**In the schema — real provider surface:**

| # | Category | Control | Validation | Message |
|---|---|---|---|---|
| [x] | — | `camera` | plain allow/block; no cross-field rules | — |
| [x] | — | `microphone` | plain allow/block; no cross-field rules | — |
| [x] | impossible | `developer_tools_on_web_pages` | whole control feature-flag gated → **403** | `developerToolsOnWebPages is not available for this tenant` |

`developer_tools_on_web_pages` **is in the schema**, so a practitioner can configure it and
get a 403 on a tenant without the flag. Nothing client-side can prevent that.

**Not in the schema — n/a:**

`share_with_ai_assistant`, `user_agent`, `custom_http_header` and `webpage_element_control`
are all absent from the generated schema (`x-internal`, stripped from the prod bundle). Their
validations are unreachable and need no provider work. Recorded here only so a future spec
refresh that exposes them has the rules to hand:

| Control | Validation (if ever exposed) |
|---|---|
| `userAgent` | `additionalComponent` forbidden when `mode = default`; required when `mode = custom`; whole control FF-gated |
| `customHttpHeader` | `customHeaderName`/`customHeaderValue` forbidden when `mode = default`; both required when `mode = custom`; whole control FF-gated |
| `webpageElementControl` | `injectedJS` required when `action = enable`, must be empty when `action = disable`; whole control FF-gated |
| `shareWithAiAssistant` | plain allow/block; whole control FF-gated |

### Data-controls tally

`data_controls` is the bulk of this resource, and the bulk of the work:

| Control | Rules | Of which client-checkable |
|---|---|---|
| `file_protection` | 16 | 13 (2 n/a `applyOn`, 1 n/a read-only) |
| `malicious_file_protection` | 9 | 9 |
| `clipboard` | 10 | 9 (1 FF-gated) |
| `screenshot` | 8 | 7 (1 needs id existence) |
| `webpage_data_masking` | 7 | 7 |
| `webpage_watermarking` | 6 | 2 (3 FF-gated, 1 merge-dependent) |
| `read_only_webpage` | 5 | 4 (1 FF-gated) |
| `live_page_scanning` | 3 | 2 (1 FF-gated) |
| `typing_guard` | 3 | 3 |
| `print` | 2 | 2 |
| `web_user_interaction` | 2 | 2 |
| `gen_aiprompt` | 1 | 1 |
| `camera`, `microphone` | 0 | 0 |
| `developer_tools_on_web_pages` | 1 | 0 (FF-gated) |
| top-level (`dlpProfileId`, at-least-one, read-only) | 3 | 2 |
| **total** | **76** | **63** |

Up from the 42 the first pass recorded. The three sources of the difference: the `ToDBO`
stage was not read at all (that is where every feature-flag gate and every parse failure
lives), nine controls were skipped, and several rules I recorded as one row are actually
several distinct checks — `maliciousFileProtection`'s "nine fields forbidden when disable"
is nine separate rejections with nine different messages.

## 8. Tracking

| # | Category | Validation | Message |
|---|---|---|---|
| [x] | imperative | `logLevel` cannot be `off` when `sessionRecording` is enabled | `logLevel cannot be 'off' when session recording is enabled` |
| [x] | imperative | `shouldLogQueryParams` only when `logLevel = on` | `shouldLogQueryParams is only applicable when logLevel is 'on'` |
| [x] | imperative | `evidenceType` only when `logLevel = enhanced` | `evidenceType is only applicable when logLevel is 'enhanced'` |
| [x] | imperative | `shouldLogSpaNavigationEvents` not applicable when `logLevel = off` | `... is not applicable when logLevel is 'off'` |
| [x] | imperative | `shouldLogGenAiPrompt` only when `logLevel` is `on`/`enhanced` | `... is only applicable when logLevel is 'on' or 'enhanced'` |
| [x] | imperative | `dataSnippet`/`evidenceStorage` only when `logLevel` is `on`/`enhanced` | `... are only applicable when logLevel is 'on' or 'enhanced'` |
| [x] | imperative | `shouldLogGenAiPrompt` requires `dataControls.genAIPrompt` | `tracking.shouldLogGenAiPrompt requires dataControls.genAIPrompt` |
| [x] | imperative | `dataSnippet`/`evidenceStorage` not applicable when `access.action = block` | `... are not applicable when access.action is 'block'` |
| [x] | imperative | `dataSnippet`/`evidenceStorage` require a data profile or inline content | `... require a linked data profile (dlpProfileId) or inline content` |

The cross-tree row (`tracking.shouldLogGenAiPrompt` → `data_controls.gen_ai_prompt`) is
one-directional, so `RequiredTogether` is wrong: `genAIPrompt` without the tracking flag is
legal. It is also the one boolean the acceptance suite has never exercised.

## 9. DLP detection confidence — all n/a

| # | Category | Validation | Message |
|---|---|---|---|
| [ ] | n/a | `dlp.detectionConfidence` requires `dataControls.dlpProfileId` | `dlp.detectionConfidence requires dataControls.dlpProfileId` |
| [ ] | n/a | Not supported on a block rule | `dlp.detectionConfidence is not supported for a block rule, ...` |
| [ ] | n/a | Only for on-device data profiles | `dlp.detectionConfidence is supported only for on-device data profiles. ...` |

`detection_confidence` does not exist in the generated schema, so the provider can never
send the `dlp` envelope. If it is ever added, the first two rows become imperative and the
third stays impossible (the cloud-vs-on-device split is read from the profile's server-side
metadata).

## 10. Protected-content compatibility

| # | Category | Validation | Message |
|---|---|---|---|
| [ ] | impossible | A `notSupported` control for the selected data profile is always rejected | `the selected data profile is not compatible with one or more of the configured data controls` |
| [ ] | impossible | A `contentAgnostic` control is rejected unless grandfathered | same message |

Both need the linked profile's classification (`pab` tag → on-device, otherwise cloud),
which only the server holds. Grandfathering additionally depends on the rule's prior state.
Note `bypassDlpProfileValidation` is also absent from the schema.

## 11. Positioning (PUT only)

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

"A rule cannot be its own anchor" is imperative but needs care: on create the rule's own
`id` is unknown at validate time, so the check only has meaning on update, where config
validation cannot see prior state either. Treat it as low value.

## 12. Other

| # | Category | Validation | Message |
|---|---|---|---|
| [ ] | impossible | Controls not enabled for the tenant's licence → **403** | `one or more controls in this rule are not enabled for your license` |
| [ ] | impossible | Concurrent write on the same rule → **409** | `Rule is being modified by another request, please retry` |
| [ ] | impossible | The default rule cannot be deleted | `Cannot delete default rule` |
| [ ] | n/a | Duplicate JSON keys in the body are rejected | — |
| [ ] | impossible | Guarded (controls-visibility) fields rejected when the tenant lacks the flag | — |

Duplicate JSON keys are n/a because the provider serialises from a Go struct and cannot
emit a duplicate key.

---

## Summary

| Category | Count (approx.) |
|---|---|
| declarative | 6 |
| imperative | ~150 |
| impossible | ~30 |
| n/a | ~14 |

`data_controls` alone accounts for 76 of these — more than the rest of the resource
combined. See the data-controls tally in section 7.

Only six validations fit `resourcevalidator`, and all six are the same shape —
`AtLeastOneOf` over sibling paths:

1. `applications`: at least one segment
2. `applications.tenant_conditions`: at least one provider section
3. `login_controls`: at least one non-null control
4. `data_controls`: at least one non-null control
5. `data_controls.file_protection`: `file_download` or `file_upload`
6. `data_controls.file_protection.*.file_type_filter`: `predefined_types` or `custom_extensions`

Everything else is conditioned on a value rather than on presence, which is what
`ConfigValidators` cannot see. That is the whole story of this resource: it is an
action-discriminated model, where almost every rule reads "field X is only meaningful when
`action` is Y".

### Implementation status

**Done** — `internal/provider/resources/accessanddatarule/validations.go` + `validations_test.go`:

- Scope (18 rows), by wiring `shared.ValidateScope` into a new `ValidateConfig`.
- The six "at least one of" rows: `applications` segments, `applications.tenant_conditions`
  providers, `login_controls`, `data_controls`, `file_protection` directions, and
  `file_type_filter` lists (both directions).

**Correction discovered while implementing.** Only one of those six is declarative.
`resourcevalidator.AtLeastOneOf` reports an error whenever every listed path is null and
has **no concept of the parent being absent**, so it is only safe under a `Required`
parent. `applications` is the one such parent; `login_controls`, `data_controls`,
`tenant_conditions` and `file_protection` are all `Optional`, and a validator over their
children would reject a configuration that simply omits the block. Those five are now
parent-guarded checks in `ValidateConfig` instead. Revised tally: **1 declarative, 5
imperative** where the catalogue said 6 declarative.

**Also done** — the pre-login matrix (12 rows), the `applications`
`access_mode`/`specific` pairs (7 rows plus `allow_manual_connection`), `access` (11 rows)
and `tracking` (8 rows), all in the same `validations.go`.

Two findings from implementing those:

- `tracking.should_log_spa_navigation_events` is **not in the schema**, so that row is n/a
  rather than imperative.
- `tracking.log_level` has a fourth value the catalogue missed: `anonymized`. The API
  counts it as neither `on` nor `enhanced`, so every "applicable when log_level is on"
  rule rejects it.

**Also done** — login controls (~30 rows) and data controls, all in the same
`validations.go` (1,447 lines, with 1,973 of tests).

More schema facts that moved rows to n/a:

- `clipboard.*.exclude_elements` is **not in the schema**, so its three rules are
  unreachable.
- `file_protection.*.file_sha256filter` is **not in the schema**, so the hash-duplicate
  rule is unreachable.
- `read_only_webpage` has no `user_prompt`, and `live_page_scanning` has no
  `oauth_protection` — both feature-gated server-side and absent here.
- `cloud_storage_provider` exists only on `file_download`, not `file_upload`.

**Remaining**: the `ExpectError` acceptance smoke tests, and verifying the login- and
data-control rules against the live API — the 60-probe run predates them.

Everything marked impossible stays with the server, and the n/a rows need no work unless
the schema grows the attribute.
