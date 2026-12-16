# `pb_access_and_data_rule`

TODO: one sentence on what this resource is.

| | |
| --- | --- |
| Endpoint | `/v1/policy/access-and-data/rules` |
| Resource | `pb_access_and_data_rule` |
| Data source | `pb_access_and_data_rule` (same endpoint, so it lives here) |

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
`resource_test.go` holds the acceptance tests and is in `package accessanddatarule_test`.

The general guide to adding a resource or an attribute is in the repository's
`CONTRIBUTING.md`. What follows is only what is specific to this one.

## What is specific to this resource

### Planning from the server's dry run

Every plan is resolved by the server. `ModifyPlan` sends the configuration with `?dryRun=true` (POST on
create, PUT on update); the server validates the rule and returns it fully resolved, saving nothing. The
merge logic is generic and lives in `internal/core/dryrun.go`; it names no field. The plan-time dry run is
`shared.DryRunRule` in `internal/provider/shared/dryrun.go`, and the four write calls are
`shared.RuleWriter`. This package supplies only its conversions and its `toGetShape`. The dry run plans;
it never decides state.

- **Plan.** Every value the configuration leaves out comes from the dry run. A configured value is never
  changed. The request is built from the configuration, not the plan, so removing a line resets it.
- **Config with unknown values** (a reference to a resource not created yet): no dry run, and every
  computed value stays `(known after apply)`. Terraform plans again during apply, when the dry run runs.
  This is why the schema carries no defaults (`scripts/transforms/strip_unreliable_defaults.py`).
- **Apply.** State is the GET after the write; only the new id is taken from the write's response. A
  configured value the GET does not return as written fails the apply with "Provider produced inconsistent
  result after apply", which is how a server gap shows up.
- **Refresh** is the GET alone. A difference from state is drift.
- **Import** is the GET alone too.
- **Errors.** A rule the server rejects (a 4xx other than authentication, timeout and throttling) fails
  the plan with the server's message, which uses API names (`fileProtection.fileDownload`, not
  `data_controls.file_protection.file_download`). A dry run that could not run (network error, timeout,
  authentication, throttling, a server error) adds a warning instead, and the plan stays as Terraform
  proposed it: computed values are `(known after apply)` and the apply still checks everything
  (`client.IsRejection`).

What this changes for practitioners: rule logic is checked by `terraform plan`, not `terraform validate`
(which runs without credentials), and plans need the network.

#### Mapping the resolved rule to the GET shape

`resolved.go` turns the resolved rule into the GET shape. It holds the permanent shape mapping (ids,
urls, `dlp.profile`, empty description, absent authentication state) and one method per server gap,
each named after the gap and deleted when it is fixed. The gaps are where the dry run echoes the request
instead of resolving it (scope, applications) or renders a section differently from GET (pre-login
access). `validations.go` keeps only the checks that guard those echoed sections, each naming its gap.

#### Temporary: empty SaaS lists (TW-58085)

GET returns an unset `applicationIds`, `urls` or `webClassifications` of a specific SaaS segment as `[]`, which
writes and the provider's validation reject (TW-57646). `emptysaaslists.go` turns an empty one into null, on
every read and on every write response, so an import generates no `= []`. It is deleted, with the two call
lines marked TW-58085 in `client.go` and `resolved.go`, once GET omits unset lists. TW-58085 says how to check.

`setFileProtectionApplyOn` in `body.go` is the one place the provider reaches inside a control: an
omitted `applyOn` is rejected alongside filters, so the request sets it. It goes when the server derives
`applyOn` from the filters.

#### Values the server leaves out of the GET

The API leaves some accepted values out of its responses. Each is handled in one of three ways, and each goes
when its ticket is fixed:

- **Decoded back** (`omitted.go`), where a missing value can mean only one thing. These attributes are
  Optional+Computed with no default, so an unset one plans the same decoded value from the dry run.
  - `false` for `tracking.should_log_query_params` at `log_level` `off`, `anonymized` or `enhanced` (TW-51908).
    Not on a pre-login rule, which rejects every tracking field but `log_level = "off"` and
    `session_recording = false`.
  - `false` for `access.mfa_required` (TW-61015 for pre-login rules, TW-58927 for the predefined rules).
  - `false` for the `form_login`, `passkey_login` and `social_login` booleans (TW-61023).
  - `{ active = false }` for a missing clipboard direction, `data_in` or `data_out` (TW-61026).
- **Merged from the plan** (`keepOmittedValuesForOpenInPrismaBrowser` and `keepOmittedValuesForBeforeFilesActions` in `omitted.go`), for blocks
  the GET drops whole, which is also what it returns for an unset block, so a decode cannot tell the two apart.
  The block is taken from the plan or prior state and the GET is merged into it: a value the GET returns wins,
  so drift shows, and a value it leaves out falls back to the plan, unless the plan value is still unknown.
  Only a block with `redirect_to_prisma_browser = false` or `mfa_required = false` is filled in: for `true` the
  server returns the block, so a missing one means it was turned off outside Terraform and shows as drift. An
  import, with no configuration, reads the block as absent.
  - `access.open_in_prisma_browser = { redirect_to_prisma_browser = false }` (TW-61027).
  - `before_download`/`before_upload = { mfa_required = false }` (TW-61016).
- **Kept from the configuration** (`keepTrackingFlagsFromConfiguration` in `omitted.go`): `tracking.data_snippet`
  and `tracking.evidence_storage = false` (TW-51908). The GET leaves them out, but they are not decoded back,
  because a tenant without the DLP tracking feature rejects them even as `false` (403), and a filled-in
  `false` is sent back on the next write. Kept only when the plan or prior state holds them, never on a
  pre-login rule.
- **Rejected at plan** (`schema.go`, `validations.go`), where the GET cannot tell the value apart from unset
  or the value has no effect.
  - `description = ""`: the GET returns `""` for both, and state maps `""` to null (TW-61036).
  - `access.webpage_frame.text = ""`: the GET leaves it out (TW-61037).
  - `auto_redirect_to_prisma_browser` or `custom_dialog_text` alongside `redirect_to_prisma_browser = false`,
    where they have no effect and the server drops them (TW-61028).

#### Values the server stores in another form: write the stored form for now

The server rewrites some values when it stores them, and today's dry run returns what was sent, so the response
and the read disagree. The provider does not map these. Until the server fix lands, write the stored form, or
the apply fails with "Provider produced inconsistent result after apply":

- **IPs** in `scope.public_ips` and `scope.private_ips`: write the prefix length, `8.8.8.8/32` and not `8.8.8.8`.
- **SaaS URLs** in `applications.saas.specific.urls`: the provider sends `strict_mode = true`, but the server
  still drops `www.` and lowercases the host, so write them that way.
