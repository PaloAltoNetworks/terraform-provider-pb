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
merge and state logic is generic and lives in `internal/core/dryrun.go`; it names no field. The
sequencing around it (the plan-time dry run, reconciling state after a write, the refresh-time dry run) is
`shared.DryRunRule` in `internal/provider/shared/dryrun.go`, and the four write calls are
`shared.RuleWriter`. This package supplies only its conversions and its `toGetShape`.

- **Plan.** Every value the configuration leaves out comes from the dry run. A configured value is never
  changed. The request is built from the configuration, not the plan, so removing a line resets it.
- **Config with unknown values** (a reference to a resource not created yet): no dry run, and every
  computed value stays `(known after apply)`. Terraform plans again during apply, when the dry run runs.
  This is why the schema carries no defaults (`scripts/transforms/strip_unreliable_defaults.py`).
- **Apply.** The write's response is the resolved rule; the GET after it is the state. A configured value
  the server stores differently from how it is written (a default it omits, such as
  `data_out = { active = false }` or `mfa_required = false`) stays as written when the GET matches what
  the server promised (`core.Reconcile`).
- **Refresh.** When state and the GET differ, a dry run of the state tells a kept default from a change
  made outside Terraform, which then shows as drift. When they are equal, no extra request is made.
- **Import** has nothing to keep, so a configured default the server omits shows one update that changes
  nothing on the server.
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

#### Values the server stores in another form: write the stored form for now

The server rewrites some values when it stores them, and today's dry run returns what was sent, so the response
and the read disagree. The provider does not map these. Until the server fix lands, write the stored form, or
the apply fails with "Provider produced inconsistent result after apply":

- **IPs** in `scope.public_ips` and `scope.private_ips`: write the prefix length, `8.8.8.8/32` and not `8.8.8.8`.
- **SaaS URLs** in `applications.saas.specific.urls`: the provider sends `strict_mode = true`, but the server
  still drops `www.` and lowercases the host, so write them that way.

Once the dry run returns the stored form (the server renders `scope` and `applications` the way GET does),
either form works with no provider change: the write response and the read agree, so `core.Reconcile` keeps
what was written in state. The plan shows the written form, not the stored one.

#### Settings the schema must model

An update is a full replace, so a setting the schema does not model is reset to the server default on every
update, including a description-only change after an import. Every setting the API accepts on this rule is
an attribute. Two behaviours measured on the server decide how a new one is declared:

- **Absent when omitted:** `web_user_interaction.selectors[].action` and
  `live_page_scanning.clipboard_protection`. Both are plain optional, with no default to keep.
- **Always returned:** `tracking.should_log_spa_navigation_events` (false when unset).

`TestAccAccessAndDataRule_addedFieldsSurviveUpdate` guards this: it sets the first two, imports the rule,
makes a description-only update and expects an empty plan with the values still in state.
