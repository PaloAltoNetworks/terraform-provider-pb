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
merge and state logic is generic and lives in `internal/core/dryrun.go`; it names no field.

- **Plan.** Every value the configuration leaves out comes from the dry run. A configured value is never
  changed. The request is built from the configuration, not the plan, so removing a line resets it. A rule
  that has not changed since the last apply makes no request (see "Skipping the dry run" below).
- **Config with unknown values** (a reference to a resource not created yet): no dry run, and every
  computed value stays `(known after apply)`. Terraform plans again during apply, when the dry run runs.
  This is why the schema carries no defaults (`scripts/transforms/strip_unreliable_defaults.py`).
- **Apply.** The write's response is the resolved rule; the GET after it is the state. A configured value
  the server stores differently from how it is written (a default it omits, such as
  `data_out = { active = false }` or `mfa_required = false`) stays as written when the GET matches what
  the server promised (`core.Reconcile`).
- **Refresh.** When state and the GET differ, a dry run of the state tells a kept default from a change
  made outside Terraform, which then shows as drift. When they are equal, or the GET is the one already
  checked, no extra request is made.
- **Import** has nothing to keep, so a configured default the server omits shows one update that changes
  nothing on the server.
- **Errors.** Any dry-run failure fails the plan with the server's message, which uses API names
  (`fileProtection.fileDownload`, not `data_controls.file_protection.file_download`).

What this changes for practitioners: rule logic is checked by `terraform plan`, not `terraform validate`
(which runs without credentials), and plans need the network.

#### Skipping the dry run for a rule that has not changed

Every apply leaves two fingerprints in private state, which the user never sees and Terraform saves only
at an `apply`:

- `config_sha256`: the request the configuration asks for.
- `read_sha256`: the GET the state was last written from. Priority and section are left out, because state
  holds neither and both change when another rule is inserted or moved.

**Plan.** No dry run when the request built from the configuration still has the recorded fingerprint and
the plan equals the state. The fingerprint is what notices a removed line: Terraform proposes the prior
value for it, so the plan equals the state, but the request changed, so the dry run runs and resets the
value to the server's default.

**Refresh.** No dry run when the GET still has the recorded fingerprint, because the earlier answer ("a kept
default, not drift") still holds. This spares a rule that configures a value the server leaves out
(`data_out = { active = false }`) a request on every plan.

**Without a matching record the provider does what it did before records existed: it dry-runs.** A missing
or unreadable record costs a request, never a wrong plan. A record that cannot be written is a warning.

| Situation | What happens | Until |
| --- | --- | --- |
| After `terraform import` | The refresh records the GET. The plan dry-runs on every plan. | The next apply that changes the rule, even a description. A rule that never changes keeps this cost. |
| The rule changed outside Terraform | The refresh dry-runs and forgets `config_sha256`, so the next plan dry-runs and resets an unconfigured value. | An apply writes both records. A plan alone saves nothing, so every plan repeats it until then. |
| The server returns the rule differently, with no real change | The refresh dry-runs, finds no drift and records the new GET. | The next `terraform apply`, even one that reports "No changes", saves it. |
| A plan with unknown configuration values | No dry run, as before. | Terraform plans again during apply. |
| `terraform plan -refresh=false` | The skip needs the plan to equal the state. | n/a |

What Terraform does with private state, which this relies on, is in
`wiki/decisions/use-the-dry-run-for-plans.md`.

### Rules written inline in a container

A policy's `items` and a section's `rules` hold rules written inline instead of as resources of their own. An
inline rule is this resource's schema without `id`, plus `tf_name` and `position`, which exist only in
Terraform. `inline.go` and `inline_rules.go` do for it what the resource does, with the same pieces:

| | |
| --- | --- |
| `InlineAttributes` | the schema of one inline rule, made by `core.WriteOnly`: write-only, no Computed, and a list wherever the rule has a set (the framework has no write-only sets) |
| `ContentType` | what `placements` holds for a rule: the rule as the server stores it, without its `id` |
| `Inline.Plan` | `ModifyPlan` for one rule: the same dry run, merge and skip, with the records named by `tf_name` |
| `Inline.Writer` | create, update and delete, leaving the two records after each write. A create is sent with `positioning` at the bottom of its container, never an update |
| `Inline.Read` | refresh for one rule |
| `ValidateInline` | `ValidateConfig` for one rule, under its path in the configuration |

The configuration is read as the rule's own model: `core.ConvertRaw` turns what the container's configuration
holds back into the generated schema's type (lists into sets, `tf_name` and `position` dropped, `id` null). A
write sends the request the configuration asks for, which is the one the dry run showed. The dry run is sent
without `positioning`, which does not change what the rule is.

Each rule keeps its own two records in private state, under `core.AppliedKey(key, tf_name)`. A record of a rule
that was removed stays and is never read, because a rule that is new has no prior state to compare with.

#### Mapping the resolved rule to the GET shape

`resolved.go` turns the resolved rule into the GET shape. It holds the permanent shape mapping (ids,
urls, `dlpProfile`, empty description, absent authentication state) and one method per server gap,
each named after the gap and deleted when it is fixed. The gaps are where the dry run echoes the request
instead of resolving it (scope, applications) or renders a section differently from GET (pre-login
access). `validations.go` keeps only the checks that guard those echoed sections, each naming its gap.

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
