# Contributing

This provider is built on a small framework in `internal/core`, so that every
resource has the same shape and adding one is a matter of filling in a known set
of files rather than inventing a structure.

Read this before adding a resource or an attribute.

## Layout

```
cmd/pbgen/                 the scaffolding CLI, and its templates
internal/
  core/                    shared machinery — a library, not a framework
    lifecycle.go           helpers the CRUD methods call: Configure, diagnostics,
                           state writing with an unknown-value check
    schema.go              schema override helpers (Optional, UseStateForUnknown)
    lint.go                schema shapes that produce non-converging plans
    object.go              building state values from schema-declared types
    match.go               pairing a response list against the request that made it
    testkit/               unit assertions (no credentials)
  generated/               tfplugingen output — never edited by hand
  provider/                provider schema, credentials, and the registry
    client/                HTTP transport: Do(), Decode(), draft-version handling
    acctest/               acceptance scaffolding (credentials, out-of-band client)
    shared/                shared by the four policy-rule families
    resources/
      signinrule/          resource + singular data source
    datasources/
      signinrules/         plural data source — a different endpoint
```

`internal/core` knows nothing about Prisma Browser, and imports nothing under
`internal/provider` — that is why `core.HTTPClient` takes the client type as a
parameter rather than naming it. `internal/provider/shared` holds what
more than one resource family shares. Everything else lives in the resource
package that uses it.

### One package per endpoint, not per entity

A resource and its **singular** data source read the same endpoint and return
the same object, so they share a package: `Response` and the conversions are
written once, and only the generated model type differs.

A **plural** data source reads a different endpoint. `GET /v1/policy/sign-in`
returns paginated summary rows carrying `position`, `evaluation_order` and
`type_`, and carrying neither `scope` nor `action`; `GET
/v1/policy/sign-in/rules/{id}` returns one full rule. Sharing a package would
mean one package holding two unrelated wire models, so the listing gets its own
package under `internal/provider/datasources`.

## Adding a resource

Do not copy an existing package by hand. Scaffold it:

```sh
make generate-schemas      # first: the schema comes from the OpenAPI spec
make new                   # then pick from the list
```

`make new` reads `generator_config.yml` for the endpoints and scans
`internal/generated` and `internal/provider/resources` to work out what has a schema but
no package yet, so the only thing to type is the label:

```
  Which resource?
  Has a generated schema, has no package yet.

  > device_group             /v1/device-groups
    security_rule            /v1/policy/security/rules
    user_group               /v1/user-groups
```

`go run ./cmd/pbgen list` prints the same survey without prompting — it is the
migration to-do list, and it shrinks as you work.

It writes the whole package (already compiling, with a `TODO` at each point that
needs a decision, and a singular data source if the generated one exists) **and
registers it** in `internal/provider/registry.go`, inserting the import and the
constructors in order. The regions it owns are marked in that file:

```go
var resources = []func() resource.Resource{
	// pbgen:begin resources
	signinrule.NewResource,
	// pbgen:end resources
}
```

Everything outside a marked region is left alone, and hand-editing inside one is
fine — pbgen sorts whatever it finds and will not duplicate on `--force`.

In a script or on CI there is no terminal, so call the CLI directly:

```sh
go run ./cmd/pbgen resource sign_in_rule --path /v1/policy/sign-in/rules --label "Sign-In Rule"
go run ./cmd/pbgen list-datasource sign_in_rules --base /v1/policy/sign-in
```

A singular data source with no matching resource — `device`, `user` — has no
template. `pbgen` reports those rather than hiding them, but they are written by
hand.

`pbgen` refuses to scaffold a resource whose `internal/generated/resource_<name>`
package does not exist, because the schema is derived from the spec and must
never be hand-written. If it is missing after `make generate-schemas`, a
transform dropped the resource — the generator skips the *entire resource* when
it meets a `oneOf` or an untyped property, and says so only in a `WARN` line.

**The generated tests fail until you write them.** That is deliberate: a
scaffold that passes CI while empty is how a half-finished resource gets merged.

### The files it writes

Each depends only on the ones above it, which is the order to fill them in.

| File | What goes in it |
| --- | --- |
| `types.go` | `Body` (request) and `Response` (GET). Plain Go types and json tags only. |
| `client.go` | The four HTTP calls, implementing `core.API`. No logic. |
| `schema.go` | The generated schema plus overrides, each with a comment saying why. |
| `body.go` | `BodyFromPlan`: planned model → request payload. |
| `state.go` | `StateFromAPI`: response → state, folded into what Terraform holds. |
| `resource.go` | The resource itself: Metadata, Schema, Configure, Create, Read, Update, Delete, ImportState. |
| `datasource.go` | The singular data source. |
| `README.md` | What the resource is and anything surprising about it. |

Then:

1. **Write the tests** (below).
2. **Document it**: `examples/resources/pb_<name>/resource.tf`, then
   `make generate` to render `docs/`.
3. **Add a changelog entry**: `changie new` (see [Changelog entries](#changelog-entries)).

### Two layers of CRUD, and why

`client.go` and `resource.go` both have Create/Read/Update/Delete. They are not
duplicates.

`client.go` is the HTTP: build a request, send it, decode the response. No
conditionals, no diagnostics, no knowledge of Terraform. That is what makes it
readable and what makes `body.go` and `state.go` unit-testable without a tenant.

`resource.go` is the lifecycle: read the plan, convert it, call the client,
decide what the result means, write state. This is where anything
resource-specific goes — a second call, a waiter, a log line, a check the API
cannot make.

What `resource.go` should *not* re-invent is the handful of things that must
read the same everywhere. `core/lifecycle.go` has them:

| Helper | Why it is shared |
| --- | --- |
| `core.HTTPClient[*client.Client]` | the Configure type assertion and its error |
| `core.Failed` | one wording for a failed call |
| `core.OrphanedAfterCreate` | the create succeeded and the read-back did not — the message has to stop someone deleting the state file |
| `core.StaleAfterUpdate` | same for update, where the advice is refresh, not import |
| `core.DropFromState` | a resource deleted out of band, with the log line |

`internal/provider/resources/signinrule/resource.go` is the reference; `pbgen` writes the
same shape.

### The three types, and why they cannot be merged

- `Model` is the generated Terraform model. Framework types, so it can hold
  *unknown*.
- `Body` is the request. Plain Go types, json tags.
- `Response` is the GET. Plain Go types, tolerant of read-expanded refs.

An unconfigured Optional+Computed attribute is unknown in the plan, and unknown
does not fit in a `*string`. One struct with both `tfsdk` and `json` tags forces
exactly that collision.

`BodyFromPlan` reads the **plan**, not the config: the plan carries schema
defaults and plan-modifier results. `StateFromAPI` folds into **current** —
whatever Terraform already holds for the resource, which is the plan on create
and update and the prior state on read — so an attribute the API never returns
keeps its configured value.

Each is declared once, in the file named after it: `BodyFromPlan` in `body.go`,
`StateFromAPI` in `state.go`. `resource.go` calls them and holds no conversion
logic of its own.

## The checklist for a new resource

In order. Each step has a skill that walks it; invoke it with the slash name.

**1. Scaffold** — `make generate-schemas`, then `make new`.

**2. Decide what Terraform manages** — `/inspect-schema`

Ignore an attribute in `generator_config.yml` when it is derived from another
and carries no logic of its own (`applyOn`), when it will never be referenced
(`updated_at`), or when it exists only to shape the request rather than the
configuration (`urls.strict_mode`). Anything the server owns outright goes too.

**3. Types** — `/implement-crud-types`

Take the input and output types from cloud-apps
(`apps/services/device-service/internal/controllers/mtlsopenapi/generated/oas_schemas_gen.go`),
not from `apispec.yml` — `align_read_shapes.py` rewrites the read schemas, so
the spec hides where the two directions differ. Add `tfsdk` tags.

**4. Correct the schema**

An attribute is plain Optional only if omitting it from the configuration means
it is *always* omitted from the response. If the API ever fills it in, it is
Optional+Computed. Getting this backwards is what produces a plan that never
converges.

**5. Probe every `Default`** — `/inspect-schema`

For each attribute the spec gives a `Default`, send a body without it and read
it back. Three outcomes:

- returns something other than the `Default` → remove the `Default` from the spec
- honours it but sometimes returns nothing at all → fill it in from the provider
- honoured consistently → leave it

Then do the same sweep for optional attributes generally: any that accepts a
value and only *sometimes* returns it will give `inconsistent result after
apply`, and the provider has to populate it where the API omits it.

**6. State writing** — `/implement-state-writing`

`state.go` and `state_test.go`, driven by the `tfsdk` tags rather than
per-attribute mapping.

**7. CRUD** — `body.go`, `client.go`, `resource.go`. PUT for updates.

**8. Configuration validation** — `/implement-resource-validations`

Match what the API enforces so a practitioner almost never reaches an API
validation error.

**9. Attribute-level plan modification**

Simple attributes only — string, int, bool.

**10. Tests** — `/add-tests`

Unit tests for internal functions and small logic; acceptance tests for a
real-world use case; sweepers.

**11. Resource-level plan modification — last**

Handle complex nested attributes here. Read how cloud-apps actually fills in
omitted attributes and mirror that logic, rather than guessing from the spec.

## Adding an attribute

1. `make generate-schemas`. The attribute must appear in `internal/generated/`.
   Never hand-write a generated schema.
2. `schema.go` — the generator marks everything optional as Optional+Computed.
   That is usually wrong; see the comments there.
3. `types.go` — add it to `Body`, `Response`, or both. Accepted but never
   returned means `Body` only, plus an entry in `ImportIgnores`.
4. `body.go` and `state.go` — map it.
5. `body_test.go`, `state_test.go`, `resource_test.go` — assert it in both
   directions, set it in `Basic`, change it in `Updated`, and leave it out of
   `Minimal` if it is clearable.

## Tests

Unit tests run on every pull request with no credentials. Acceptance tests hit a
real production tenant and run nightly.

| File | Package | Needs credentials |
| --- | --- | --- |
| `schema_test.go` | `signinrule` | no |
| `body_test.go` | `signinrule` | no |
| `state_test.go` | `signinrule` | no |
| `resource_test.go` | `signinrule_test` | yes |

Acceptance tests are in the **external** test package (`package foo_test`),
because `core/acctest` imports the provider registry, which imports the resource.

### The four standard tests

`pbgen` writes four acceptance tests into every new resource package. They are
not a generic checklist — each is a bug this provider has shipped:

| Test | Catches |
| --- | --- |
| `TestAcc..._CRUD` | a plan that never empties (Optional+Computed going unknown every run), and an update that silently replaces |
| `TestAcc..._import` | a field the API accepts and never echoes, which import cannot recover |
| `TestAcc..._drift` | a `Read` that folds into prior state so generously it reports no drift |
| `TestAcc..._disappears` | a deleted object that errors instead of planning a recreate |

`_CRUD` covers create, read, update, read, delete, read. Only create and update
are steps in the ordinary sense: each read is the refresh Terraform runs after an
apply, asserted as an empty plan, and the delete and the read after it are the
framework's teardown and `CheckDestroy`, which asks the API directly whether the
object survived.

Generation always writes all four; nothing enforces them afterwards. They are
ordinary Go, so adapt or delete one when the resource needs it rather than
working around it. Fill in the configurations and state checks, then delete the
`todo(t)` calls that keep the scaffold failing.

The generated tests use `resource.Test`, so they run one after another.
Switching one to `resource.ParallelTest` is a per-resource decision: policy rules
cannot, because creating them concurrently in one tenant makes the API fail with
`INTERNAL_ERROR` — the API fails some concurrent rule creates.

### The schema lint

`testkit.AssertSchema` rejects shapes that plan badly — chiefly a `Required`
attribute inside an `Optional` object, which makes the object impossible to plan
as absent because Terraform's deep merge always has to produce a value for the
required child. The fix belongs in the spec transforms
(`scripts/transforms/soften_conditionally_required.py`), not in Go.

## Changelog entries

Run `changie new` in your PR when it changes external behaviour: anything a
user sees in `terraform plan`/`apply`, an error message, or the resource schema.
Pick the kind that matches: `bug`, `feature`, `enhancement`, `breaking` or
`note`.

Don't add an entry for a documentation change or a refactor. They don't change
what the provider does, and the entries end up in the release notes customers
read.

If a refactor does change behaviour, (for example, speeds-up plan time) add an entry that describes the effect,
not the refactor: "prismabrowser_sign_in_rule: plan no longer shows a diff when
description is empty", not "migrate prismabrowser_sign_in_rule to internal/core".

## Running things

```sh
make build                        # compile
make lint                         # golangci-lint
go test ./internal/...            # unit tests, no credentials
make generate-schemas             # regenerate internal/generated from the OpenAPI spec
make generate                     # render docs/ from schemas + examples/

# acceptance tests, against a real tenant
TF_ACC=1 PB_CLIENT_ID=... PB_CLIENT_SECRET=... PB_TSG_ID=... \
  go test ./internal/provider/resources/signinrule/ -run TestAcc -v -count=1
```

`-count=1` matters: `go test` caches a passing package result, so a re-run can
report `ok (cached)` without contacting the API.

## Skills

Written for this repo, one per stage of the checklist above:

| Skill | Use it for |
| --- | --- |
| `/inspect-schema` | What Terraform can manage: spec vs cloud-apps vs the live API, and what to ignore |
| `/implement-crud-types` | `types.go` — wire types with `json` and `tfsdk` tags |
| `/implement-state-writing` | `state.go` — response into state by reflection |
| `/implement-resource-validations` | `validations.go` — plan-time rules mined from the cloud-apps handler |
| `/add-tests` | Unit, acceptance, sweepers, and checking the tests would actually fail |

Vendored from `hashicorp/agent-skills` (see `skills-lock.json`):

- `.agents/skills/provider-resources/SKILL.md` — resource design
- `.agents/skills/provider-test-patterns/SKILL.md` — acceptance test patterns
- `.agents/skills/run-acceptance-tests/SKILL.md` — running them