# Contributing

This provider is built on a small framework in `internal/core`, so that every
resource has the same shape and adding one is a matter of filling in a known set
of files rather than inventing a structure.

Read this before adding a resource or an attribute.

## Layout

```
cmd/pbgen/                 the scaffolding CLI, and its templates
internal/
  client/                  HTTP transport: Do(), Decode(), draft-version handling
  core/                    the framework — no domain knowledge
    core.go                the Definition interface a resource implements
    resource.go            the CRUD engine: Create/Read/Update/Delete/Import
    datasource.go          the item and list data source engines
    schema.go              schema override helpers (Optional, OptionalTree, UseStateForUnknown)
    lint.go                schema shapes that produce non-converging plans
    object.go              building state values from schema-declared types
    match.go               pairing a response list against the request that made it
    testkit/               unit assertions (no credentials)
    acctest/               acceptance scaffolding and the standard matrix
  generated/               tfplugingen output — never edited by hand
  resources/
    policy/                shared by the four policy-rule families
    signinrule/            resource + singular data source
  datasources/
    signinrules/           plural data source — a different endpoint
  provider/                provider schema, credentials, and the registry
```

`internal/core` knows nothing about Prisma Browser. `internal/resources/policy`
holds what more than one resource family shares. Everything else lives in the
resource package that uses it.

### One package per endpoint, not per entity

A resource and its **singular** data source read the same endpoint and return
the same object, so they share a package: `Response` and the conversions are
written once, and only the generated model type differs.

A **plural** data source reads a different endpoint. `GET /v1/policy/sign-in`
returns paginated summary rows carrying `position`, `evaluation_order` and
`type_`, and carrying neither `scope` nor `action`; `GET
/v1/policy/sign-in/rules/{id}` returns one full rule. Sharing a package would
mean one package holding two unrelated wire models, so the listing gets its own
package under `internal/datasources`.

## Adding a resource

Do not copy an existing package by hand. Scaffold it:

```sh
make generate-schemas      # first: the schema comes from the OpenAPI spec
make new                   # then pick from the list
```

`make new` reads `generator_config.yml` for the endpoints and scans
`internal/generated` and `internal/resources` to work out what has a schema but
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
| `resource.go` | The `core.Definition`: metadata, schema, transport, id. |
| `datasource.go` | The singular data source. |
| `README.md` | What the resource is and anything surprising about it. |

Then:

1. **Write the tests** (below).
2. **Document it**: `examples/resources/pb_<name>/resource.tf`, then
   `make generate` to render `docs/`.
3. **Add a changelog entry**: `changie new`.

### Implementing the definition

`core.Definition` is six methods and no behaviour:

```go
Meta() core.Meta                                  // name and label
Schema(ctx) schema.Schema                         // generated + overrides
API(*client.Client) core.API[Body, Response]      // transport
ID(Model) string                                  // where the id lives
BodyFromPlan(ctx, Model, *diag.Diagnostics) Body
StateFromAPI(ctx, Response, Model, *diag.Diagnostics) Model
```

The engine supplies Metadata, Configure, Create, Read, Update, Delete and
ImportState. Do not reimplement them. If a resource needs something the engine
does not do, add an optional interface to `core/core.go` — there are already
three (`DefinitionWithIDAttribute`, `DefinitionWithPlanModifier`,
`DefinitionWithImportIgnores`) — rather than bypassing the engine.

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

Both are declared once, as methods on the definition, in the file named after
them: `BodyFromPlan` in `body.go`, `StateFromAPI` in `state.go`. `resource.go`
holds no conversion logic.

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
real staging tenant and run nightly.

| File | Package | Needs credentials |
| --- | --- | --- |
| `schema_test.go` | `signinrule` | no |
| `body_test.go` | `signinrule` | no |
| `state_test.go` | `signinrule` | no |
| `resource_test.go` | `signinrule_test` | yes |

Acceptance tests are in the **external** test package (`package foo_test`),
because `core/acctest` imports the provider registry, which imports the resource.

### The standard matrix

`acctest.Resource{...}.Run(t)` runs five cases. They are not a generic
checklist — each is a bug this provider has shipped, recorded in
`KNOWN_ISSUES.md`:

| Case | Catches |
| --- | --- |
| Lifecycle | a plan that never empties (Optional+Computed going unknown every run), and an update that silently replaces |
| Import | a field the API accepts and never echoes, which import cannot recover |
| Removal | an attribute that cannot be cleared, and `""`-versus-null drift |
| Drift | a `Read` that folds into prior state so generously it reports no drift |
| Disappears | a deleted object that errors instead of planning a recreate |

Fill in `Basic`, `Updated`, `Minimal`, `Exists`, `Delete` and optionally `Drift`.
Add resource-specific cases alongside it, not inside it.

Leave `Concurrent` false for policy rules: creating them in parallel in one
tenant makes the API fail with `INTERNAL_ERROR` (`KNOWN_ISSUES.md` #1).

### The schema lint

`testkit.AssertSchema` rejects shapes that plan badly — chiefly a `Required`
attribute inside an `Optional` object, which makes the object impossible to plan
as absent because Terraform's deep merge always has to produce a value for the
required child. The fix belongs in the spec transforms
(`scripts/codegen/transforms/soften_conditionally_required.py`), not in Go.

## Running things

```sh
make build                        # compile
make lint                         # golangci-lint
go test ./internal/...            # unit tests, no credentials
make generate-schemas             # regenerate internal/generated from the OpenAPI spec
make generate                     # render docs/ from schemas + examples/

# acceptance tests, against a real tenant
TF_ACC=1 PB_CLIENT_ID=... PB_CLIENT_SECRET=... PB_TSG_ID=... \
  go test ./internal/resources/signinrule/ -run TestAcc -v -count=1
```

`-count=1` matters: `go test` caches a passing package result, so a re-run can
report `ok (cached)` without contacting the API.
