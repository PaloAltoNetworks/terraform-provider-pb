# Contributing

This provider is built on a small framework in `internal/core`, so that every
resource has the same shape and adding one is a matter of filling in a known set
of files rather than inventing a structure.

Read this before adding a resource or an attribute.

## Layout

```
internal/
  client/                  HTTP transport: one Do() primitive, draft-version handling
  core/                    the framework — no domain knowledge
    core.go                the Definition interface a resource implements
    resource.go            the CRUD engine: Create/Read/Update/Delete/Import
    datasource.go          the item and list data source engines
    schema.go              schema override helpers (Optional, OptionalTree, PinToState)
    lint.go                schema shapes that produce non-converging plans
    object.go              building state values from schema-declared types
    match.go               pairing a response list against the request that made it
    testkit/               unit assertions (no credentials)
    acctest/               acceptance scaffolding and the standard matrix
  generated/               tfplugingen output — never edited by hand
  resources/
    policy/                shared by the four policy-rule families
    signinrule/            one resource, one package
  provider/                provider schema, credentials, and the registry
```

`internal/core` knows nothing about Prisma Browser. `internal/resources/policy`
holds what more than one resource family shares. Everything else lives in the
resource package that uses it.

## Adding a resource

Every resource package has the same files. Copy `internal/resources/signinrule`
and work through them in this order — each depends only on the ones above it.

| File | What goes in it |
| --- | --- |
| `types.go` | `Body` (request) and `Response` (GET). Plain Go types and json tags only. |
| `client.go` | The four HTTP calls, implementing `core.API`. No logic. |
| `schema.go` | The generated schema plus overrides, each with a comment saying why. |
| `body.go` | `BodyFromPlan`: planned model → request payload. |
| `state.go` | `StateFromAPI`: response → state, folded into a base. |
| `resource.go` | The `core.Definition` — six methods, all delegation. |
| `datasource.go` | The singular and plural data sources. |
| `doc.go` | What the resource is and anything surprising about it. |

Then:

1. **Generate the schema.** Add the endpoints to `generator_config.yml` and run
   `make generate-schemas`. If the resource does not appear in
   `internal/generated/`, a transform dropped it — the generator skips the
   *entire resource* when it meets a `oneOf` or an untyped property, and says so
   only in a `WARN` line. Fix that before writing any Go.
2. **Register it** in `internal/provider/registry.go`. That is the only file
   outside the resource package that changes.
3. **Write the tests** (below).
4. **Document it**: `examples/resources/pb_<name>/resource.tf`, then
   `make generate` to render `docs/`.
5. **Add a changelog entry**: `changie new`.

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
defaults and plan-modifier results. `StateFromAPI` folds into **base** — the plan
on write, prior state on read — so an attribute the API never returns keeps its
configured value.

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
