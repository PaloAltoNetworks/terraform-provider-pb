# Migration Plan — `pb_provider` → `terraform-provider-prisma-browser`

Migrating the existing Prisma Browser provider (`~/Desktop/pb_provider`, module `pb-poc`, v0.6.1)
into this repository.

**Governing rule:** where the two disagree, **this template wins**. `pb_provider` was written before
this template was known, so its tooling choices (release-please, bash scripts, mkdocs) are replaced
by the template's equivalents rather than carried over. The authorities, in order:

1. This repo — the HashiCorp *Terraform Provider Scaffolding (Plugin Framework)* template: file
   structure, GNUmakefile, goreleaser, golangci-lint, tfplugindocs, CI workflows.
2. The skills in `.claude/skills/`: `new-terraform-provider`, `provider-configuration`,
   `provider-resources`, `provider-test-patterns`.

What *is* carried over is `pb_provider`'s hard-won domain work: the read/write reconciliation
design, typed CRUD, the deep control/posture trees, and the OpenAPI codegen pipeline.

---

## Source inventory (what exists in `pb_provider`)

- **7 resources:** `user_group`, `device_group`, `cloud_storage`, `security_rule`, `sign_in_rule`,
  `customization_rule`, `access_and_data_rule`.
- **8 data sources:** `user`, `device`, `users`, `devices`, `user_group`, `user_groups`,
  `device_group`, `device_groups` — 7 echo their configured inputs back as state; `pb_users` hard
  errors. None are truly implemented. **Out of scope for v0.1.0** (Phase-0 decision 5).
- **Generated schema layer:** `internal/generated/` from the OpenAPI spec via `scripts/generate.sh`
  (tfplugingen-openapi → IR → tfplugingen-framework) with 4 live Python transforms
  (`flatten_allof`, `escape_go_keywords`, `honor_write_only`, `fix_descriptions`) plus one dead one
  (`add_plan_modifiers.py`, never invoked).
- **Hand-written behavior:** `internal/client` (single `Do` + OAuth `FetchToken`),
  `internal/provider/shared/{planmodifiers,types,types/scope,types/action,utils}`, and per-resource
  packages under `internal/provider/resources/<name>/`.
- **Live acceptance suite** in `test/acceptance/` (one file per resource).
- **Docs:** `CLAUDE.md` + `wiki/` (6 pages) + a large `README.md`, all with known drift (see
  "Known documentation drift" below).

---

## Phase 0 — Decisions (SETTLED 2026-08-17)

| # | Decision | Resolution |
|---|----------|------------|
| 1 | **Repo, module path & type prefix** | Rename the GitHub repo to **`PaloAltoNetworks/terraform-provider-pb`**; module **`github.com/PaloAltoNetworks/terraform-provider-pb`**; registry source **`PaloAltoNetworks/pb`**; resource prefix **`pb_`**. |
| 2 | **Package layout** | **Flatten** to `internal/provider/<name>_resource.go`, done incrementally in Phase 4, extracting shared fragments as they are encountered. |
| 3 | **Endpoint / auth_url** | **Plain Optional provider attributes** with `PB_*` env fallback (config > env > default), per `provider-configuration`. Build-tag baking is removed. |
| 4 | **License** | **Keep MPL-2.0** and the copywrite header tooling as the template ships them. |
| 5 | **Data sources** | **Omit from v0.1.0.** Ship the 7 resources; implement data sources properly in a later minor version. |

### Rationale worth remembering

- **(1)** The provider name and the resource prefix are not independent: Terraform resolves
  `pb_security_rule` by matching `pb` against a **local name** in `required_providers`, which
  defaults to the registry provider name. A `prisma-browser` provider serving `pb_*` resources would
  force every consumer to write an alias. Renaming the repo is free right now (private, no releases,
  no tags) and becomes effectively permanent once published to the Registry.
- **(2)** The `provider-resources` skill reserves per-service packages for *large multi-service*
  providers; this is 7 resources against one API. Of the 15 true package-level collisions,
  ~13 are byte-identical duplicates (`positioningBody`/`targetBody`/`anchorBody` ×3, plus shared
  control fragments) that should be extracted regardless — the same treatment `scope` already got.
  Only `controlsBody` and `controlsValueFromApi` are genuinely different shapes needing a prefix.
- **(3)** Build-tag baking is incompatible with Registry publication — the Registry ships one binary
  set per version, so a `-tags env_staging` build could never be distributed through it.
  **Accepted risk:** independent `endpoint`/`auth_url` attributes reintroduce the possibility of
  pairing a staging endpoint with a production auth URL. Mitigate with a configure-time consistency
  **warning** rather than reinstating compile-time coupling.
- **(5)** The data sources are not working today. Each issues its HTTP call, **discards the
  response**, and writes the *config* back as state, so every server-derived attribute is null;
  `pb_users` hard-errors. Their tests only assert that the `id` passed in comes back — the echoed
  input — which is why they appear green.

---

## Phase 1 — Repository identity

- **Rename the repo first:** `gh repo rename terraform-provider-pb --repo PaloAltoNetworks/terraform-provider-prisma-browser`,
  update `origin`, and rename the local working directory. (Deferred out of the Phase-0 discussion
  because renaming the directory mid-session breaks the working directory.)
- `go mod edit -module github.com/PaloAltoNetworks/terraform-provider-pb`; update every import.
- `main.go`: adopt the template's shape — `version`/`commit` ldflag vars, `-debug` flag,
  `providerserver.ServeOpts{Address: <real registry address>}`. Note `pb_provider`'s `main.go`
  served `registry.terraform.io/paloaltonetworks/pb` while consumers used a different source.
- `internal/provider/provider.go`: rename `ScaffoldingProvider` → the real provider; adopt the
  template's `New(version string) func() provider.Provider` factory and set `resp.Version`
  (`pb_provider` had no version plumbing at all).
- Delete the template's example constructs once real resources land: `example_resource.go`,
  `example_data_source.go`, `example_function.go`, `example_action.go`,
  `example_ephemeral_resource.go` and their tests.
- Prune HashiCorp-internal files: `META.d/`, `.github/CODEOWNERS`,
  `.github/workflows/lock.yml`, `.github/workflows/issue-comment-triage.yml`.
- Reset `CHANGELOG.md`; rewrite `README.md` for Prisma Browser (the source README is the most stale
  doc in `pb_provider` — it still tells users to put a JWT in `env.auto.tfvars`).
- Commit the currently-untracked `.agents/`, `.claude/`, `skills-lock.json` (or gitignore them
  deliberately).

## Phase 2 — Tooling swap

Template practice replaces the `pb_provider` equivalent in every case:

| Concern | `pb_provider` | Adopt instead |
|---|---|---|
| Releases | release-please (release PR → tag) + goreleaser publishing to `nirkahana8.github.io` | Template `release.yml`: push a `v*` tag → goreleaser → GPG-signed GitHub Release. Manual semver tags. Delete `release-please-config.json`, `.release-please-manifest.json`, `scripts/release.sh`, `.github/workflows/release-please.yml`. |
| Build / dev tasks | `scripts/build.sh`, `build_staging.sh` | `GNUmakefile` targets (`build`, `install`, `lint`, `fmt`, `test`, `testacc`, `generate`). |
| Schema codegen | `scripts/generate.sh` | Keep the pipeline, invoke it from a **new, separate** Makefile target (e.g. `generate-schemas`). Do **not** fold it into `make generate` — that target is tfplugindocs and CI diff-checks its output. |
| Docs site | mkdocs-material + `scripts/docs/*.py` + `docs.yml` + `mkdocs.yml` | tfplugindocs via the `tools/` module; `examples/` feeds `docs/`. Drop the mkdocs stack. |
| Linting | none | `.golangci.yml` as configured. **Expect real work here:** `forcetypeassert` flags every unchecked `req.ProviderData.(*client.Client)` (the skill's checked-assert + diagnostic pattern is the fix), and `godot` flags comments not ending in a period. |
| Registry manifest | present, protocol 6 | template's is equivalent — keep. |

Also delete the committed cruft: `dist/`, `v/`, `apm_modules/`, `scripts/generate/temp/` (including
the checked-in Python venv), and the 49 MB `terraform-provider-pb` binary.

Keep the OpenAPI codegen honest while moving it:
- Resolve the spec-source contradiction — `generate.sh` fetches a **staging** spec
  (`idm.staging.talon-sec.com/oas-mtls-federated`) while the wiki mandates the **prod** bundle.
- Drop the dead `add_plan_modifiers.py` (not invoked; generated output contains zero
  `UseStateForUnknown`).
- Preserve the rule that `internal/generated/` is never hand-edited.

## Phase 3 — Provider configuration & auth (`provider-configuration`)

Port `client.Do` and `FetchToken` largely unchanged, but rebuild `Configure` to the skill's bar:

- Provider schema: `client_id`, `client_secret` (Sensitive), `tsg_id`, **`endpoint`**, **`auth_url`**,
  `skip_credentials_validation` — all Optional, all with `PB_*` env fallbacks and defaults resolved
  in code, never in the schema. Delete `internal/config`, the `env_staging` build tag, and
  `scripts/build*.sh`.
- Emit a **warning** when `endpoint` and `auth_url` appear to belong to different environments —
  this replaces the safety the build tags used to provide.
- All auth attributes Optional, secrets `Sensitive`, descriptions naming their `PB_*` env fallbacks.
- **Unknown-value guards** on every auth attribute (absent today — an unknown value currently
  degrades silently to the env fallback).
- Credential chain with the `ErrNoCredentials` sentinel and an aggregate error naming every source
  tried; secrets resolved as a complete set.
- `Credentials` type with redacting `String()`/`GoString()`; log the winning source, never the value.
- Eager resolution at Configure time, plus an identity check gated by `skip_credentials_validation`.
- Unit tests for per-source behavior, precedence, aggregation, and redaction (no `TF_ACC`).

## Phase 4 — Resources

One resource at a time into the **flat `internal/provider/` package**, each landing complete:
implementation + `examples/resources/pb_<type>/resource.tf` + `import.sh` + acceptance tests.
Suggested order — `user_group` (simplest), `cloud_storage`, `security_rule`, `sign_in_rule`,
`customization_rule`, `device_group`, `access_and_data_rule` (deepest tree).

Flattening mechanics, applied as each resource lands:
- Files become `internal/provider/<name>_resource.go`, `<name>_client.go`, `<name>_body.go`,
  `<name>_response.go` (+ `<name>_body_<tree>.go` / `<name>_response_<tree>.go` for deep trees).
- **Extract** the byte-identical `positioningBody`/`targetBody`/`anchorBody` triplication into one
  shared positioning type on first encounter (the treatment `scope` already received); same for the
  shared control fragments (`userAgentBody`, `extensionBody`, `customHttpHeaderBody`,
  `actionControlBody`/`actionControlAPI`, `actionOnlyObj`).
- **Prefix** the two genuine collisions: `controlsBody` → `securityControlsBody` /
  `customizationControlsBody`, and likewise `controlsValueFromApi`.
- CI's `go test ./internal/provider/` then works unmodified.

Carry forward unchanged — this is the real asset, and none of it conflicts with the skills:
- Read-after-write full re-GET anchored to a `base` (plan on create/update, prior state on read).
- Per-attribute `AttachUseStateForUnknown` on computed **scalars only**; never on nested objects
  (crashes the strict generated `ValueFromObject`).
- `MakeOptional` for attributes whose removal must register as a diff.
- Typed request bodies / typed API responses / hand-written `<subtree>ValueFromApi` mappers.
- `EntityRefs` tolerant decode; the shared `scope` models.
- The "no hidden patches in shared code" rule.

Align with `provider-resources` where the source falls short: checked `ProviderData` type assertion
with a diagnostic, finder + `isNotFound` helpers, and `MarkdownDescription` coverage.

**Known open item, inherited:** computed *nested* object idempotency (architecture §4). Four
branches in `pb_provider` attempt it (`TW-47719-removal-aware-plan-modifier`,
`feat/nested-object-default-plan-modifier`, `feat/nested-usestateforunknown`, `tolerant-objecttype`);
none landed on `main`. Decide whether to resolve it during migration or carry it as a documented
limitation.

## Phase 5 — Tests (`provider-test-patterns`)

- **Relocate** `test/acceptance/` into `internal/provider/` — the template's CI runs
  `go test ./internal/provider/`, so tests elsewhere never run.
- `provider_test.go` with `testAccProtoV6ProviderFactories` and `testAccPreCheck`.
- Restyle to skill patterns: `resource.ParallelTest`, `ConfigStateChecks` + `statecheck`/
  `knownvalue`/`tfjsonpath` instead of legacy `Check`, `%[1]q` indexed config helpers.
- Add the missing `_disappears` test per resource, and `CheckDestroy` as a `TestCheckFunc`.
- Keep the existing depth (full-CRUD with read-back assertions + targeted regression tests).
- **CI gap to close:** the template's `test.yml` sets `TF_ACC=1` on every PR across a Terraform
  version matrix. These tests mutate a live tenant, so the job needs credential secrets and a
  skip-when-absent gate before it can be left enabled.

## Phase 6 — Docs, examples, ship

- `examples/provider/provider.tf` and `examples/resources/pb_<type>/{resource.tf,import.sh}`; then
  `make generate` and commit `docs/`. No `examples/data-sources/` in v0.1.0.
- Port `CLAUDE.md` and `wiki/` — the architecture page is the most valuable document in the source
  repo — corrected for the drift below and rewritten to describe *this* repo's tooling.
- Verify: `make lint`, `make test`, `make testacc`, a `dev_overrides` smoke test, then tag `v0.1.0`.

---

## Known documentation drift (fix during the port, do not copy verbatim)

Verified against `pb_provider` `main` @ `2bf8548`:

1. `internal/apitypes/` no longer exists — it is now
   `internal/provider/shared/{types,types/scope,types/action}`; `shared.Decode`/`StringList`/
   `Paginate` are now `utils.*`, `AttachUseStateForUnknown` is `planmodifiers.*`. `CLAUDE.md` and
   every wiki page still cite the old paths.
2. `planmodifiers.MakeOptional` is undocumented anywhere.
3. `generate.sh` fetches the **staging** spec; `build-and-release.md` mandates the **prod** bundle.
4. A 5th transform (`add_plan_modifiers.py`) exists, is undocumented, and is dead code.
5. `architecture.md` says data sources echo inputs back — true for 7, but `pb_users` hard errors.
6. `testing.md` lists only one unit test; there are three (`actiontype`, `scopetype`, `attach`).
7. `README.md` still instructs users to supply a JWT via `env.auto.tfvars`, contradicting its own
   `client_id`/`client_secret` table.
