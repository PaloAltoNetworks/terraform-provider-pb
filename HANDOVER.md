# Handover — 2026-08-17

Short status note for picking this work up in a fresh session. The full plan lives in
[`MIGRATION_PLAN.md`](MIGRATION_PLAN.md); this file only records what has happened and what is next.

## What this work is

Migrating an existing, working Prisma Browser Terraform provider into this repo, which started life
as the HashiCorp *Terraform Provider Scaffolding (Plugin Framework)* template.

- **Source repo:** `~/Desktop/pb_provider` (module `pb-poc`, v0.6.1, branch `main` @ `2bf8548`).
  Do not modify it — it is the reference.
- **Target repo:** this one, `~/terraform-provider-pb`.
- **Governing rule:** where the two disagree, **this template wins**. `pb_provider` predates
  knowledge of the template, so its tooling (release-please, bash scripts, mkdocs) is replaced by
  the template's equivalents. Authorities: this template, then the skills in `.claude/skills/`
  (`new-terraform-provider`, `provider-configuration`, `provider-resources`,
  `provider-test-patterns`).

## Decisions already made (Phase 0 — settled, do not relitigate)

| # | Decision |
|---|---|
| 1 | Repo/module/prefix: `PaloAltoNetworks/terraform-provider-pb`, `github.com/PaloAltoNetworks/terraform-provider-pb`, registry source `PaloAltoNetworks/pb`, resource prefix `pb_` |
| 2 | Flatten resources into `internal/provider/` (not per-resource packages), incrementally, extracting shared fragments as encountered |
| 3 | `endpoint`/`auth_url` become plain Optional attributes with `PB_*` env fallback; build-tag baking removed |
| 4 | Keep MPL-2.0 and the copywrite tooling |
| 5 | Data sources omitted from v0.1.0 — none of the 8 actually work today |

Rationale for each is recorded in `MIGRATION_PLAN.md` § Phase 0.

## Done — Phase 1 (repository identity)

Five commits on `main`, tree clean, **nothing pushed yet**.

```
316cbb3 chore: gofmt import alignment after identity rename
039ef53 docs: add migration plan and provider authoring skills
63fe6d5 docs: rewrite README for Prisma Browser and regenerate docs
5126442 chore: prune HashiCorp-internal template files and set copyright owner
2c65884 chore: rename provider identity to PaloAltoNetworks/pb
```

- GitHub repo renamed to `terraform-provider-pb`; `origin` updated; local directory renamed to
  `~/terraform-provider-pb`.
- Module path repointed; `main.go` serves `registry.terraform.io/PaloAltoNetworks/pb`.
- `ScaffoldingProvider` → `PBProvider`; `TypeName = "pb"`; `scaffolding_example` fixtures →
  `pb_example`; tfplugindocs runs with `-provider-name pb`.
- Removed `META.d/`, `.github/CODEOWNERS`, `lock.yml`, `issue-comment-triage.yml`.
- copywrite set to Palo Alto Networks (MPL-2.0 retained); headers rewritten.
- README rewritten, CHANGELOG reset, `docs/` and `examples/` regenerated.
- Upgraded local `golangci-lint` 1.58.1 → 2.12.2 (the repo's v2 config needs it).

**Verified green:** `go build`, `go test ./...`, `make lint` (0 issues), and `make generate` is
idempotent so CI's generate gate would pass.

## Where we left off

**Next: Phase 2 — tooling swap.** Nothing started. It covers:

- Delete release-please (`release-please-config.json`, manifest, workflow) — the template releases
  by pushing a `v*` tag into `release.yml` → goreleaser.
- Port `scripts/*.sh` to Makefile targets; the OpenAPI codegen becomes a **separate**
  `generate-schemas` target, kept out of `make generate` (which is tfplugindocs and is diff-checked
  by CI).
- Drop the mkdocs stack (`mkdocs.yml`, `scripts/docs/*.py`, `docs.yml`) in favour of tfplugindocs.
- Resolve the codegen spec-source contradiction (`generate.sh` fetches a **staging** spec while the
  wiki mandates **prod**) and drop the dead `add_plan_modifiers.py` transform.
- Leave the committed cruft behind: `dist/`, `v/`, `apm_modules/`, `scripts/generate/temp/`, the
  49 MB binary.

## Things to know

- **Lint is green only because the tree is still template code.** Once pb_provider code lands,
  `forcetypeassert` will flag every `req.ProviderData.(*client.Client)` (all unchecked in the
  source) and `godot` will flag comments not ending in a period. Budget a cleanup pass.
- **The template's example constructs are still present** (`example_resource.go`, plus function,
  action, ephemeral). They keep the build and tests green and get deleted in Phase 4 as real
  resources replace them.
- **tfplugindocs drops `docs/actions/`, `docs/functions/`, `docs/ephemeral-resources/`** — it logs
  "generating missing content" but renders no pages. Harmless: Prisma Browser has only resources and
  data sources.
- **CI's acceptance job runs `TF_ACC=1` on every PR** across a Terraform version matrix. These tests
  mutate a live tenant, so it needs credential secrets and a skip-when-absent gate before being left
  enabled (tracked in Phase 5).
- **The source repo's docs have known drift** — seven items listed at the bottom of
  `MIGRATION_PLAN.md`. Correct them when porting `CLAUDE.md` / `wiki/`; do not copy verbatim.
- `~/Desktop/pb_provider` also has four abandoned branches attacking the deferred computed
  nested-object idempotency problem (architecture §4). None landed on its `main`.
