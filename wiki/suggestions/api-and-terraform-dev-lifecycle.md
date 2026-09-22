# API & Terraform dev lifecycle

Goal: nobody changes the public API surface without the Terraform provider being
accounted for, and every published provider version maps to a known API spec.

Enforcement is by **review**, not by automated cross-repo gating. The automation
here is all non-blocking: if it fails, nothing is stopped, a human does it by
hand.

## At a glance

```mermaid
flowchart TB
    subgraph CA["cloud-apps — GitLab, private"]
        direction TB
        SPEC["api-spec.yml<br/>auto-generated from API code"]
        GC["generator_config.yml<br/>edited by the API author"]
        TR["transforms/*.py"]
        GEN["codegen steps 1-12<br/>tfplugingen-openapi + transforms"]
        ART["committed artifacts<br/>provider_code_spec.san.json<br/>dedup_renames.json<br/>terraform_support.txt"]
        SPEC --> GEN
        GC --> GEN
        TR --> GEN
        GEN --> ART
    end

    subgraph PB["terraform-provider-pb — GitHub, public"]
        direction TB
        COPY["CI-owned copies<br/>api-spec.yml + generator_config.yml<br/>provider_code_spec.san.json + dedup_renames.json"]
        GEN2["codegen steps 13-14<br/>tfplugingen-framework + restore_attr_names.py"]
        GO["internal/generated/*.go"]
        CRUD["hand-written CRUD"]
        COPY --> GEN2 --> GO --> CRUD
    end

    ART -->|"GitHub App: push api-sync/mr-N, open draft PR"| COPY
    ART -.-> DRIFT["drift check<br/>apispec-N vs apispec-M"]
    COPY -.->|"unauthenticated raw.githubusercontent.com read"| DRIFT
```

Everything defining the Terraform surface is upstream in cloud-apps. The
provider receives finished artifacts and does implementation only. The single
authenticated write is the sync PR; the single read back is the drift check.

## Constraints

- `cloud-apps` is on `code.pan.run` (private). `terraform-provider-pb` is public,
  in the PaloAltoNetworks GitHub org.
- GitLab runners can reach github.com. GitHub runners cannot reach code.pan.run.
  All cross-repo automation is driven from cloud-apps.
- Per-MR ephemeral envs in cloud-apps **are** publicly reachable, as is staging
  (`nightly.yml` already regenerates against `idm.staging.talon-sec.com` from a
  GitHub runner).
- The prod spec is the customer contract.

## Ownership

Everything that defines the Terraform surface lives in cloud-apps.

| File | Owner | Edited by | Copied into provider |
|---|---|---|---|
| `api-spec.yml` | cloud-apps | auto-generated from API code | yes (CI-owned) |
| `generator_config.yml` | cloud-apps | API author, by hand | yes (CI-owned) |
| `transforms/*.py` (steps 1–12) | cloud-apps | Controls team | no |
| `provider_code_spec.san.json` | cloud-apps CI | generated | yes |
| `dedup_renames.json` | cloud-apps CI | generated | yes |
| `terraform_support.txt` | cloud-apps CI | generated | yes |
| `internal/generated/*.go` | provider CI | generated from the IR | — |
| CRUD / provider code | provider | Controls team | — |

The four copied files are **CI-owned and read-only in the provider**. Add a
check that rejects commits touching those paths from anything but the sync bot,
or the copies diverge.

`dedup_renames.json` is not optional: `escape_go_keywords.py` (step 8) suffixes
attribute names to force unique Go types, and `restore_attr_names.py` (step 14)
needs the map to undo only the dedup suffixes and not the Go-keyword escapes.

`terraform_support.txt` is a projection of the IR — attribute path, type,
computed/optional/required, sorted, no descriptions. It is the human-readable
diff artifact; git renders it inside the API MR.

## Pipeline split

`scripts/codegen/generate.sh` steps 1–14 split across the two repos:

- **cloud-apps, steps 1–12** — fetch spec, 4 pre-IR transforms,
  `tfplugingen-openapi`, then `escape_go_keywords`, `honor_write_only`,
  `optionalize_controls`, `soften_conditionally_required`, `fix_descriptions`.
- **provider, steps 13–14** — `tfplugingen-framework generate all` →
  `internal/generated/`, then `restore_attr_names.py`.

One generator in one repo, so there is no version pinning between the two sides
and no phantom drift when a transform changes. `tfplugingen-framework` is pure
Go, so provider CI can regenerate on a GitHub runner.

Provider devs still need a local loop for schema experiments: clone cloud-apps
and run the pipeline with `PB_SPEC_URL=file://…` before upstreaming a transform.

## Branches

**cloud-apps:** `master`.

**provider:** two branches.

- `main` — integration. Mirrors cloud-apps `master` one-to-one on spec state.
  Never releases.
- `stable` — release. Trails `main`. Advanced deliberately by fast-forwarding to
  a chosen commit.

```mermaid
flowchart LR
    A["apispec-134"] --> B["apispec-135"] --> C["apispec-138"] --> D["apispec-141<br/>main HEAD"]
    A -.->|"fast-forward when ready"| S["stable HEAD<br/>released v0.4.0"]
    S --> R["release-please PR<br/>merge to publish"]
```

The gap between `stable` and `main` is the soak window: seven spec revisions
merged, tested internally, not yet published.

Same shape as the original `staging`/`master` proposal, with the roles flipped:
the release branch is *downstream*, so `main` stays free to track cloud-apps
exactly, which is what the tagging scheme below depends on.

Decide which is the repo default branch — it determines what the drift check
reads from `raw.githubusercontent.com`, i.e. whether the number means "how far
behind the *released* provider is" or "how far behind the *code* is". Both are
useful; reporting the pair is reasonable.

## Versioning and traceability

cloud-apps CI assigns a monotonic `apispec-N` whenever a merge changes the
generated output, tags `master`, and stamps N into the generated artifacts. The
sync PR carries the same N into the provider, which tags `main` with it too.

Result: any commit on either side states which API surface it corresponds to,
and the gap is readable at a glance — `main` at `apispec-141`, `stable` at
`apispec-134`, seven spec revisions in flight.

This is traceability, not a guarantee. `main` matches cloud-apps `master` only
while people merge the provider PR after the API MR. The tags make a slip
visible immediately instead of being discovered later.

## Releases: changie → release-please

- release-please owns versioning, changelog and tag. goreleaser still builds and
  publishes, triggered by the release release-please creates.
- Configure `target-branch: stable`. `main` never releases.
- release-please maintains **one rolling release PR per branch**, continuously
  amended as commits land — not one PR per merge. Version is computed from
  conventional commits (`fix:` patch, `feat:` minor, `!` major); override with a
  `Release-As:` footer.
- Publishing is two deliberate steps: fast-forward `stable` to the `main` commit
  tagged `apispec-N`, then merge the release PR on `stable`. Its changelog
  covers exactly that range — nothing merged after that point.
- Put the `apispec-N` range in the release PR body.

The gap between `main` and `stable` is the internally-adopted-but-unpublished
soak window, made explicit.

Migration is mostly mechanical: the commit history is already
conventional-commit shaped; replace `.changes/` entries with commit messages.

## Enforcement: CODEOWNERS

Controls team as CODEOWNERS in cloud-apps on `api-spec.yml`,
`generator_config.yml` and `transforms/`. Nothing touching the Terraform surface
merges without the provider team in the room, and a human can require a provider
PR or wave through a hotfix.

The transforms especially: `optionalize_controls.py` and
`soften_conditionally_required.py` encode Terraform plan semantics (the
`optionalValueNotComputable` class of bug). An API dev will eventually read one
as noise and simplify it.

No blocking cross-repo gate. Every automated gating mechanism considered — merge
trains, external status checks, approval polling, auto-merge — adds a way to
red-light an API MR for reasons unrelated to the change (expired token, rate
limit, ephemeral env that didn't come up). Build one later only if review
demonstrably fails.

## Automation

**cloud-apps CI, on any MR touching the spec / config / transforms:**

1. Run steps 1–12; commit `provider_code_spec.san.json`, `dedup_renames.json`,
   `terraform_support.txt`. Git renders the `terraform_support.txt` diff in the
   MR.
2. Bot comment: the surface change in English, plus current provider drift read
   from the provider's committed copy over an unauthenticated
   `raw.githubusercontent.com` fetch.

```
Terraform surface changes in this MR:
  + access_rule.tracking.evidence_type   (string, computed_optional)
  ⚠ security_rule.scope                  computed_optional → required

Provider drift after this MR: apispec-141 vs apispec-134, 23 attributes.
```

3. Open the provider PR — the developer's starting point, for free. GitHub App
   installed on `terraform-provider-pb` with `Contents: RW` + `Pull requests:
   RW`; App ID and installation ID as masked GitLab variables, the PEM as a
   **File**-type variable (multiline cannot be masked); mint a short-lived
   installation token in-job. Push the four copied files to
   `api-sync/mr-<iid>`, open a draft PR against `main`, put the ephemeral env
   URLs in the body. **Never force-push** — the dev pushes CRUD onto the same
   branch; commit only the generated paths and rebase if rejected.

**Provider CI:**

- A workflow taking `endpoint` and `auth_url` as inputs, defaulting to staging,
  running the acceptance suite against whatever it is pointed at. The dev points
  it at the ephemeral env from the API MR. No spec URL: the provider never
  generates from a spec, it runs steps 13–14 over the committed IR, offline.
- Optionally triggered automatically by `repository_dispatch` from cloud-apps —
  one authenticated POST carrying the URLs. Non-blocking: if it fails the dev
  dispatches manually.
- Pass **URLs only**. `PB_CLIENT_ID` / `PB_CLIENT_SECRET` / `PB_TSG_ID` stay
  GitHub secrets — dispatch inputs are visible in the Actions UI. This assumes
  ephemeral envs share an auth realm and accept a static test client; if each
  mints its own tenant, have the env provision a known test tenant at startup.
- `nightly.yml` reduces to one job: check out the latest released tag and run
  the acceptance suite against **production**. Nothing else. Its purpose is to
  catch prod drifting out from under the version customers are actually running,
  so both the ref and the target must be the released ones — not `main`, not
  staging. Needs a prod test tenant and credentials as GitHub secrets.

  The `schema-drift` job goes away. It regenerates from the live staging spec,
  which the provider can no longer do — it has neither the transforms nor
  `generator_config.yml`, and drift detection moves to cloud-apps. Nothing
  replaces it: regenerating `internal/generated/` from the committed IR is
  deterministic, so running it nightly re-checks inputs that have not changed.
  That check belongs in PR CI, where the IR does change.

## Flow

```mermaid
sequenceDiagram
    autonumber
    participant API as API dev
    participant CA as cloud-apps master
    participant EPH as ephemeral env
    participant TF as provider main
    participant STB as provider stable
    participant PROD as production
    participant REG as Terraform Registry

    API->>CA: open MR touching the spec
    CA->>EPH: spin up public ephemeral env
    CA->>CA: steps 1-12, commit artifacts, bot comments surface diff
    CA->>TF: GitHub App opens draft PR api-sync/mr-N
    Note over TF: provider dev writes CRUD
    TF->>EPH: acceptance suite against the ephemeral env
    Note over CA: Controls CODEOWNER approval - the only gate
    API->>CA: merge MR, tag apispec-N
    CA--)EPH: teardown
    CA->>TF: provider PR merges, tag apispec-N
    CA->>PROD: deploy on cloud-apps own cadence
    Note over TF,STB: soak - main ahead of stable
    TF->>STB: fast-forward to a chosen apispec-N
    STB->>REG: merge release-please PR, goreleaser publishes
```

| # | Event | State |
|---|---|---|
| 1 | cloud-apps MR opened | public ephemeral env spins up |
| 2 | cloud-apps CI runs steps 1–12, commits the three artifacts, bot comments | surface diff visible in the MR |
| 3 | cloud-apps CI pushes the four files to `api-sync/mr-<iid>`, opens a draft PR against provider `main` with the ephemeral URLs | provider PR open, draft |
| 4 | Provider dev writes CRUD; dispatches acceptance against the ephemeral env; Controls reviews both sides | provider PR green |
| 5 | API MR merges — gated by Controls approval, a human | `apispec-N` assigned, cloud-apps `master` tagged |
| 6 | Ephemeral env torn down; change deploys to the staging environment | — |
| 7 | Provider PR merges to `main` | provider `main` tagged `apispec-N` |
| 8 | cloud-apps deploys to prod on its own cadence — daily, weekly, unchanged | change becomes the customer contract |
| 9 | Soak: internal adoption and testing of provider `main` | `main` ahead of `stable` |
| 10 | Fast-forward `stable` to the chosen `apispec-N` commit; merge its release PR | tag → goreleaser → Terraform Registry |

Step 10 must follow step 8 for the changes it covers: a Registry release is
public and permanent, so never publish support for something not in prod.

cloud-apps' deploy cadence needs no change. Holding individual commits back from
a deploy is not possible anyway — a deploy moves prod to a `master` SHA and
ships everything before it.

## Open items

- Which branch is the provider's repo default, and therefore what the drift
  number measures.
- Ephemeral env credentials: static test client, or per-env tenant provisioning.
- changie → release-please migration.
- Optional cleanup, not now: `dedup_renames.json` is derivable from the IR (strip
  trailing underscores; if the stem is a Go keyword keep one), so it could stop
  crossing the boundary. Two small generated files cost nothing — skip it.
