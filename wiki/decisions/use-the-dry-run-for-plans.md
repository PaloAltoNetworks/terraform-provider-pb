# Decision: Use the server's dry run for plans

## The problem to solve
`wiki/decisions/use-plan-modification.md` decided that the provider plans every computed attribute itself. Doing that by hand meant the provider had to know what the server does with each field:
- which values it fills in when they are omitted, and with what;
- which values it omits from a read when they equal a default (the "false booleans");
- which fields change when another field changes (`tracking` by `log_level`, for example);
- which combinations it rejects, copied into thousands of lines of `ValidateConfig`.

Every server change could silently break that copy, and it showed up as "Provider produced inconsistent result after apply".

The policy rule endpoints accept `?dryRun=true` on POST and PUT. The server validates and resolves the rule and returns it without saving.

## The decision
Rules whose endpoints support the dry run plan from it, always. Since a rule is written inside a container (`wiki/decisions/own-rules-in-a-container.md`), "the rule" below is each rule of a section or a policy, planned one by one, and the records of private state are kept per rule, named by its `tf_name`. The provider keeps no copy of server rules. It keeps only:
- generic machinery that works by path (`internal/core/dryrun.go`);
- shape mapping from the resolved rule to the GET shape (references, urls), which is about whole sections, never about fields inside controls;
- one method per known server gap, each deleted when its gap is fixed.

The mechanics:
- **Plan**: the configuration goes to the dry run. Computed values the configuration leaves out take the resolved value. Configured values stay as written.
- **Apply**: state is the GET. A configured value is kept when the GET equals what the write promised for it. That is how a default the server omits survives.
- **Refresh**: when state and the GET differ, a dry run of the state separates a kept default from drift.
- **Unknown configuration**: when it still holds unknown values, no dry run runs and no computed value is planned. Terraform plans again during apply. For the same reason these resources carry no schema defaults.

## Consequences
- `terraform validate` no longer checks rule logic, because it runs without credentials. `terraform plan` does, using the server's own messages, which name API fields.
- A plan makes a request for a rule that is new, changed, or has no record of its last apply. A rule that has not changed makes none. A refresh makes one only for a rule whose GET changed since it was last checked. See "Skipping the dry run for a rule that has not changed".
- After `terraform import`, a configured default the server omits shows one update that changes nothing.
- A gap between the dry run and GET is a server bug. The provider covers it with a named, temporary method instead of field knowledge.

`pb_access_and_data_rule` uses this first; see its README. Security and customization rules follow. Sign-in rules wait for the server to add the dry run.

## Skipping the dry run for a rule that has not changed
A dry run per rule on every plan is a request per rule even when nothing changed, and a rule that configures a value the server leaves out also paid one on every refresh. Each apply therefore leaves two fingerprints in private state:
- `config_sha256`: the request the configuration asks for. Create and Update write it. Read deletes it when a refresh finds the rule changed outside Terraform.
- `read_sha256`: the GET the state was last written from, without priority and section, which state never holds. Create and Update write it. Read keeps it current.

The plan skips the dry run when the request still has its fingerprint and the plan equals the state. The refresh skips it when the GET still has its fingerprint. Anything else dry-runs as before, so a missing record costs a request and never a wrong plan.

Why a hash of the request and not the plan: Terraform proposes the prior value for a computed attribute the configuration no longer sets, so a removed line leaves the plan equal to the state. Only the request shows that the user now wants the server's default.

Why Read deletes `config_sha256` on drift: a value the configuration leaves out that changed outside Terraform also leaves the plan equal to the state, with the same request. Without the deletion the plan would show no change, and a later unrelated edit would revert the value without warning.

### What Terraform does with private state
Checked with a probe provider under Terraform 1.15.7, one command at a time. The design relies on all of it.
- A key `Read` writes reaches `ModifyPlan` in the same run, before anything is saved. This is what lets a refresh tell the plan about drift.
- `terraform plan` never saves private state. Whatever `Read` or `ModifyPlan` changes is redone on the next plan until an `apply` saves it. A `terraform apply` that reports "No changes" does save what `Read` wrote, deletions included.
- Private state written by `ModifyPlan` on a plan with no changes is discarded, so a record can only be written by Create or Update.
- `terraform apply` runs `ModifyPlan` a second time, in a different provider process, with the refreshed private state. `Update` sees the key the second run wrote. A rule that has not changed is not applied, so it skips in neither phase.
- Private state written by `ImportState` reaches the import's own `Read`, and the key `Read` writes is saved. No `config_sha256` exists after an import, so an imported rule that never changes dry-runs on every plan until it does.
- `terraform plan -refresh=false` runs `ModifyPlan` without a `Read` and with the saved private state. The check that the plan equals the state covers it.
- A rule changed outside Terraform whose plan then comes out as no change keeps no `config_sha256`: a no-change apply saves the deletion and nothing writes it again. Every later plan dry-runs, as before this decision, until the rule next changes.
