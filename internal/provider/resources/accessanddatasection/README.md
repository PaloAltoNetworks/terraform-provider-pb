# `pb_access_and_data_section`

A section and the rules in it. It owns them: it creates, updates and deletes the rules `rules` lists, puts
them in the order of their positions in the same apply, and deletes any rule it holds that `rules` does not
list. `name` and `rules` are what a practitioner sets; `id` is server-assigned, and `placements` and
`unlisted` are computed from `rules`, which is write-only (Terraform 1.11 or later).

| | |
| --- | --- |
| Endpoint | `/v1/policy/access-and-data/sections` |
| Resource | `pb_access_and_data_section` |

## Files

| File | Contents |
| --- | --- |
| `types.go` | `Body` (request, with `positioning` on create only) and `Response` (GET) |
| `client.go` | the four HTTP calls for the section itself |
| `model.go` | `Model`: the plan and the state |
| `schema.go` | the generated schema plus `rules`, `placements` and `unlisted` |
| `body.go`, `state.go` | planned model → request, response → state, for the section itself |
| `resource.go` | the sequencing around the engine and the rule adapter |

Everything about the rules is not here. Planning, writing, ordering and reading them is the engine in
`internal/provider/shared/policyorder_*.go` and the rule adapter in `accessanddatarule/inline*.go`; this
package decides when to call them.

Tests: `unit_test.go`, `schema_test.go`, `body_test.go` and `state_test.go` need no credentials, and
`unit_test.go` runs the resource against a small fake API. `resource_test.go` holds the acceptance tests, in
`package accessanddatasection_test`; they need the provider set to `sections`, which their configurations do.

The general guide to adding a resource or an attribute is in the repository's
`CONTRIBUTING.md`. What follows is only what is specific to this one.

## What is specific to this resource

**The section owns its rules.** An apply deletes a rule in the section that `rules` does not list, and a
refresh shows such a rule in `unlisted` first, so the plan warns before the apply deletes it. A rule moved
from one section resource to another is recreated with a new id, since each section knows only its own.

**It only works with `policy_management.access_and_data = "sections"`.** With the default, `policy`, one policy
resource owns the whole policy and deletes any section it does not list, so a section resource is a plan
error that says how to change the setting (`shared.RequirePolicyManagement`).

**Rules are created at the bottom of their section, and a section at the bottom of the policy.** Both are sent
with `positioning`, so nothing new outranks what is already there. The ordering that follows uses
`PUT .../sections/{id}/positions` with the ids of the rules, once, and not at all when the order is already
right. The call is deployed but not in `apispec.yml`; its contract is in cloud-apps' MR for TW-56980.

**A section's own place in the policy is not managed.** It stays where the API put it, or where someone moved
it. `positioning` and `priority` are ignored in `generator_config.yml` for the section itself, and
`schema_test.go` fails if either comes back.

**Update of the section is a PATCH, not a PUT.** `SectionPatchRequest` is `additionalProperties: false`, so
sending `id` is a 400. Only the name is sent, and only when it changed.

**Writers to the policy take turns** (`shared.LockPolicy`), because the API does not serialize them
(TW-57048). The engine does it for the rules; this package does it around the section's own calls.

**A failed create keeps what it made.** The state then holds the section and the rules created before the
failure, and Terraform marks it tainted, so the next apply deletes them instead of leaving them behind.

**Renaming must not replace.** A replaced section loses its place in the policy and takes its rules with it.
`TestAccAccessAndDataSection_CRUD` asserts the update step is an update.

**An import places every rule the section holds, keyed by its name.** A rule in the configuration is taken over
when its `tf_name` equals that name; otherwise the imported rule is unlisted and a new one is created.

**The recorded response in `state_test.go` is shaped from the spec, not captured from a tenant.**
