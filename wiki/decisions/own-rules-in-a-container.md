# Decision: A container owns its rules, written inline

## The problem to solve
A policy's rules and sections had a resource each, plus `pb_policy_positions` to order them. The practitioner kept them in sync by id, and a new rule sat at the top of the policy until the positions were applied. A rule cannot exist outside a policy in the API, so a rule resource was a standalone object for something that is not one.

## The decision
Two containers own their rules, written inline:
- `pb_access_and_data_section` owns one section and its rules (`rules`).
- `pb_access_and_data_policy` will own a whole policy, its rules and sections (`items`).

There is no resource for a single rule. The rule's data source stays. The comparison of the designs and the proof of concept are in TW-55713.

What an inline rule is:
- The rule's schema without `id`, plus `tf_name`, its identity in the container, and `position`, a whole number with gaps (10, 20, 30). Only the order of the positions reaches the API.
- Written in a write-only list (Terraform 1.11 or later), so Terraform never stores it and a plan cannot print it. What the plan shows is `placements`, a computed map keyed by `tf_name` that holds the position, the id and the rule as the server stores it. One edit is one small change under its key.
- `unlisted` holds what the container holds and the configuration does not list. An apply deletes it, and the plan warns first.

## What it costs, and what was found
- **There are no write-only sets in the framework**, and a write-only attribute needs every child write-only and none Computed. The inline schema is made from the generated one by `core.WriteOnly`: sets become lists, Computed goes, and so does the generated custom type of a nested attribute. `core.ConvertRaw` turns what is written back into the generated type, so the rule's own request, state and dry-run code is reused as it is.
- **A rule moved between two section resources is recreated**, since each section knows only its own rules. Under one policy resource it keeps its id.
- **An import places every rule keyed by its name.** A configuration takes them over when `tf_name` equals that name.
- **The API does not serialize writers to one policy** (TW-57048), so writers in a provider process take turns (`shared.LockPolicy`) and an order call that the API rejects as incomplete is rebuilt from a fresh read.
- **The default rule has no flag in the API yet.** It is the last top-level rule, and it is pinned there.

## Where the code is
- The engine, in `internal/provider/shared/policyorder_*.go`, is independent of the policy family: it talks to an `OrderAPI` and an `OrderAdapter`.
- The A&D rule adapter, in `accessanddatarule/inline*.go`, reuses the rule's dry-run planning, so `wiki/decisions/use-the-dry-run-for-plans.md` applies to every inline rule.
- The setting `policy_management` says, per policy type, whether a policy is managed by one policy resource or by section resources.
