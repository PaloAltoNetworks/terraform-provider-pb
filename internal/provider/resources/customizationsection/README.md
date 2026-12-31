# `prismabrowser_customization_section`

A named container that groups customization rules in the policy. It has one
settable attribute, `name` — `id` and `priority` are server-assigned.

| | |
| --- | --- |
| Endpoint | `/v1/policy/customization/sections` |
| Resource | `prismabrowser_customization_section` |

## Files

| File | Contents |
| --- | --- |
| `types.go` | `Body` (request) and `Response` (GET) |
| `client.go` | the four HTTP calls, plus listing, ordering and deleting the section's rules |
| `schema.go` | generated schema plus overrides |
| `body.go` | `BodyFromPlan`: planned model → request |
| `state.go` | `StateFromAPI`: response → state |
| `resource.go` | the `core.Definition` |

## Things worth knowing

**Update is a PATCH, not a PUT.** The API offers both; `generator_config.yml`
points update at PATCH, so an omitted field keeps its current value rather than
being reset. The scaffold emitted PUT, which disagreed with that config.
`SectionPatchRequest` is `additionalProperties: false`, so sending `id` is a 400
rather than a field the API ignores.

**Every section shares one pair of schemas.** `SectionPostRequest` and
`SectionDetailed` are the same objects the sign-in, security and access-and-data
sections use, so this package is deliberately a near-copy of `signinsection`.
A difference between them is a bug in one of them, not a local decision.

**`positioning` is ignored in `generator_config.yml`.** The API accepts a
placement directive on both create and update, and this resource deliberately
does not send one — ordering belongs to `prismabrowser_policy_positions`, and two resources
writing position is two owners for one value. A new section is created at the top
of the policy and moved from there. `schema_test.go` fails if the attribute ever
comes back.

**`configurationVersion` is ignored too.** It is a query parameter on the GET,
and `tfplugingen-openapi` turns query parameters into attributes.

**`priority` is ignored too, for the same reason as `positioning`.** It is the
number that directive produces. `prismabrowser_policy_positions` can move a section at any
time, and this resource is not part of that apply — so a priority held here goes
stale silently, corrects itself on the next refresh, and never shows as drift. It
also cannot be pinned with `UseStateForUnknown`, so keeping it would render
`(known after apply)` on every plan that touches the section.

**`items` owns the rules inside the section.** Apply lists the policy, deletes
every rule in the section that is not listed, and sends the section-scoped
`PUT .../sections/{id}/positions` (cloud-apps MR !40736). A listed rule that sits
at the top level or in another section moves in. Two details:

- A rule the last apply listed and this one does not is **kept**, at the end, not
  deleted. It is on its way out: `prismabrowser_policy_positions` or another section lists
  it now and moves it, and the section PUT rejects a body that leaves out a rule
  still in the section. Which ids the last apply listed is kept in private state
  (`listed`), because `Read` writes out-of-band rules into `items`, so prior
  state cannot tell. After an import there is no last apply, so the first `Read`
  records the rules the section holds as listed, which is what the generated
  configuration declares. Removing one of them from `items` later keeps it in
  the section instead of deleting it.
- Out-of-band rules go last in state, so the plan shows one removal rather than
  every later index changing. `items[].name` is a label: it is never sent, and
  never overwritten for a rule already listed.

**There is no `ModifyPlan`.** Nothing to pin — `name` is Required, `id` is
Computed and handled by `UseStateForUnknown`.

**Renaming must not replace.** A replaced section loses its place in the policy
and takes its rules with it. `TestAccCustomizationSection_CRUD` asserts the
update step is an update.

Tests: `schema_test.go`, `body_test.go` and `state_test.go` need no credentials;
`resource_test.go` holds the acceptance tests and is in `package customizationsection_test`.
`state_test.go` is built on a GET captured from staging on 13 October 2026.

The general guide to adding a resource or an attribute is in the repository's
`CONTRIBUTING.md`. What follows is only what is specific to this one.
