# `pb_user_group`

A local group of Prisma Browser users, which rules can reference by `id`.

| | |
| --- | --- |
| Endpoint | `/v1/user-groups` |
| Resource | `pb_user_group` |

## Files

| File | Contents |
| --- | --- |
| `types.go` | `Body` (request) and `Response` (GET) |
| `client.go` | the HTTP calls, implementing `core.API`; `Group` reads the group alone, `Read` adds its members |
| `schema.go` | generated schema plus overrides |
| `body.go` | `BodyFromPlan`: planned model → request |
| `state.go` | `StateFromAPI`: response → state |
| `errors.go` | `explain()`: adds a hint to the API's vague 400 messages |
| `validations.go` | `ModifyPlan`: rejects a rename and emptying a filled group at plan time |
| `resource.go` | the `core.Definition` |

Unit tests need no credentials. `resource_crud_test.go` holds an in-memory fake
of the API that enforces the staging rules above. `resource_test.go` and `sweep_test.go` are acceptance tests in
`package usergroup_test`. They need `PB_CLIENT_ID`, `PB_CLIENT_SECRET`,
`PB_TSG_ID` and `PB_TEST_USER_IDS` (a comma-separated list of at least four real
user ids). `make sweep` deletes leftover groups whose name starts with
`tf-acc-test` or `tw54734-`.

The general guide to adding a resource or an attribute is in the repository's
`CONTRIBUTING.md`. What follows is only what is specific to this one.

## What is specific to this resource

Probed on the QA tenant on 2026-10-14.

| Topic | Behaviour |
| --- | --- |
| Defaults | The spec declares none for this endpoint, and none were observed. |
| `user_ids` omitted | Same as `[]`. The API creates an empty group, and an empty group reads back with no members. |
| Members on read | `UserGroup` carries no member list. They are read with `GET /v1/users?groupId=<id>`, a filter that is not in `apispec.yml`. |
| Update | `PUT` takes `users: [{userId, action: add\|remove}]`. Adding an existing member and removing a non-member both succeed. |
| Empty `PUT` | `users: []` returns 400 "user ids not specified", so no call is made when nothing changed. |
| Emptying a group | Removing the last member returns 400 "group cannot be without users". Swapping the sole member in one request works. The provider rejects going from members to none at plan time. |
| Rename | `name` in a `PUT` body is ignored, so a rename cannot be done in place. The provider rejects it at plan time with an error that says to recreate the group. |
| Errors | An unknown user id returns "failed to findExistentUsers". A duplicate name returns "failed to create local group". |

Known gap: whether groups with `provider: sso` can be edited is untested.
