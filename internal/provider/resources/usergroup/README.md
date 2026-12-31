# `prismabrowser_user_group`

A local group of Prisma Browser users, which rules can reference by `id`.

| | |
| --- | --- |
| Endpoint | `/v1/user-groups` |
| Resource | `prismabrowser_user_group` |
| Data source | `prismabrowser_user_group` (same endpoint, so it lives here) |

## Files

| File | Contents |
| --- | --- |
| `types.go` | `Body` (create request), `UpdateBody` (PUT request) and `Response` (GET) |
| `client.go` | the HTTP calls; `GetGroup` reads the group alone, `Read` adds its members, `IDsByName` finds a group by name for the data source |
| `schema.go` | generated schema plus overrides |
| `body.go` | `BodyFromPlan` and `UpdateBodyFromPlan`: planned model → requests |
| `state.go` | `StateFromAPI` and `DataSourceStateFromAPI`: response → state, sharing `memberSet` |
| `errors.go` | `explain()`: adds a hint to the API's vague 400 messages |
| `resource.go` | the definition of the resource: its lifecycle, sequencing the calls |
| `datasource.go` | the singular data source |

Unit tests need no credentials. `resource_crud_test.go` holds an in-memory fake
of the API that follows the same rules as the real one. `resource_test.go`,
`datasource_acc_test.go` and `sweep_test.go` are acceptance tests in
`package usergroup_test`. They need `PB_CLIENT_ID`, `PB_CLIENT_SECRET`,
`PB_TSG_ID` and `PB_TEST_USER_IDS` (a comma-separated list of at least four real
user ids). `make sweep` deletes leftover groups whose name starts with
`tf-acc-test`.

The general guide to adding a resource or an attribute is in the repository's
`CONTRIBUTING.md`. What follows is only what is specific to this one.

## What is specific to this resource

Probed on the QA tenant on 2026-10-14, except the rename and empty-`PUT` rows, which come from cloud-apps MR 40033.

| Topic | Behaviour |
| --- | --- |
| Defaults | The spec declares none for this endpoint, and none were observed. |
| `user_ids` omitted | Same as `[]`. The API creates an empty group, and an empty group reads back with no members. |
| Members on read | `UserGroup` carries no member list. They are read with `GET /v1/user-groups/{id}/members`, a preview operation that needs the header `x-prisma-browser-preview: user-group-members` and reads the draft configuration. `GET /v1/users?groupId=` is not used: it reads only the active configuration, so a group that exists only in the draft shows no members. |
| Update | `PUT` takes an optional `name` and optional `users: [{userId, action: add\|remove}]`, so a rename and member changes can go in one call. Adding an existing member and removing a non-member both succeed. |
| Empty `PUT` | A body with neither `name` nor `users` returns 400, so no call is made when nothing changed. |
| Emptying a group | Removing every member is valid and leaves an empty group. Older backends answered 400 "group cannot be without users"; that was removed in cloud-apps TW-55282. |
| Rename | Done in place with `name` in the `PUT` body, which needs cloud-apps MR 40033 (TW-55957). Older backends ignore `name`, so the rename would silently not apply. |
| Errors | An unknown user id returns "failed to findExistentUsers". A duplicate name returns "failed to create local group" on create and "already exist" on rename. |

Known gap: whether groups with `provider: sso` can be edited is untested.

### Data source lookup by name

Exactly one of `id` and `name` is set. `GET /v1/user-groups` has no name filter
(any undocumented parameter is a 400), so `IDsByName` pages through every group
on the draft version and keeps exact, case-sensitive matches; the group is then
read by id. Names are not unique: cloud-apps checks names case-insensitively
only among local groups, and groups synced from SSO are created with no check,
so two of them, or one of them and a local group, can share a name. Several
matches are an error listing their ids; no match is an error naming the name.
