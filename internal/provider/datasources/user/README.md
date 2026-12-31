# `prismabrowser_user`

A Prisma Browser user, as synced from the tenant's identity providers. Rules
reference users by `id`; this data source finds that id from an email.

| | |
| --- | --- |
| Endpoint | `/v1/users` |
| Data source | `prismabrowser_user` |
| Resource | none: users are not created through the API |

## Files

| File | Contents |
| --- | --- |
| `types.go` | `Response` (GET, and one row of the list) |
| `client.go` | `Read` by id and `UsersByEmail` |
| `state.go` | `DataSourceModel` and `DataSourceStateFromAPI`: response → state |
| `datasource.go` | the data source: generated schema plus overrides, and the lookup |

`datasource_test.go` needs no credentials and holds an in-memory fake of the
API. `datasource_acc_test.go` needs `PB_CLIENT_ID`, `PB_CLIENT_SECRET`,
`PB_TSG_ID` and `PB_TEST_USER_IDS` (at least one real user id).

## What is specific to this data source

Read from cloud-apps (`device-service/internal/controllers/mtlsopenapi`,
`handler.go` and `ogen_user_support.go`).

| Topic | Behaviour |
| --- | --- |
| Lookup | exactly one of `id` and `email` is set. An email is resolved with `GET /v1/users?user.email=`, an exact, case-sensitive match, and the user is then read by id |
| Several matches | an error listing their ids, each with its `provider` (for example `0UR01 (scm), 0UR02 (cie)`), the one field that tells them apart. Only users of one identity provider type have a unique email; users from different providers can share one |
| Deleted users | `GET /v1/users/{id}` returns them, the list does not, so a deleted user is found by id but not by email |
| `configurationVersion` | not sent: users are not versioned and the endpoint rejects the parameter (see `internal/provider/client`) |
| `device_ids`, `user_groups` | sets, because the API promises no order. The server always sends both arrays, `[]` when empty |
| `status` | `active` or `suspended`. The server reports a user suspended with a device wipe as `active` |
| Ignored | `deletedTime` (never set by the server, so always `0001-01-01`), `firstSeen` and `lastSeen` (change on every sign-in), `provider` (decoded only for the several-matches error), and the timestamps and provider of each `userGroups` entry. Listed under `ignores` in `generator_config.yml` |
