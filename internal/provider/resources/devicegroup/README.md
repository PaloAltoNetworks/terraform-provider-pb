# `pb_device_group`

A Prisma Browser device group: a name, a platform, and the posture checks a
device must pass to belong to it. Rules reference it by `id`.

| | |
| --- | --- |
| Endpoint | `/v1/device-groups` |
| Resource | `pb_device_group` |
| Data source | `pb_device_group` (same endpoint, so it lives here) |

## Files

| File | Contents |
| --- | --- |
| `types.go` | `Body` (request) and `Response` (GET) |
| `client.go` | the four HTTP calls; an empty id is rejected and the id is path-escaped |
| `schema.go` | generated schema plus overrides |
| `body.go` | `BodyFromPlan`: planned model → request |
| `state.go` | `StateFromAPI`: response → state |
| `resource.go` | the lifecycle: create, read, update, delete and import by `id` |

Tests: `schema_test.go`, `types_test.go`, `body_test.go`, `state_test.go` and
`resource_crud_test.go` (the lifecycle against an in-memory API) need no credentials;
`resource_test.go` holds the acceptance tests and is in `package devicegroup_test`.

The general guide to adding a resource or an attribute is in the repository's
`CONTRIBUTING.md`. What follows is only what is specific to this one.

## What is specific to this resource

Read from cloud-apps (`device_group_field_mapping.go`,
`ogen_device_group_support.go`, `userdevicemodels/model/devicegroup.go`) and
probed on the staging tenant on 2026-10-15.

### Membership is not managed

There is no member list to write. Each browser evaluates its own device
against the group's enabled checks and reports the groups it matches. The
request body has no `devices` field (one sent is ignored), so the resource
leaves `devices` out. The data source returns it.

### Schema

Everything under `attributes` is plain Optional, set by
`scripts/transforms/optionalize_controls.py`. The server fills in only these:

| Attribute | Omitted on write | Why it stays Computed |
| --- | --- | --- |
| every check's `negate` | reads back `false` | spec default `false`, honoured |
| `os_version.windows.any`, `mac_os.any`, `linux.any` | read back `false` | spec default `false`, honoured |

Three lists read back as `[]` when omitted: `os_version.windows.versions[].editions`,
`registry.reg_keys[].values` and `device_manufacturer.selected_vendors[].models`.
The server never stores an empty list, so `[]` on read always means "not set"
and is decoded as null.

### Updates replace

`PUT` is a full replace: a check left out of the body is disabled. Both `name`
and `platform` are required, and `platform` changes in place. On a platform
change, checks that do not apply to the new platform are wiped.

### Disabled checks

A check sent with `enabled = false` is accepted but left out of GET. Leaving a
check out and setting `enabled = false` both disable it. When configuration
sets `enabled = false`, the configured block is written back into state so the
apply stays consistent.

### Platforms

A check that does not apply to the platform is accepted and silently dropped,
so the provider rejects it at plan time.

| Platform | Checks it keeps |
| --- | --- |
| Desktop Browser | every check except the `mobile_*` ones |
| Mobile Browser | the six `mobile_*` checks and `device_manufacturer` |
| Browser Extension | `os_version`, `browser_brand`, `mobile_device_type` |
| Chromebook | none |

### Other rewrites

| Topic | Behaviour |
| --- | --- |
| `privileged_process.negate` | stored inverted, read back inverted again, so it round-trips |
| `mobile_root_jail_break_status` | stored with negate forced true; the API has no `negate` field for it |
| `cs_zta_score` | only one of `basic_score` > `overall_score` > `breakdown_scores` is kept, the others are dropped |
| `device_manufacturer` | a manufacturer listed twice gets the first entry's `models` on both |
| empty lists | `serials = []` and the like read back absent |
| order | every list keeps the order it was sent in |

### Errors

| Case | API response |
| --- | --- |
| Duplicate name on create (case-insensitive) | 409 "group name already exists" |
| Duplicate name on update, or a rename that only changes case | 400 "failed to update device group" |
| Broken `registry` or `mobile_os_version` rule on update | 400 "failed to update device group" |
| Same on create | 500 "An unexpected error occurred" |
| Delete of a group a rule uses | 400 "failed to delete device group" (from code, not probed) |
| More than 500 groups on create | 400 "device groups count N exceeds maximum 500" (from code, not probed) |
