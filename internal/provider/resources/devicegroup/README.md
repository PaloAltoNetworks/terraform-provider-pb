# `prismabrowser_device_group`

A Prisma Browser device group: a name, a platform, and the posture checks a
device must pass to belong to it. Rules reference it by `id`.

| | |
| --- | --- |
| Endpoint | `/v1/device-groups` |
| Resource | `prismabrowser_device_group` |
| Data source | `prismabrowser_device_group` (same endpoint, so it lives here) |

## Files

| File | Contents |
| --- | --- |
| `types.go` | `Body` (request) and `Response` (GET) |
| `client.go` | the four HTTP calls, plus `IDsByName` for the data source; an empty id is rejected and the id is path-escaped |
| `schema.go` | generated schema plus overrides |
| `body.go` | `BodyFromPlan`: planned model → request |
| `state.go` | `StateFromAPI` and `DataSourceStateFromAPI`: response → state |
| `resource.go` | the lifecycle: create, read, update, delete and import by `id` |
| `datasource.go` | the singular data source |
| `validations.go` | plan-time rules, listed under Plan-time validation |
| `errors.go` | hints appended to vague API errors |

Tests: `schema_test.go`, `types_test.go`, `body_test.go`, `state_test.go`,
`validations_test.go`, `errors_test.go`, `resource_crud_test.go` (the
lifecycle against an in-memory API), `datasource_test.go` and
`datasource_errors_test.go` need no credentials; `resource_test.go` and
`datasource_acc_test.go` hold the acceptance tests and `sweep_test.go` the
sweeper for `tf-acc-test` groups, all in
`package devicegroup_test`.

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

### Data source

The data source shows the group exactly as GET returns it, because it has no
configuration to fill gaps from.

| Topic | Behaviour |
| --- | --- |
| Disabled checks | absent: GET omits a check stored with `enabled = false` |
| `attributes` | an object even when no check is enabled, so `attributes.screen_lock` reads as null rather than failing |
| `devices` | the ids of devices whose browsers report a match, `[]` when none |
| `created_by`, `updated_by`, `created_at`, `updated_at` | ignored, as in the resource: they are audit fields, not configuration |
| Unknown `id` | an error naming the id, not an empty result |
| Lookup by `name` | exactly one of `id` and `name` is set. `GET /v1/device-groups?deviceGroup.name=` matches substrings, case-sensitively (`NameContains` in cloud-apps), so `IDsByName` keeps only exact matches and the group is then read by id. No match is an error naming the name; several matches list their ids. Names are unique ignoring case, so several exact matches should not happen |

### Schema

`attributes` and each check in it are plain Optional, set by
`scripts/transforms/optionalize_device_group_attributes.py`. A check left out is
null in the plan, and removing one disables it.

Every field inside a check is plain Optional too, set by
`scripts/transforms/optionalize_device_group_fields.py`, except the ones with a
default, which the framework requires to be Computed. The server never fills a
field that was left out, apart from the defaults below, so an omitted field plans
null. Removing a field, such as `firewall.specific_vendors`, therefore plans a
change and clears it on the server, and a field left out of a disabled check is
null in state with nothing to resolve. Because those fields are plain Optional,
`soften_conditionally_required.py` leaves the ones the API requires Required, so
Terraform rejects `reg_keys = [{}]` itself and `validations.go` does not repeat it.

Today the server fills in only these:

| Attribute | Omitted on write | |
| --- | --- | --- |
| every check's `negate` | reads back `false` | spec default `false`, honoured |
| `os_version.windows.any`, `mac_os.any`, `linux.any` | read back `false` | spec default `false`, honoured |

Three lists read back as `[]` when omitted: `os_version.windows.versions[].editions`,
`registry.reg_keys[].values` and `device_manufacturer.selected_vendors[].models`.
The server never stores an empty list, so `[]` on read always means "not set"
and is decoded as null. A list configured as `[]` reads back null, so `state.go`
keeps the configured `[]` where the response has none.

There is no `ModifyPlan`. `id` is the only Computed top-level attribute, and
`UseStateForUnknown` keeps it stable. The nested `false` defaults come from the
schema. Holding `attributes` at its prior value would stop a practitioner from
removing the block, which is how every check gets disabled. The acceptance
tests `TestAccDeviceGroup_desktopAllChecks` and `_mobileAllChecks` enable every
check with the server-filled values omitted, and the plan after refresh is
empty, so no nested check needs a plan modifier either.

### Updates replace

`PUT` is a full replace: a check left out of the body is disabled. Both `name`
and `platform` are required, and `platform` changes in place. On a platform
change, checks that do not apply to the new platform are wiped.

### Disabled checks

A check sent with `enabled = false` is accepted but left out of GET. Leaving a
check out and setting `enabled = false` both disable it. When configuration
sets `enabled = false`, the configured block is written back into state so the
apply stays consistent.

Import cannot recover a disabled check, so the first plan after an import adds
it back as an update. That update is harmless and settles, so `ImportIgnores()`
is empty rather than listing every check.

### Platforms

A check that does not apply to the platform is accepted and silently dropped,
so the provider rejects it at plan time, even with `enabled = false`.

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

### Plan-time validation

`validations.go` rejects at plan time what the API rejects with a vague error
or accepts and silently changes. Each rule was probed on staging. Unknown
values are skipped, because validation runs again once they resolve.

| Rule | What the API does otherwise |
| --- | --- |
| A check must apply to `platform` (table above) | drops it without an error |
| An enabled `registry` needs 1 to 10 `reg_keys` | create 500, update 400 |
| Each `reg_keys[].path` is non-empty and starts with a full hive and a backslash, such as `HKEY_USERS\`, in any letter case | create 500, update 400 |
| A non-empty `mobile_os_version.{ios,android}.os` has exactly one `latest = true` entry, even when the check or the entry is disabled | create 500, update 400 |
| `cs_zta_score` sets one of `basic_score`, `overall_score`, `breakdown_scores` | keeps the first and drops the rest |
| `device_manufacturer.selected_vendors` lists each manufacturer once | copies the first entry's `models` onto the duplicates |

A disabled `registry` is not checked, because the API does not check it either.

### Errors

`errors.go` appends the likely cause to the errors that do not name one.

| Case | API response | Hint added |
| --- | --- | --- |
| Duplicate name on create (case-insensitive) | 409 "group name already exists" | names are unique, or import the existing group |
| Duplicate name on update | 400 "failed to update device group" | another group already uses the name |
| A rename that only changes letter case | 400 "failed to update device group" | rename to something else first, then to the target |
| Broken `registry` or `mobile_os_version` rule on update | 400 "failed to update device group" | none; caught at plan time |
| Same on create | 500 "An unexpected error occurred" | none; caught at plan time |
| Delete of a group a rule uses | 400 "failed to delete device group" (from code, not probed) | a policy rule most likely still uses it |
| More than 500 groups on create | 400 "device groups count N exceeds maximum 500" (from code, not probed) | the tenant limit |
