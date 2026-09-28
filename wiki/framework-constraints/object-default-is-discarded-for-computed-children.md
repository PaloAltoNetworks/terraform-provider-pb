# Framework constraint: an object `Default` is discarded for computed children

## Background
`MarkComputedNilsAsUnknown` marks an attribute as `"(known after apply)"` when it is unconfigured, `Computed`, and has no schema `Default` (see `wiki/framework-constraints/mark-computed-nils-as-unknown.md`).
The documented escape is to give the attribute a `Default`. For a nested object that means `objectdefault.StaticValue`, which is what the [Default](https://developer.hashicorp.com/terraform/plugin/framework/resources/default) page and the behavior table in [framework#726](https://github.com/hashicorp/terraform-plugin-framework/issues/726) describe.

`pb_sign_in_rule` has a `scope` attribute — five dimensions (`users`, `locations`, `public_ips`, `private_ips`, `device_groups`), each an object of an `is_any` bool and one or two id lists. Every level is `Optional+Computed`, so an unconfigured `scope` is `(known after apply)` on every plan.

## Constraint/Behavior
A `Default` only suppresses `"(known after apply)"` for the exact attribute carrying it. `MarkComputedNilsAsUnknown` visits every attribute independently, so it keeps the object the default just populated and then re-marks each computed child unknown, discarding the child values the default supplied.

Measured against the staging tenant, on a rule with no `scope` in the configuration:

| `Default` attached to | planned `scope` |
|---|---|
| nothing | `scope = (known after apply)` |
| `scope` | `scope = { users = (known after apply), … }` |
| `scope` + the five dimensions | `scope = { users = { is_any = (known after apply), users = (known after apply) }, … }` |
| `scope` + dimensions + all 11 leaves | fully concrete: `is_any = true`, every list `[]` |

**Object-level defaults are not supported.** Only the last row produces a usable plan, and it does not get there with an object default — it gets there because every leaf carries one of its own.

Defaulting the leaves is not the same thing as defaulting the object, and is not a substitute for it:

- An **object** default fires only when the entire object is null in configuration. Its contents can never contradict the practitioner, because if they wrote any part of the object the default does not run. Attaching one is safe even when the leaves inside it vary.
- A **leaf** default fires whenever that leaf is null, including when its siblings *are* configured. It is only correct when the leaf has exactly one default value, unconditionally, regardless of what the practitioner wrote next to it.

Written up with a minimal `hashicups` reproduction here: https://github.com/nirkahana8/terraform-provider-hashicups-defaultbug-repro/tree/defaultbug-repro/defaultbug-repro

## Impact
`scope` is exactly the case where defaulting the leaves is wrong. `is_any` has no unconditional default: the API sets it to `false` when a list is given, and `ScopeToPlan` in `internal/provider/shared/scope.go` encodes the same rule — if `is_any` is true the dimension is rewritten with an empty list.

Attaching `booldefault.StaticBool(true)` to `scope.users.is_any` therefore corrupts any rule that configures a list. A rule with `scope = { users = { users = [...] } }` fails its plan:

```
Error: Provider produced invalid plan

Provider ... planned an invalid value for pb_sign_in_rule.allow_corp.scope.users.users:
planned value cty.ListValEmpty(cty.String) does not match config value
cty.ListVal([]cty.Value{cty.StringVal("0UR..."), cty.StringVal("0UR...")}).
```

A leaf `Default` is a constant, so it cannot express "true only when no list was configured" — which is what `is_any` means. An object default on `scope` *could* express it, since it would only ever fire on a fully absent `scope`, but the framework discards it.

So `scope` gets no default at all. An unconfigured `scope` stays `(known after apply)` on create. On update it does not appear, because `getScopePlan` in `internal/provider/resources/signinrule/plan.go` returns the prior scope when nothing is configured — resource-level plan modification, per `wiki/decisions/use-resource-level-plan-modifiers.md`.

Use a leaf `Default` only where that leaf's value is constant and independent of its siblings. Do not reach for one to work around a discarded object default.
