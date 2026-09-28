# Framework constraint: an object `Default` is discarded for computed children

## Background
`MarkComputedNilsAsUnknown` marks an attribute as `"(known after apply)"` when it is:
- unconfigured
- `Computed`
- has no schema `Default` (see `wiki/framework-constraints/mark-computed-nils-as-unknown.md`). 

The documented solution is to give the attribute a `Default`. <br/>
For a nested object that means `objectdefault.StaticValue`, which the [docs](https://developer.hashicorp.com/terraform/plugin/framework/resources/default) page presents as an ordinary thing to do. **It doesn't work.**

## Constraint/Behavior
A `Default` only suppresses `"(known after apply)"` for the attribute carrying it. <br/>
Child-attributes of an object are treated as completely different attributes, so unless they have their own `Default`, they are also marked as `"(known after apply)"`.

Measured on `pb_sign_in_rule`, with no `scope` configured:

| `Default` attached to | planned `scope` |
|---|---|
| nothing | `scope = (known after apply)` |
| `scope` | `scope = { users = (known after apply), … }` |
| `scope` + the five dimensions | `scope = { users = { is_any = (known after apply), … }, … }` |
| `scope` + dimensions + all 11 leaves | concrete: `is_any = true`, every list `[]` |

Only the last row plans. Defaulting the leaves is not a substitute for defaulting the object:
- An **object** default fires only when the whole object is null, so it can never contradict configuration.
- A **leaf** default fires whenever that leaf is null, including beside configured siblings. It is correct only where the leaf has one unconditional value — `scope.users.is_any` does not, and a static `true` plans an empty list over a configured one.

Minimal reproduction: https://github.com/nirkahana8/terraform-provider-hashicups-defaultbug-repro/tree/defaultbug-repro/defaultbug-repro

## Impact
1. There's no way to define an object default in the schema.
2. Attaching a default value to an object should be done using a resource-level plan-modifier
