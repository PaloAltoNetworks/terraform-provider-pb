# Decision: Use resource-level plan modifiers

## The problem to solve
plan-modification is an essential aspect of every Terraform provider.
When running `terraform plan`, the provider should know if:
1. The current state matches the configuration ("No changes")
2. There should be a plan, and a following http request.
3. An attribute cannot be updated in-place, and so the entire resource should be destroyed and re-created.

<br/>
Usually, the most common tool for that is attribute level plan modifiers. See https://developer.hashicorp.com/terraform/plugin/framework/resources/plan-modification#attribute-plan-modification
<br/>

<br/>The problem is, this repo is OpenAPI spec driven (see `wiki/decisions/use-committed-scripts-for-spec-modifications.md`), and the go types generated from `tfplugingen-framework` are created as "custom types".
<br/>The issue with custom types, specifically ones that are nested attributes- is that using an attribute-level plan-modifier on them requires the returned value of the plan-modifier to be a known value. When an unknown value is returned, terraform crashes with an error (see https://discuss.hashicorp.com/t/using-plan-modifiers-like-usestateforunknown-on-generated-singlenested-attributes/77618)
<br/>Since we cannot guarantee the result of those plan-modifiers will always be a known value, then they are unsafe to use.

### How does this issue looks like:
Attaching any `planmodifier.Object` to a generated nested attribute (for example `objectplanmodifier.UseStateForUnknown()` on a nested attribute called `engine`, which is currently `null` in the state) fails during `terraform plan`:
```
Error: Attribute Missing

  kind is missing from object
```
The reason is that attribute plan modification calls `ValueFromObject` on the attribute's generated `CustomType`, and the generated implementation rejects any object that doesn't carry every one of its attributes. This happens with every plan modifier, not just `UseStateForUnknown`.
Reported here, still unanswered: https://discuss.hashicorp.com/t/using-plan-modifiers-like-usestateforunknown-on-generated-singlenested-attributes/77618

## The decision
Don't attach attribute-level plan modifiers to generated nested attributes.
Do the plan modification at the resource level instead, by implementing `ModifyPlan` on the resource. There you work with the whole plan and state directly and never go through the generated custom type, so the strict `ValueFromObject` is never called.
