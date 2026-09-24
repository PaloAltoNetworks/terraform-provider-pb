# Framework constraint: MarkComputedNilsAsUnknown

## Background
When running `terraform plan`, terraform starts with the configuration, and ends with a plan.
It does several things in the process. This is called the "Plan Modification Process" (see https://developer.hashicorp.com/terraform/plugin/framework/resources/plan-modification)

![The Plan Modification Process, from the terraform-plugin-framework documentation](../images/plan-modification.png)

`MarkComputedNilsAsUnknown` is step 2 of that list. <br/>
It might set many attributes in the plan as `"(known after apply)"`, and it's important to know why, and how to avoid it.

## Constraint/Behavior
After terraform core creates the **proposed new state** (see `wiki/framework-constraints/proposed-new-state.md`), it compares it to the prior state. <br/>
If they differ, it triggers `MarkComputedNilsAsUnknown`.


`MarkComputedNilsAsUnknown` will mark every attribute as `"(known after apply)"` if it meets the following conditions:
- it is not configured
- it is `Computed` in the schema
- it has no schema `Default`

It doesn't matter if this attribute has a value in the prior state. <br/>
The code is in `terraform-plugin-framework`, in `internal/fwserver/server_planresourcechange.go`: `PlanResourceChange` makes the call, and `MarkComputedNilsAsUnknown` is defined in the same file.

## Impact
A single small edit turns every unconfigured computed attribute in the resource into `(known after apply)`. <br/>
Several ways to work around it:
- If you know the default value of that attribute, put it in the schema by using the `Default` annotation.
- If the attribute really doesn't get filled by the server when empty, then don't mark it as `computed_optional`, mark it as `optional`.
- Eventually, you can always use plan-modification and handle how this attribute should appear in the plan (see `wiki/decisions/use-plan-modification.md`)  