# Framework constraint: The proposed new state

## Background
In trivial cases, running `terraform plan` right after `terraform apply` returns `"No changes"` (even without plan modification). <br/>
This is acheived thanks to a phase in the terraform lifecycle called **"Proposed New State"**. It works as follows: <br/>
For every `Computed` attributes that is null in the configuration, terraform will fill it with the prior-state value. <br/>
This is the value the provider receives as its starting plan. The code is `objchange.ProposedNew` in terraform core, `internal/plans/objchange/objchange.go`.

## Constraint/Behavior
The merge runs attribute by attribute. If the attribute is `computed`, or the attribute is `computed_optional` & null in the configuration- the **proposed new state** will take the prior-state value

- **Required** attributes — proposed new state will take the configuration value.
- **Optional** attributes — proposed new state the **configuration value, even when it is null**.
- **Nested** attributes — terraform core descends and applies the same rules to each nested attribute.


## Impact
**Removing a `computed_optional` attribute from the configuration does nothing:** the prior-state value comes straight back and `terraform plan` reports "No changes". This is one of the reasons we need plan modification (see `wiki/decisions/use-plan-modification.md`).
