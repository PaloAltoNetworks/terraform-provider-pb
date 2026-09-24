# Framework constraint: optionalValueNotComputable

## Background
When a user runs `terraform plan`, terraform creates a **"Proposed New State"**. This is basically a merge of the configuration and the prior-state. <br/>
Sometimes an attribute can be `null` in the configuration, and instead of taking the prior-state value, terraform will leave it `null`.


`optionalValueNotComputable` is that one exception. <br/>
It exists because a null configuration is ambiguous. "Never configured" and "configured before, removed now" look identical. Terraform tries to tell them apart so that deleting a block from the configuration will be detected as a change. <br/>
The code is in terraform core, `internal/plans/objchange/objchange.go`.

## Constraint/Behavior
When 3 conditions are met, terraform core drops the prior-state value and plans the attribute as **null**, and `terraform plan` will return a plan instead of "No changes" <br/>
It happens when 3 conditions are met:
- the attribute is a nested type (an object)
- that object attribute is `Optional`
- the prior-state value of that object is not empty one of its fields is a `required` attribute.

The third one is the signal. A required value can only have come from the configuration, so finding one in the prior state means the practitioner wrote the block at some point.<br/> 
This happens because OpenAPI spec `required` means "required within this object" while terraform-framework `required` means "required always".

## Impact
Running `terraform plan` will result in a change, even if the user didn't change anything.