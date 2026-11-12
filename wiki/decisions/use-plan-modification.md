# Decision: Use plan modification

## The problem to solve
Two problems, both caused by the way terraform treats computed attributes that are null in the configuration.

1. A plan should show what is about to change, and nothing else. `MarkComputedNilsAsUnknown` marks every computed attribute that is null in the **configuration** as unknown, whenever the planned state differs from the prior state. So changing one small attribute produces a blast of `(known after apply)` across every computed attribute in the resource, even though only one thing actually changed.

2. Removing an attribute from the configuration does nothing. Terraform core copies the prior-state value into the proposed new state for computed attributes that are null in the configuration. So if you configure a `computed_optional` attribute with an explicit value, apply it, and then delete it from the configuration, `terraform plan` reports "No changes" and the attribute keeps its old value. There is no way to remove it.

3. Some computed attributes change in a genuinely unpredictable way, even when untouched. This happens when an attribute is coupled to another attribute that was changed. Keeping the prior-state value is wrong in this case, so the plan has to work out the new value rather than just pin the old one. For example:

  a. The `access_and_data_rule.tracking` attribute is an object, and it is very dynamic. It depends on `tracking.log_level`. The API returns a different set of tracking fields, depending on the log level: `should_log_query_params` only when the log level is `on`, `evidence_type` only when it is `enhanced`, `should_log_spa_navigation_events` when it is `on` or `anonymized`. So moving the level from `on` to `enhanced` drops `should_log_query_params` and adds `evidence_type`, even though the practitioner edited a single attribute.

  b. `tracking.should_log_gen_ai_prompt` is gated on `data_controls.gen_ai_prompt`, in a different subtree. Removing the data control makes the tracking field stop being returned, and sending it anyway fails with `tracking.shouldLogGenAiPrompt requires dataControls.genAIPrompt`. An edit in one part of the configuration changes a computed attribute somewhere else entirely.

## The decision
Use plan modification to decide the planned value of every computed attribute ourselves, rather than accepting what terraform core and the framework produce.
<br/>This solves all three. A value we set explicitly is known, so it does not render as `(known after apply)`. An attribute the practitioner removed from the configuration can be reset to its default instead of silently keeping the prior-state value. And a coupled attribute can be planned from the new value of whatever it is coupled to, instead of from a prior value that is about to stop being valid.

For where the plan modification runs, see `wiki/decisions/use-resource-level-plan-modifiers.md`.

> Superseded for rules that support the server dry run: see `wiki/decisions/use-the-dry-run-for-plans.md`. Those resources plan computed values from the dry run, not by hand.
