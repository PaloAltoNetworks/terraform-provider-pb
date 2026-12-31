# The policy always exists, so the resource is imported, never created.
import {
  to = prismabrowser_policy_positions.sign_in
  id = "sign-in"
}

resource "prismabrowser_policy_positions" "sign_in" {
  policy_type = "sign-in"

  # The complete top level of the policy, first evaluated first. A standalone
  # rule or a section that exists in the policy but is not listed here is
  # deleted on apply. The baseline rule is handled by the provider.
  #
  # Reference each rule and section, so Terraform creates and deletes them
  # before it applies the order. `name` is a label for the plan; referencing the
  # real name keeps it in sync.
  items = [
    { type = "rule", id = prismabrowser_sign_in_rule.deny_contractors.id, name = prismabrowser_sign_in_rule.deny_contractors.name },
    { type = "section", id = prismabrowser_sign_in_section.corp.id, name = prismabrowser_sign_in_section.corp.name },
    { type = "rule", id = prismabrowser_sign_in_rule.allow_partners.id, name = prismabrowser_sign_in_rule.allow_partners.name },
  ]
}
