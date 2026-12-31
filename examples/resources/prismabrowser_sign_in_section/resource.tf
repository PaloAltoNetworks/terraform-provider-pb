resource "prismabrowser_sign_in_section" "example" {
  name = "Contractors"

  # Every rule in the section, first evaluated first. A listed rule that sits
  # elsewhere in the policy moves in. A rule added to the section outside
  # Terraform is deleted on apply. Place the section itself with
  # prismabrowser_policy_positions.
  items = [
    { id = prismabrowser_sign_in_rule.first.id, name = prismabrowser_sign_in_rule.first.name },
    { id = prismabrowser_sign_in_rule.second.id, name = prismabrowser_sign_in_rule.second.name },
  ]
}
