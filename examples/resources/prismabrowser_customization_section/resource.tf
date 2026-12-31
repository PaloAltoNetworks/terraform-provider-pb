resource "prismabrowser_customization_section" "example" {
  name = "Branding"

  # Every rule in the section, first evaluated first. A listed rule that sits
  # elsewhere in the policy moves in. A rule added to the section outside
  # Terraform is deleted on apply. Place the section itself with
  # prismabrowser_policy_positions.
  items = [
    { id = prismabrowser_customization_rule.first.id, name = prismabrowser_customization_rule.first.name },
    { id = prismabrowser_customization_rule.second.id, name = prismabrowser_customization_rule.second.name },
  ]
}
