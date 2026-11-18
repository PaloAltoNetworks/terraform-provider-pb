resource "pb_customization_section" "example" {
  name = "Branding"

  # Every rule in the section, first evaluated first. A listed rule that sits
  # elsewhere in the policy moves in. A rule added to the section outside
  # Terraform is deleted on apply. Place the section itself with
  # pb_policy_positions.
  items = [
    { id = pb_customization_rule.first.id, name = pb_customization_rule.first.name },
    { id = pb_customization_rule.second.id, name = pb_customization_rule.second.name },
  ]
}
