resource "prismabrowser_access_and_data_section" "example" {
  name = "Contractors"

  # Every rule in the section, first evaluated first. A listed rule that sits
  # elsewhere in the policy moves in. A rule added to the section outside
  # Terraform is deleted on apply. Place the section itself with
  # prismabrowser_policy_positions.
  items = [
    { id = prismabrowser_access_and_data_rule.first.id, name = prismabrowser_access_and_data_rule.first.name },
    { id = prismabrowser_access_and_data_rule.second.id, name = prismabrowser_access_and_data_rule.second.name },
  ]
}
