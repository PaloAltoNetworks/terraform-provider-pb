resource "pb_access_and_data_section" "example" {
  name = "Contractors"

  # Every rule in the section, first evaluated first. A listed rule that sits
  # elsewhere in the policy moves in. A rule added to the section outside
  # Terraform is deleted on apply. Place the section itself with
  # pb_policy_positions.
  items = [
    { id = pb_access_and_data_rule.first.id, name = pb_access_and_data_rule.first.name },
    { id = pb_access_and_data_rule.second.id, name = pb_access_and_data_rule.second.name },
  ]
}
