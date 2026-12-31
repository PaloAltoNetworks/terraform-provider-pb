resource "prismabrowser_security_section" "example" {
  name = "Contractors"

  # Every rule in the section, first evaluated first. A listed rule that sits
  # elsewhere in the policy moves in. A rule added to the section outside
  # Terraform is deleted on apply. Place the section itself with
  # prismabrowser_policy_positions.
  items = [
    { id = prismabrowser_security_rule.first.id, name = prismabrowser_security_rule.first.name },
    { id = prismabrowser_security_rule.second.id, name = prismabrowser_security_rule.second.name },
  ]
}
