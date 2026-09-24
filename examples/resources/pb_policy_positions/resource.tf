resource "pb_policy_positions" "sign_in" {
  policy_type = "sign-in"

  # Only the ids listed here are managed. Rules the configuration does not
  # mention keep their place and are never reported as drift.
  positions = [
    { type = "Rule", id = pb_sign_in_rule.deny_contractors.id },
    { type = "Section", id = pb_sign_in_section.corp.id },
    { type = "Rule", id = pb_sign_in_rule.allow_corp.id, section_id = pb_sign_in_section.corp.id },
  ]
}
