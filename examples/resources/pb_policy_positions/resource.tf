resource "pb_policy_positions" "sign_in" {
  policy_type = "sign-in"

  # Only the ids listed here are managed. Anything else in the policy keeps its
  # place and is never reported as drift.
  #
  # Ordering is `priority`, lowest first — not the order the blocks appear in.
  # Must run 1..N with no gaps: that is how the API numbers positions.
  position {
    priority = 1
    type     = "Rule"
    id       = pb_sign_in_rule.deny_contractors.id
  }

  position {
    priority = 2
    type     = "Section"
    id       = pb_sign_in_section.corp.id
  }

  # section_id is where the rule *should* be: set it to move the rule in, omit
  # it to move it back to top level.
  position {
    priority   = 3
    type       = "Rule"
    id         = pb_sign_in_rule.allow_corp.id
    section_id = pb_sign_in_section.corp.id
  }
}

# Generated from a map, which is what the block form makes possible.
#
# resource "pb_policy_positions" "from_map" {
#   policy_type = "sign-in"
#
#   dynamic "position" {
#     for_each = { for i, r in var.ordered_rule_ids : r => i + 1 }
#     content {
#       priority = position.value
#       type     = "Rule"
#       id       = position.key
#     }
#   }
# }
