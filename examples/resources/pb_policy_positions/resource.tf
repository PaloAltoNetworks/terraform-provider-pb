resource "pb_policy_positions" "sign_in" {
  policy_type = "sign-in"

  # Only the ids listed here are managed. Anything else in the policy keeps its
  # place and is never reported as drift.
  #
  # `priority` counts across rules and sections together, lowest first, and must
  # run 1..N with no gaps — that is how the API numbers positions. The order the
  # blocks appear in does not matter.
  #
  # `description` is a label for the plan, so a moved block can be told apart by
  # more than its id. Reusing the name of the rule or section keeps it in sync.
  rule {
    priority    = 1
    id          = pb_sign_in_rule.deny_contractors.id
    description = pb_sign_in_rule.deny_contractors.name
  }

  # A rule written inside a section belongs to it. Moving it in or out is moving
  # the block; there is no membership attribute to set.
  section {
    priority    = 2
    id          = pb_sign_in_section.corp.id
    description = pb_sign_in_section.corp.name

    rule {
      priority    = 3
      id          = pb_sign_in_rule.allow_corp.id
      description = pb_sign_in_rule.allow_corp.name
    }
  }
}

# Generated from a list, which is what the block form makes possible.
#
# resource "pb_policy_positions" "from_list" {
#   policy_type = "sign-in"
#
#   dynamic "rule" {
#     for_each = var.ordered_rule_ids
#     content {
#       priority = rule.key + 1
#       id       = rule.value
#     }
#   }
# }
