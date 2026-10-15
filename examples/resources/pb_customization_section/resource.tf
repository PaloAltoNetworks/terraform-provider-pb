resource "pb_customization_section" "example" {
  name = "Branding"
}

# A section is created at the top of the policy. Use pb_policy_positions to place
# it, and to order the rules inside it.
