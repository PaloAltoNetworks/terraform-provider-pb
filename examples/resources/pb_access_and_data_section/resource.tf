resource "pb_access_and_data_section" "example" {
  name = "Contractors"
}

# A section is created at the top of the policy. Use pb_policy_positions to place
# it, and to order the rules inside it.
