provider "pb" {
  # Every policy type is managed as a whole policy unless it is set to "sections".
  policy_management = {
    access_and_data = "policy"
    sign_in         = "policy"
    security        = "policy"
    customization   = "policy"
  }
}
