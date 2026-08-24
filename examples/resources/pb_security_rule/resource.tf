resource "pb_security_rule" "example" {
  name        = "block-legacy-browsers"
  mode        = "active"
  description = "Example security rule"

  scope = {
    users = { is_any = true }
  }

  # controls is required and the API rejects an empty object.
  controls = {
    browser_history = { action = "disable" }

    popups = {
      action           = "block"
      excluded_domains = ["example.com"]
    }

    # Flattened discriminated union: method selects which variant applies.
    authentication_factor = {
      method   = "pinCode"
      pin_code = { min_length = 6, max_failed_attempts = 5 }
    }
  }
}
