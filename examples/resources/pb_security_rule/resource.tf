resource "pb_security_rule" "example" {
  name        = "harden-browser"
  mode        = "active"
  description = "Lock idle browsers and block risky extensions"

  scope = {
    users = { is_any = true }
  }

  controls = {
    browser_lock = {
      action = "enable"
      # Removing this value later keeps the stored one; set it explicitly to
      # change it.
      idle_timeout_minutes = 15
    }

    session_refresh = {
      action               = "enable"
      max_session_duration = "12hours"
      on_browser_closed    = true
    }

    allowed_or_blocked_extensions = {
      mode       = "blockByListOrRisk"
      risk_level = "high"
    }

    force_https = {
      action           = "enable"
      excluded_domains = ["legacy.example.com"]
    }

    pages_with_ssl_errors = { action = "block" }
    cast                  = { action = "block" }
  }
}

# A rule is created at the top of the policy. Use pb_policy_positions to place
# it, and to move it into a section.
