resource "prismabrowser_customization_rule" "example" {
  name        = "corporate-branding"
  mode        = "active"
  description = "Company branding and a restricted new tab page"

  scope = {
    locations = { locations = ["US", "DE"] }
  }

  controls = {
    company_name = {
      mode = "setName"
      name = "Example Corp"
    }

    brand_color = {
      mode  = "custom"
      color = "#102A43"
    }

    new_tab_page = {
      page_type  = "customUrl"
      custom_url = "https://intranet.example.com"
    }

    # A control is only sent when you declare it; one you omit keeps whatever
    # the policy already applies.
    incognito = { action = "block" }

    managed_shortcuts = {
      mode = "setShortcuts"
      shortcuts = [
        { name = "Intranet", url = "https://intranet.example.com" },
        { name = "Helpdesk", url = "https://help.example.com" },
      ]
    }
  }
}

# A rule is created at the top of the policy. Use prismabrowser_policy_positions to place
# it, and to move it into a section.
