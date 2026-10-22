resource "orderpoc_policy_a" "web" {
  name = "web-access"

  item { # block_tor
    rule {
      name   = "block_tor"
      action = "block"
    }
  }

  item { # allow_admins
    rule {
      name   = "allow_admins"
      action = "allow"
    }
  }

  # Uncomment to insert a rule between allow_admins and the engineering section.
  # item { # block_pastebin
  #   rule {
  #     name   = "block_pastebin"
  #     action = "block"
  #   }
  # }

  item { # engineering (section)
    section {
      name = "engineering"

      rule { # github
        name   = "github"
        action = "allow"
      }
      rule { # ssh_bastion
        name   = "ssh_bastion"
        action = "allow"
      }
    }
  }

  item { # default_deny
    rule {
      name   = "default_deny"
      action = "block"
    }
  }
}
