terraform {
  required_providers {
    orderpoc = {
      source = "example.com/poc/orderpoc"
    }
  }
}

provider "orderpoc" {
  data_file = "orderpoc.data.json"
  call_log  = "calls.log"
}

resource "orderpoc_policy_a" "web" {
  name = "web-access"

  item { # allow_admins
    rule {
      name   = "allow_admins"
      action = "allow"
    }
  }

  item { # block_tor
    rule {
      name   = "block_tor"
      action = "block"
    }
  }

  # Uncomment to insert a rule between allow_admins and block_tor.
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
