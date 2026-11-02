terraform {
  required_providers {
    orderpoc = {
      source = "example.com/poc/orderpoc"
    }
  }
}

# management = "sections": this configuration manages some sections and their
# rules only, with no orderpoc_policy_d. The rest of the policy is left alone.
provider "orderpoc" {
  data_file  = "orderpoc.data.json"
  call_log   = "calls.log"
  management = "sections"
}
