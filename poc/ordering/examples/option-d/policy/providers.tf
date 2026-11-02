terraform {
  required_providers {
    orderpoc = {
      source = "example.com/poc/orderpoc"
    }
  }
}

# management = "policy": this configuration manages the whole policy, with one
# orderpoc_policy_d and every section and rule.
provider "orderpoc" {
  data_file  = "orderpoc.data.json"
  call_log   = "calls.log"
  management = "policy"
}
