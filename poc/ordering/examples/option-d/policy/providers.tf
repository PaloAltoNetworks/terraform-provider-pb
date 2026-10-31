terraform {
  required_providers {
    orderpoc = {
      source = "example.com/poc/orderpoc"
    }
  }
}

# Option D stores each item's position on the server, which today's API
# cannot do: it runs on the mock API's positions extension.
# management = "policy": this configuration manages the whole policy, with one
# orderpoc_policy_d and every section and rule.
provider "orderpoc" {
  data_file  = "orderpoc.data.json"
  call_log   = "calls.log"
  extensions = ["positions"]
  management = "policy"
}
