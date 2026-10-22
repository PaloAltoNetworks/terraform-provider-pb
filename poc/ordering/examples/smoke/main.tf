terraform {
  required_providers {
    orderpoc = {
      source = "example.com/poc/orderpoc"
    }
  }
}

# No resources yet: this only proves the binary serves and the provider configures.
provider "orderpoc" {
  data_file  = "smoke.data.json"
  call_log   = "calls.log"
  extensions = ["positions"]
}
