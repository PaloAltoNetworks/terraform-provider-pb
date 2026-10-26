terraform {
  required_providers {
    orderpoc = {
      source = "example.com/poc/orderpoc"
    }
  }
}

# Option C stores each item's position on the server, which today's API
# cannot do: it runs on the mock API's positions extension.
provider "orderpoc" {
  data_file  = "orderpoc.data.json"
  call_log   = "calls.log"
  extensions = ["positions"]
}
