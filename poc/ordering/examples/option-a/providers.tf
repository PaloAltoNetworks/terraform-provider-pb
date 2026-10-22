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
