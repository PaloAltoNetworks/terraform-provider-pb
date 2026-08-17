resource "terraform_data" "example" {
  input = "fake-string"

  lifecycle {
    action_trigger {
      events  = [before_create]
      actions = [action.pb_example.example]
    }
  }
}

action "pb_example" "example" {
  config {
    configurable_attribute = "some-value"
  }
}