action "pb_publish_draft" "this" {
  config {
    description = "Published by Terraform"
  }
}

# Publish after applying:
#   terraform apply -invoke=action.pb_publish_draft.this
