action "prismabrowser_publish_draft" "this" {
  config {
    description = "Published by Terraform"
  }
}

# Publish only the changes this provider's service account made, and leave
# everyone else's pending changes in the draft:
action "prismabrowser_publish_draft" "mine" {
  config {
    description     = "Published by Terraform"
    only_my_changes = true
  }
}

# Publish after applying:
#   terraform apply -invoke=action.prismabrowser_publish_draft.this
#   terraform apply -invoke=action.prismabrowser_publish_draft.mine
