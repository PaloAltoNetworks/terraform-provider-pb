resource "prismabrowser_device_group" "example" {
  name     = "managed-laptops"
  platform = "Desktop Browser"

  attributes = {
    screen_lock     = { enabled = true }
    disk_encryption = { enabled = true, any_vendor = true }
    os_version = {
      enabled = true
      windows = { versions = [{ enabled = true, major = "11", min_build_number = "22631" }] }
      mac_os  = { any = true }
    }
  }
}

# Membership is not managed here: each browser checks its own device against the
# enabled checks and joins the groups it matches. A check left out is disabled.
# A check that does not apply to platform is rejected at plan time.
