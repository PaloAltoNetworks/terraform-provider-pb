resource "pb_device_group" "example" {
  name     = "managed-desktops"
  platform = "Desktop Browser"

  # Device posture checks. Every check carries `enabled`; most also carry
  # `negate`, which inverts the match.
  attributes = {
    screen_lock = {
      enabled = true
      negate  = false
    }

    disk_encryption = {
      enabled          = true
      any_vendor       = false
      specific_vendors = ["Acronis"]
    }

    os_version = {
      enabled = true
      windows = {
        any      = false
        versions = [{ enabled = true, major = "11", min_build_number = "22000" }]
      }
    }
  }
}
