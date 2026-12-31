resource "prismabrowser_custom_application" "example" {
  name           = "internal-wiki"
  description    = "Company wiki and its static assets"
  classification = "Sanctioned"
  category       = "Productivity Tools"

  # Write each url in the form the server stores: a *, http or https scheme,
  # lowercase, no www., and no query string or fragment.
  urls = [
    "*://wiki.example.com/*",
    "https://static.example.com/wiki/*",
  ]
}
