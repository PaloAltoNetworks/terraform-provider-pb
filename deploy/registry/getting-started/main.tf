resource "pb_custom_application" "wiki" {
  name = "getting-started-wiki"
  urls = ["*://wiki.example.com/*"]
}
