rule digitalocean_metadata {
  meta:
    description = "References the DigitalOcean Droplet metadata service"

  strings:
    $ip   = "169.254.169.254"
    $path = "/metadata/v1"

  condition:
    $ip and $path
}
