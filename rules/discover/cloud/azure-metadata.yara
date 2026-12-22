rule azure_metadata {
  meta:
    description = "References the Azure Instance Metadata Service (IMDS)"

  strings:
    $hdr       = "Metadata: true" nocase
    $instance  = "/metadata/instance"
    $identity  = "/metadata/identity/oauth2/token"

  condition:
    $hdr and any of ($instance, $identity)
}
