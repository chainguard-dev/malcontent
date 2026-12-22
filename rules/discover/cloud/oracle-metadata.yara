rule oracle_metadata {
  meta:
    description = "References the Oracle Cloud Infrastructure (OCI) metadata service"

  strings:
    $hdr   = "Authorization: Bearer Oracle" nocase
    $ip    = "169.254.169.254"
    $opc1  = "/opc/v1/"
    $opc2  = "/opc/v2/"

  condition:
    $hdr or ($ip and any of ($opc1, $opc2))
}
