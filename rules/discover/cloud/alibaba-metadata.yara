rule alibaba_metadata {
  meta:
    description = "References the Alibaba Cloud ECS metadata service"

  strings:
    $hdr  = "X-aliyun-ecs-metadata-token" nocase
    $ip   = "100.100.100.200"
    $path = "/latest/meta-data/"

  condition:
    $hdr or ($ip and $path)
}
