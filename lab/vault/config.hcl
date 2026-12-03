# Vault server of the lab: file storage on a host directory outside the repository.
# TLS is off because the listener is reachable only from the isolated management network.
storage "file" {
  path = "/vault/file"
}

listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_disable = true
}

api_addr      = "http://10.255.0.5:8200"
disable_mlock = true
ui            = false
