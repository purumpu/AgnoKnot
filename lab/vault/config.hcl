# Vault server of the lab: file storage on a host directory outside the repository.
# TLS with a certificate of the lab CA (lab-secrets, outside the repository); clients verify it by that CA.
storage "file" {
  path = "/vault/file"
}

listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_cert_file = "/vault/tls/vault.crt"
  tls_key_file  = "/vault/tls/vault.key"
}

api_addr      = "https://10.255.0.5:8200"
disable_mlock = true
ui            = false
