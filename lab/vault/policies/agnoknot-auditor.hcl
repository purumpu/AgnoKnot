# Auditor: journal and saved reports only, never connects to devices.
path "secret/data/lab/devices" {
  capabilities = ["deny"]
}
