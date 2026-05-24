output "vault_id" {
  description = "OCID do vault"
  value       = oci_kms_vault.main.id
}

output "vault_management_endpoint" {
  description = "Endpoint de gerenciamento do vault"
  value       = oci_kms_vault.main.management_endpoint
}

output "vault_crypto_endpoint" {
  description = "Endpoint criptográfico do vault"
  value       = oci_kms_vault.main.crypto_endpoint
}

output "key_ids" {
  description = "Mapa de finalidade para OCID da chave de criptografia mestra"
  value = {
    database    = oci_kms_key.database.id
    storage     = oci_kms_key.storage.id
    application = oci_kms_key.application.id
  }
}

output "secret_ids" {
  description = "Mapa de nome do segredo para OCID"
  sensitive   = true
  value = {
    db_password      = oci_vault_secret.db_password.id
    smtp_credentials = oci_vault_secret.smtp_credentials.id
    api_key          = oci_vault_secret.api_key.id
  }
}
