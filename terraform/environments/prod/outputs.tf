output "compartment_ids" {
  description = "Mapa de nome do compartimento para OCID"
  value       = module.iam.compartment_ids
}

output "vcn_id" {
  description = "OCID da VCN principal"
  value       = module.vcn.vcn_id
}

output "nsg_ids" {
  description = "Mapa de nome do NSG para OCID"
  value       = module.vcn.nsg_ids
}

output "vault_id" {
  description = "OCID do OCI Vault"
  value       = module.vault.vault_id
}

output "cloud_guard_target_id" {
  description = "OCID do target do Cloud Guard"
  value       = module.cloud_guard.target_id
}

output "bastion_id" {
  description = "OCID do serviço de bastion"
  value       = module.bastion.bastion_id
}

output "notification_topic_arn" {
  description = "OCID do tópico ONS de alertas de segurança"
  value       = oci_ons_notification_topic.security_alerts.id
}
