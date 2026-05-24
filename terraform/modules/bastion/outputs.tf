output "bastion_id" {
  description = "OCID do serviço de bastion"
  value       = oci_bastion_bastion.main.id
}

output "bastion_endpoint" {
  description = "Endereço IP do endpoint privado do bastion"
  value       = oci_bastion_bastion.main.private_endpoint_ip_address
}
