output "vcn_id" {
  description = "OCID da VCN"
  value       = oci_core_vcn.main.id
}

output "subnet_ids" {
  description = "Mapa de nome da sub-rede para OCID"
  value = {
    lb       = oci_core_subnet.lb.id
    compute  = oci_core_subnet.compute.id
    database = oci_core_subnet.database.id
    bastion  = oci_core_subnet.bastion.id
  }
}

output "nsg_ids" {
  description = "Mapa de nome do NSG para OCID"
  value = {
    lb       = oci_core_network_security_group.lb.id
    compute  = oci_core_network_security_group.compute.id
    database = oci_core_network_security_group.database.id
    bastion  = oci_core_network_security_group.bastion.id
  }
}

output "flow_log_group_id" {
  description = "OCID do grupo de logs de flow da VCN"
  value       = oci_logging_log_group.vcn_flow.id
}
