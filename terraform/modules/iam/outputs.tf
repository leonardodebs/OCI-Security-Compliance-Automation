output "compartment_ids" {
  description = "Mapa de nome do compartimento para OCID"
  value = {
    security = oci_identity_compartment.security.id
    network  = oci_identity_compartment.network.id
    compute  = oci_identity_compartment.compute.id
    database = oci_identity_compartment.database.id
  }
}

output "group_ids" {
  description = "Mapa de nome do grupo para OCID"
  value = {
    admins       = oci_identity_group.admins.id
    break_glass  = oci_identity_group.break_glass.id
    security_ops = oci_identity_group.security_ops.id
    network_ops  = oci_identity_group.network_ops.id
    compute_ops  = oci_identity_group.compute_ops.id
    db_ops       = oci_identity_group.db_ops.id
    readonly     = oci_identity_group.readonly.id
  }
}

output "dynamic_group_ids" {
  description = "Mapa de nome do dynamic group para OCID"
  value = {
    compute_instances = oci_identity_dynamic_group.compute_instances.id
    functions         = oci_identity_dynamic_group.functions.id
  }
}

output "security_compartment_id" {
  description = "OCID do compartimento de segurança (atalho para outros módulos)"
  value       = oci_identity_compartment.security.id
}

output "network_compartment_id" {
  value = oci_identity_compartment.network.id
}

output "compute_compartment_id" {
  value = oci_identity_compartment.compute.id
}

output "database_compartment_id" {
  value = oci_identity_compartment.database.id
}
