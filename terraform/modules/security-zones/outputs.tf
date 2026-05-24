output "production_zone_id" {
  description = "OCID da security zone de produção"
  value       = oci_cloud_guard_security_zone.production.id
}

output "database_zone_id" {
  description = "OCID da security zone de banco de dados"
  value       = oci_cloud_guard_security_zone.database.id
}

output "recipe_id" {
  description = "OCID da receita de security zone"
  value       = oci_cloud_guard_security_recipe.production.id
}
