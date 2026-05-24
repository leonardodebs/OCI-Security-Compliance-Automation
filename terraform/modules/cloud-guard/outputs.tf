output "target_id" {
  description = "OCID do target do Cloud Guard"
  value       = oci_cloud_guard_target.root.id
}

output "activity_detector_recipe_id" {
  description = "OCID da receita de detector de atividade"
  value       = oci_cloud_guard_detector_recipe.activity.id
}

output "configuration_detector_recipe_id" {
  description = "OCID da receita de detector de configuração"
  value       = oci_cloud_guard_detector_recipe.configuration.id
}

output "responder_recipe_id" {
  description = "OCID da receita de resposta"
  value       = oci_cloud_guard_responder_recipe.main.id
}

output "log_group_id" {
  description = "OCID do grupo de logs do Cloud Guard"
  value       = oci_logging_log_group.cloud_guard.id
}
