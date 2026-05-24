variable "security_compartment_id" {
  description = "OCID do compartimento de segurança"
  type        = string
}

variable "prefix" {
  description = "Prefixo para nomes de recursos"
  type        = string
  default     = "oci-sec"
}

variable "notification_topic_id" {
  description = "OCID do tópico ONS para alertas do vault"
  type        = string
}

variable "initial_db_password" {
  description = "Senha inicial do BD (deve ser alterada na primeira rotação)"
  type        = string
  sensitive   = true
}

variable "smtp_username" {
  description = "Usuário SMTP do OCI Email Delivery"
  type        = string
  sensitive   = true
}

variable "smtp_password" {
  description = "Senha SMTP do OCI Email Delivery"
  type        = string
  sensitive   = true
}

variable "application_api_key" {
  description = "Chave de API de terceiros para armazenar no vault"
  type        = string
  sensitive   = true
}
