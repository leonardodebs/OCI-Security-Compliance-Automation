variable "tenancy_ocid" {
  description = "OCID do tenancy OCI (compartimento raiz)"
  type        = string
}

variable "prefix" {
  description = "Prefixo para nomes de recursos — ex.: 'prod', 'empresa'"
  type        = string
  default     = "oci-sec"
}

variable "allowed_network_source_ids" {
  description = "Lista de OCIDs de network sources permitidos para autenticação (deixe vazio para permitir todos)"
  type        = list(string)
  default     = []
}
