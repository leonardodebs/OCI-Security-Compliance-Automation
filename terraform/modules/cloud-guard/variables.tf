variable "tenancy_ocid" {
  description = "OCID do tenancy OCI"
  type        = string
}

variable "region" {
  description = "Região OCI para relatórios do Cloud Guard"
  type        = string
}

variable "prefix" {
  description = "Prefixo para nomes de recursos"
  type        = string
  default     = "oci-sec"
}

variable "security_compartment_id" {
  description = "OCID do compartimento de segurança (para grupo de logs)"
  type        = string
}
