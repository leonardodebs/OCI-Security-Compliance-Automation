variable "tenancy_ocid" {
  description = "OCID do tenancy OCI"
  type        = string
}

variable "prefix" {
  description = "Prefixo para nomes de recursos"
  type        = string
  default     = "oci-sec"
}

variable "target_compartment_id" {
  description = "OCID do compartimento de compute a ser protegido pela Security Zone"
  type        = string
}

variable "database_compartment_id" {
  description = "OCID do compartimento de banco de dados"
  type        = string
}
