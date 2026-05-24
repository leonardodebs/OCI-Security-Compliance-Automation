variable "network_compartment_id" {
  description = "OCID do compartimento de rede"
  type        = string
}

variable "prefix" {
  description = "Prefixo para nomes de recursos"
  type        = string
  default     = "oci-sec"
}

variable "vcn_cidr" {
  description = "Bloco CIDR da VCN"
  type        = string
  default     = "10.0.0.0/16"
}

variable "notification_topic_id" {
  description = "OCID do tópico ONS para alarmes de rede"
  type        = string
}

variable "reject_spike_threshold" {
  description = "Quantidade de pacotes REJECT por minuto que dispara o alarme"
  type        = number
  default     = 1000
}
