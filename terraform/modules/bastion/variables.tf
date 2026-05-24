variable "network_compartment_id" {
  description = "OCID do compartimento de rede"
  type        = string
}

variable "bastion_subnet_id" {
  description = "OCID da sub-rede onde o serviço de bastion será implantado"
  type        = string
}

variable "prefix" {
  description = "Prefixo para nomes de recursos"
  type        = string
  default     = "oci-sec"
}

variable "notification_topic_id" {
  description = "OCID do tópico ONS para alertas de bastion"
  type        = string
}

variable "allowed_client_cidrs" {
  description = "Blocos CIDR que podem iniciar sessões de bastion (IPs do escritório/VPN)"
  type        = list(string)
  default     = ["0.0.0.0/0"] # Substitua em produção pelos IPs de egresso corporativo
}
