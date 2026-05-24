variable "tenancy_ocid" {
  description = "OCID do tenancy OCI — encontre no OCI Console → Perfil → Tenancy"
  type        = string
}

variable "user_ocid" {
  description = "OCID do usuário OCI para autenticação do Terraform"
  type        = string
}

variable "fingerprint" {
  description = "Fingerprint da chave de API"
  type        = string
}

variable "private_key_path" {
  description = "Caminho para o arquivo PEM da chave privada OCI"
  type        = string
  default     = "~/.oci/oci_api_key.pem"
}

variable "region" {
  description = "Região home do OCI"
  type        = string
  default     = "us-ashburn-1"
}

variable "prefix" {
  description = "Prefixo para nomes de recursos — seja conciso, sem espaços"
  type        = string
  default     = "oci-sec"
}

variable "alert_email" {
  description = "Endereço de e-mail para receber alertas de segurança"
  type        = string
}

variable "vcn_cidr" {
  description = "Bloco CIDR da VCN"
  type        = string
  default     = "10.0.0.0/16"
}

variable "reject_spike_threshold" {
  description = "Pacotes REJECT por minuto que disparam o alarme"
  type        = number
  default     = 1000
}

variable "bastion_allowed_cidrs" {
  description = "CIDRs autorizados a criar sessões de bastion (egresso corporativo)"
  type        = list(string)
  default     = ["0.0.0.0/0"]
}

variable "allowed_network_source_ids" {
  description = "OCIDs de network sources permitidos para autenticação IAM"
  type        = list(string)
  default     = []
}

variable "initial_db_password" {
  description = "Senha inicial do BD (rotacionada na primeira execução)"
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
  description = "Chave de API de terceiros para armazenar no Vault"
  type        = string
  sensitive   = true
}
