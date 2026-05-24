terraform {
  required_version = ">= 1.5"

  required_providers {
    oci = {
      source  = "oracle/oci"
      version = ">= 5.0"
    }
  }

  # Estado armazenado no OCI Object Storage (nível gratuito)
  backend "s3" {
    bucket                      = "oci-sec-tfstate"
    key                         = "prod/terraform.tfstate"
    region                      = "us-ashburn-1"
    endpoint                    = "https://<seu-namespace>.compat.objectstorage.us-ashburn-1.oraclecloud.com"
    skip_region_validation      = true
    skip_credentials_validation = true
    skip_metadata_api_check     = true
    force_path_style            = true
  }
}

provider "oci" {
  tenancy_ocid     = var.tenancy_ocid
  user_ocid        = var.user_ocid
  fingerprint      = var.fingerprint
  private_key_path = var.private_key_path
  region           = var.region
}

# ─── Notificações (pré-requisito para os demais módulos) ──────────────────────

resource "oci_ons_notification_topic" "security_alerts" {
  compartment_id = var.tenancy_ocid
  name           = "${var.prefix}-alertas-seguranca"
  description    = "Eventos de segurança — findings do Cloud Guard, alertas do Vault, sessões de bastion, picos REJECT"
}

resource "oci_ons_subscription" "email" {
  compartment_id = var.tenancy_ocid
  topic_id       = oci_ons_notification_topic.security_alerts.id
  endpoint       = var.alert_email
  protocol       = "EMAIL"
}

# ─── Módulo IAM ───────────────────────────────────────────────────────────────

module "iam" {
  source                     = "../../modules/iam"
  tenancy_ocid               = var.tenancy_ocid
  prefix                     = var.prefix
  allowed_network_source_ids = var.allowed_network_source_ids
}

# ─── Módulo Cloud Guard ───────────────────────────────────────────────────────

module "cloud_guard" {
  source                  = "../../modules/cloud-guard"
  tenancy_ocid            = var.tenancy_ocid
  region                  = var.region
  prefix                  = var.prefix
  security_compartment_id = module.iam.security_compartment_id

  depends_on = [module.iam]
}

# ─── Módulo Security Zones ────────────────────────────────────────────────────

module "security_zones" {
  source                  = "../../modules/security-zones"
  tenancy_ocid            = var.tenancy_ocid
  prefix                  = var.prefix
  target_compartment_id   = module.iam.compute_compartment_id
  database_compartment_id = module.iam.database_compartment_id

  depends_on = [module.iam]
}

# ─── Módulo VCN ───────────────────────────────────────────────────────────────

module "vcn" {
  source                 = "../../modules/vcn"
  network_compartment_id = module.iam.network_compartment_id
  prefix                 = var.prefix
  vcn_cidr               = var.vcn_cidr
  notification_topic_id  = oci_ons_notification_topic.security_alerts.id
  reject_spike_threshold = var.reject_spike_threshold

  depends_on = [module.iam]
}

# ─── Módulo Vault ─────────────────────────────────────────────────────────────

module "vault" {
  source                  = "../../modules/vault"
  security_compartment_id = module.iam.security_compartment_id
  prefix                  = var.prefix
  notification_topic_id   = oci_ons_notification_topic.security_alerts.id
  initial_db_password     = var.initial_db_password
  smtp_username           = var.smtp_username
  smtp_password           = var.smtp_password
  application_api_key     = var.application_api_key

  depends_on = [module.iam]
}

# ─── Módulo Bastion ───────────────────────────────────────────────────────────

module "bastion" {
  source                 = "../../modules/bastion"
  network_compartment_id = module.iam.network_compartment_id
  bastion_subnet_id      = module.vcn.subnet_ids["bastion"]
  prefix                 = var.prefix
  notification_topic_id  = oci_ons_notification_topic.security_alerts.id
  allowed_client_cidrs   = var.bastion_allowed_cidrs

  depends_on = [module.vcn]
}

# ─── OCI Audit (sempre ativo — apenas configure a retenção) ───────────────────

resource "oci_audit_configuration" "main" {
  compartment_id        = var.tenancy_ocid
  retention_period_days = 365 # Retenção máxima gratuita
}
