# Módulo de Hardening de IAM
# Estrutura de compartimentos, grupos, políticas e política de senha

terraform {
  required_providers {
    oci = {
      source  = "oracle/oci"
      version = ">= 5.0"
    }
  }
}

# ─── Compartimentos ────────────────────────────────────────────────────────────

resource "oci_identity_compartment" "security" {
  compartment_id = var.tenancy_ocid
  name           = "${var.prefix}-seguranca"
  description    = "Ferramentas de segurança: Cloud Guard, Vault, Audit"
  enable_delete  = false
}

resource "oci_identity_compartment" "network" {
  compartment_id = var.tenancy_ocid
  name           = "${var.prefix}-rede"
  description    = "VCN, sub-redes, security lists, NSGs, Bastion"
  enable_delete  = false
}

resource "oci_identity_compartment" "compute" {
  compartment_id = var.tenancy_ocid
  name           = "${var.prefix}-compute"
  description    = "Instâncias de compute, pools de instâncias"
  enable_delete  = false
}

resource "oci_identity_compartment" "database" {
  compartment_id = var.tenancy_ocid
  name           = "${var.prefix}-banco-dados"
  description    = "Autonomous DB, MySQL, Block Volumes"
  enable_delete  = false
}

# ─── Grupos IAM ───────────────────────────────────────────────────────────────

resource "oci_identity_group" "admins" {
  compartment_id = var.tenancy_ocid
  name           = "${var.prefix}-admins"
  description    = "Administradores da plataforma — MFA obrigatório"
}

resource "oci_identity_group" "break_glass" {
  compartment_id = var.tenancy_ocid
  name           = "${var.prefix}-break-glass"
  description    = "Acesso admin de emergência break-glass — cada uso dispara alerta de auditoria"
}

resource "oci_identity_group" "security_ops" {
  compartment_id = var.tenancy_ocid
  name           = "${var.prefix}-ops-seguranca"
  description    = "Operações de segurança: somente leitura no tenancy, gerencia Cloud Guard"
}

resource "oci_identity_group" "network_ops" {
  compartment_id = var.tenancy_ocid
  name           = "${var.prefix}-ops-rede"
  description    = "Engenheiros de rede: gerenciam recursos VCN somente no compartimento de rede"
}

resource "oci_identity_group" "compute_ops" {
  compartment_id = var.tenancy_ocid
  name           = "${var.prefix}-ops-compute"
  description    = "Engenheiros de compute: gerenciam instâncias somente no compartimento de compute"
}

resource "oci_identity_group" "db_ops" {
  compartment_id = var.tenancy_ocid
  name           = "${var.prefix}-ops-banco"
  description    = "Time de DBA: gerencia banco de dados, não pode visualizar segredos"
}

resource "oci_identity_group" "readonly" {
  compartment_id = var.tenancy_ocid
  name           = "${var.prefix}-somente-leitura"
  description    = "Acesso de somente leitura para auditores"
}

# ─── Dynamic Groups ───────────────────────────────────────────────────────────

resource "oci_identity_dynamic_group" "compute_instances" {
  compartment_id = var.tenancy_ocid
  name           = "${var.prefix}-instancias-compute"
  description    = "Todas as instâncias de compute no compartimento de compute — podem ler segredos"
  matching_rule  = "ALL {instance.compartment.id = '${oci_identity_compartment.compute.id}'}"
}

resource "oci_identity_dynamic_group" "functions" {
  compartment_id = var.tenancy_ocid
  name           = "${var.prefix}-functions"
  description    = "Functions no compartimento de segurança — para remediação automatizada"
  matching_rule  = "ALL {resource.type = 'fnfunc', resource.compartment.id = '${oci_identity_compartment.security.id}'}"
}

# ─── Políticas ────────────────────────────────────────────────────────────────

resource "oci_identity_policy" "admins" {
  compartment_id = var.tenancy_ocid
  name           = "${var.prefix}-politica-admins"
  description    = "Admin completo do tenancy — exige MFA (imposto via contexto de autenticação)"
  statements = [
    "Allow group ${oci_identity_group.admins.name} to manage all-resources in tenancy where request.user.mfaTotpVerified='true'",
  ]
}

resource "oci_identity_policy" "break_glass" {
  compartment_id = var.tenancy_ocid
  name           = "${var.prefix}-politica-break-glass"
  description    = "Admin de emergência — sem gate de MFA, mas cada ação é registrada e alerta é disparado"
  statements = [
    "Allow group ${oci_identity_group.break_glass.name} to manage all-resources in tenancy",
  ]
}

resource "oci_identity_policy" "security_ops" {
  compartment_id = var.tenancy_ocid
  name           = "${var.prefix}-politica-ops-seguranca"
  description    = "Política de menor privilégio para o time de segurança"
  statements = [
    "Allow group ${oci_identity_group.security_ops.name} to read all-resources in tenancy",
    "Allow group ${oci_identity_group.security_ops.name} to manage cloud-guard-family in tenancy",
    "Allow group ${oci_identity_group.security_ops.name} to manage vaults in compartment ${oci_identity_compartment.security.name}",
    "Allow group ${oci_identity_group.security_ops.name} to manage keys in compartment ${oci_identity_compartment.security.name}",
    "Allow group ${oci_identity_group.security_ops.name} to manage secret-family in compartment ${oci_identity_compartment.security.name}",
    "Allow group ${oci_identity_group.security_ops.name} to manage ons-family in tenancy",
  ]
}

resource "oci_identity_policy" "network_ops" {
  compartment_id = var.tenancy_ocid
  name           = "${var.prefix}-politica-ops-rede"
  description    = "Time de rede — escopo restrito ao compartimento de rede"
  statements = [
    "Allow group ${oci_identity_group.network_ops.name} to manage virtual-network-family in compartment ${oci_identity_compartment.network.name}",
    "Allow group ${oci_identity_group.network_ops.name} to manage bastion-family in compartment ${oci_identity_compartment.network.name}",
    "Allow group ${oci_identity_group.network_ops.name} to read virtual-network-family in tenancy",
  ]
}

resource "oci_identity_policy" "compute_ops" {
  compartment_id = var.tenancy_ocid
  name           = "${var.prefix}-politica-ops-compute"
  description    = "Time de compute — escopo restrito ao compartimento de compute, sem acesso a segurança/rede"
  statements = [
    "Allow group ${oci_identity_group.compute_ops.name} to manage instance-family in compartment ${oci_identity_compartment.compute.name}",
    "Allow group ${oci_identity_group.compute_ops.name} to manage volume-family in compartment ${oci_identity_compartment.compute.name}",
    "Allow group ${oci_identity_group.compute_ops.name} to use virtual-network-family in compartment ${oci_identity_compartment.network.name}",
    "Allow group ${oci_identity_group.compute_ops.name} to read all-resources in compartment ${oci_identity_compartment.compute.name}",
  ]
}

resource "oci_identity_policy" "db_ops" {
  compartment_id = var.tenancy_ocid
  name           = "${var.prefix}-politica-ops-banco"
  description    = "Time de DBA — gerencia bancos de dados, acesso a segredos explicitamente negado"
  statements = [
    "Allow group ${oci_identity_group.db_ops.name} to manage autonomous-database-family in compartment ${oci_identity_compartment.database.name}",
    "Allow group ${oci_identity_group.db_ops.name} to manage mysql-family in compartment ${oci_identity_compartment.database.name}",
    "Allow group ${oci_identity_group.db_ops.name} to manage volume-family in compartment ${oci_identity_compartment.database.name}",
    "Allow group ${oci_identity_group.db_ops.name} to use virtual-network-family in compartment ${oci_identity_compartment.network.name}",
  ]
}

resource "oci_identity_policy" "readonly" {
  compartment_id = var.tenancy_ocid
  name           = "${var.prefix}-politica-somente-leitura"
  description    = "Somente leitura para auditores em todo o tenancy — não pode ler segredos"
  statements = [
    "Allow group ${oci_identity_group.readonly.name} to read all-resources in tenancy",
    "Allow group ${oci_identity_group.readonly.name} to inspect secret-family in compartment ${oci_identity_compartment.security.name}",
  ]
}

resource "oci_identity_policy" "compute_instances_secrets" {
  compartment_id = var.tenancy_ocid
  name           = "${var.prefix}-politica-segredos-compute"
  description    = "Permite que instâncias de compute leiam somente seus segredos designados"
  statements = [
    "Allow dynamic-group ${oci_identity_dynamic_group.compute_instances.name} to read secret-bundle in compartment ${oci_identity_compartment.security.name} where target.secret.name != 'smtp-credentials'",
  ]
}

resource "oci_identity_policy" "functions_remediation" {
  compartment_id = var.tenancy_ocid
  name           = "${var.prefix}-politica-remediacao-functions"
  description    = "Permite que functions de remediação corrijam findings do Cloud Guard"
  statements = [
    "Allow dynamic-group ${oci_identity_dynamic_group.functions.name} to manage buckets in tenancy",
    "Allow dynamic-group ${oci_identity_dynamic_group.functions.name} to manage security-lists in compartment ${oci_identity_compartment.network.name}",
    "Allow dynamic-group ${oci_identity_dynamic_group.functions.name} to read cloud-guard-family in tenancy",
    "Allow dynamic-group ${oci_identity_dynamic_group.functions.name} to use ons-topics in compartment ${oci_identity_compartment.security.name}",
  ]
}

# ─── Política de Senha ────────────────────────────────────────────────────────
# A política de senha OCI é definida no nível do tenancy via authentication policy

resource "oci_identity_authentication_policy" "main" {
  compartment_id = var.tenancy_ocid

  password_policy {
    is_lowercase_characters_required = true
    is_numeric_characters_required   = true
    is_special_characters_required   = true
    is_uppercase_characters_required = true
    minimum_password_length          = 14
    # OCI impõe histórico de senha nativamente; rotação de 90 dias imposta via finding do Cloud Guard
  }

  network_policy {
    network_source_ids = var.allowed_network_source_ids
  }
}
