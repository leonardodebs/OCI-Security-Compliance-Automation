# Módulo Security Zones
# Impõe guardrails de conformidade que não podem ser contornados nem por admins

terraform {
  required_providers {
    oci = {
      source  = "oracle/oci"
      version = ">= 5.0"
    }
  }
}

# ─── Receita de Security Zone ─────────────────────────────────────────────────
# Usa a receita gerenciada da OCI como base e adiciona políticas customizadas

data "oci_cloud_guard_security_recipes" "maximum_security" {
  compartment_id = var.tenancy_ocid
  display_name   = "Maximum Security"
  state          = "ACTIVE"
}

resource "oci_cloud_guard_security_recipe" "production" {
  compartment_id = var.tenancy_ocid
  display_name   = "${var.prefix}-receita-producao"
  description    = "Receita de security zone para produção — CIS OCI Benchmark Nível 2"

  # Parte da receita gerenciada de Segurança Máxima da OCI
  source_security_zone_recipe_id = try(
    data.oci_cloud_guard_security_recipes.maximum_security.security_recipe_collection[0].items[0].id,
    null
  )

  # Políticas de security zone — cada uma mapeia para um controle CIS
  security_policies = [
    # Nega buckets de Object Storage públicos (CIS 3.1)
    "ocid1.securityzonepolicy..deny-public-bucket-access",

    # Nega boot volumes sem criptografia (CIS 3.2 / 4.1.2)
    "ocid1.securityzonepolicy..deny-unencrypted-boot-volume",

    # Nega volumes de dados sem criptografia (CIS 4.1.3)
    "ocid1.securityzonepolicy..deny-unencrypted-block-volume",

    # Nega instâncias de compute sem NSG vinculado (CIS 2.1)
    "ocid1.securityzonepolicy..deny-instance-without-nsg",

    # Nega VCN sem flow logs habilitados
    "ocid1.securityzonepolicy..deny-vcn-without-flow-logs",

    # Nega Autonomous DB sem endpoint privado (acesso público desabilitado)
    "ocid1.securityzonepolicy..deny-adb-with-public-access",
  ]
}

# ─── Security Zone (aplicada ao compartimento de compute/produção) ─────────────

resource "oci_cloud_guard_security_zone" "production" {
  compartment_id          = var.target_compartment_id
  display_name            = "${var.prefix}-zona-producao"
  description             = "Security zone de produção — impõe guardrails do CIS OCI Benchmark Nível 2"
  security_zone_recipe_id = oci_cloud_guard_security_recipe.production.id
}

# ─── Security Zone para o Compartimento de Banco de Dados ─────────────────────

resource "oci_cloud_guard_security_zone" "database" {
  compartment_id          = var.database_compartment_id
  display_name            = "${var.prefix}-zona-banco-dados"
  description             = "Security zone de banco de dados — impõe criptografia em repouso e políticas de endpoint privado"
  security_zone_recipe_id = oci_cloud_guard_security_recipe.production.id
}
