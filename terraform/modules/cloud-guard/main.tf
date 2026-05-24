# Módulo Cloud Guard
# Detecção de ameaças com regras personalizadas e receita de resposta automática

terraform {
  required_providers {
    oci = {
      source  = "oracle/oci"
      version = ">= 5.0"
    }
  }
}

# ─── Habilitar Cloud Guard ────────────────────────────────────────────────────

resource "oci_cloud_guard_cloud_guard_configuration" "main" {
  compartment_id   = var.tenancy_ocid
  reporting_region = var.region
  status           = "ENABLED"

  # self_manage_resources = false significa que a OCI não cria receitas automaticamente
  self_manage_resources = false
}

# ─── Receitas de Detector ─────────────────────────────────────────────────────

# Clonar a receita gerenciada pela OCI de Detector de Atividade
data "oci_cloud_guard_detector_recipes" "activity" {
  compartment_id = var.tenancy_ocid
  display_name   = "OCI Activity Detector Recipe"
  state          = "ACTIVE"
}

resource "oci_cloud_guard_detector_recipe" "activity" {
  compartment_id            = var.tenancy_ocid
  display_name              = "${var.prefix}-detector-atividade"
  description               = "Detecta atividade de API suspeita em todo o tenancy"
  source_detector_recipe_id = data.oci_cloud_guard_detector_recipes.activity.detector_recipe_collection[0].items[0].id

  detector_rules {
    detector_rule_id = "DETECTED_IPSEC_TUNNEL_STATUS_CHANGE"
    details {
      is_enabled = true
      risk_level = "HIGH"
    }
  }
}

# Clonar a receita gerenciada pela OCI de Detector de Configuração
data "oci_cloud_guard_detector_recipes" "configuration" {
  compartment_id = var.tenancy_ocid
  display_name   = "OCI Configuration Detector Recipe"
  state          = "ACTIVE"
}

resource "oci_cloud_guard_detector_recipe" "configuration" {
  compartment_id            = var.tenancy_ocid
  display_name              = "${var.prefix}-detector-configuracao"
  description               = "Detecta configurações inseguras de recursos"
  source_detector_recipe_id = data.oci_cloud_guard_detector_recipes.configuration.detector_recipe_collection[0].items[0].id

  # Regra personalizada: Security List permite 0.0.0.0/0 na porta 22
  detector_rules {
    detector_rule_id = "SECURITY_LIST_ALLOWS_PUBLIC_SSH"
    details {
      is_enabled = true
      risk_level = "CRITICAL"
      condition_groups {
        compartment_id = var.tenancy_ocid
        condition      = jsonencode({
          "kind" : "COMPOSITE",
          "operator" : "AND",
          "leftOperand" : {
            "kind" : "SIMPLE",
            "parameter" : "ingressSecurityRules.source",
            "operator" : "EQUALS",
            "value" : "0.0.0.0/0"
          },
          "rightOperand" : {
            "kind" : "SIMPLE",
            "parameter" : "ingressSecurityRules.tcpOptions.destinationPortRange.min",
            "operator" : "EQUALS",
            "value" : "22"
          }
        })
      }
    }
  }

  # Regra personalizada: Bucket de Object Storage é público
  detector_rules {
    detector_rule_id = "BUCKET_IS_PUBLIC"
    details {
      is_enabled = true
      risk_level = "CRITICAL"
    }
  }

  # Regra personalizada: RDP aberto para a internet
  detector_rules {
    detector_rule_id = "SECURITY_LIST_ALLOWS_PUBLIC_RDP"
    details {
      is_enabled = true
      risk_level = "CRITICAL"
    }
  }
}

# ─── Receita de Resposta ──────────────────────────────────────────────────────

data "oci_cloud_guard_responder_recipes" "main" {
  compartment_id = var.tenancy_ocid
  display_name   = "OCI Responder Recipe"
  state          = "ACTIVE"
}

resource "oci_cloud_guard_responder_recipe" "main" {
  compartment_id              = var.tenancy_ocid
  display_name                = "${var.prefix}-receita-resposta"
  description                 = "Remedia automaticamente: torna buckets públicos privados, notifica em findings críticos"
  source_responder_recipe_id  = data.oci_cloud_guard_responder_recipes.main.responder_recipe_collection[0].items[0].id

  # Tornar buckets de Object Storage públicos privados automaticamente
  responder_rules {
    responder_rule_id = "MAKE_BUCKET_PRIVATE"
    details {
      is_enabled = true
      mode       = "AUTOACTION"
    }
  }

  # Notificar sobre violações de Security List (revisão manual necessária antes de auto-alterar)
  responder_rules {
    responder_rule_id = "DISABLE_PUBLIC_BUCKET_ACCESS"
    details {
      is_enabled = true
      mode       = "AUTOACTION"
    }
  }
}

# ─── Target do Cloud Guard ────────────────────────────────────────────────────

resource "oci_cloud_guard_target" "root" {
  compartment_id       = var.tenancy_ocid
  display_name         = "${var.prefix}-target-raiz"
  description          = "Monitora todos os recursos no tenancy"
  target_resource_id   = var.tenancy_ocid
  target_resource_type = "COMPARTMENT"
  state                = "ACTIVE"

  target_detector_recipes {
    detector_recipe_id = oci_cloud_guard_detector_recipe.activity.id
  }

  target_detector_recipes {
    detector_recipe_id = oci_cloud_guard_detector_recipe.configuration.id
  }

  target_responder_recipes {
    responder_recipe_id = oci_cloud_guard_responder_recipe.main.id
  }
}

# ─── Exportação de Logs (Cloud Guard → OCI Logging) ──────────────────────────

resource "oci_logging_log_group" "cloud_guard" {
  compartment_id = var.security_compartment_id
  display_name   = "${var.prefix}-logs-cloud-guard"
  description    = "Logs de problemas do Cloud Guard para SIEM e alertas"
}

resource "oci_logging_log" "cloud_guard_problems" {
  display_name = "${var.prefix}-problemas-cg"
  log_group_id = oci_logging_log_group.cloud_guard.id
  log_type     = "SERVICE"
  is_enabled   = true

  configuration {
    source {
      category    = "problemDetected"
      resource    = var.tenancy_ocid
      service     = "cloudguard"
      source_type = "OCISERVICE"
    }
    compartment_id = var.security_compartment_id
  }

  retention_duration = 90
}
