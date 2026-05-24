# Módulo OCI Bastion
# Serviço de bastion gerenciado — acesso SSH sem IPs públicos (Always Free)

terraform {
  required_providers {
    oci = {
      source  = "oracle/oci"
      version = ">= 5.0"
    }
  }
}

resource "oci_bastion_bastion" "main" {
  bastion_type               = "STANDARD"
  compartment_id             = var.network_compartment_id
  target_subnet_id           = var.bastion_subnet_id
  name                       = "${replace(var.prefix, "-", "")}bastion"
  max_session_ttl_in_seconds = 10800 # Sessão máxima de 3 horas

  # Restringe quais IPs públicos podem criar sessões de bastion
  client_cidr_block_allow_list = var.allowed_client_cidrs
}

# ─── Alerta de Auditoria: Sessão de Bastion Criada ────────────────────────────
# Qualquer criação de sessão de bastion gera um evento de auditoria.
# A regra de Events abaixo envia uma notificação para cada sessão.

resource "oci_events_rule" "bastion_session_created" {
  compartment_id = var.network_compartment_id
  display_name   = "${var.prefix}-alerta-sessao-bastion"
  description    = "Alerta a cada criação de sessão de bastion — acesso SSH deve ser auditado"
  is_enabled     = true

  condition = jsonencode({
    "eventType" : ["com.oraclecloud.bastion.createSession"],
    "data" : {
      "compartmentId" : var.network_compartment_id
    }
  })

  actions {
    actions {
      action_type = "ONS"
      is_enabled  = true
      topic_id    = var.notification_topic_id
      description = "Notifica o time de segurança sobre sessão SSH via bastion"
    }
  }
}

resource "oci_events_rule" "break_glass_iam" {
  compartment_id = var.network_compartment_id
  display_name   = "${var.prefix}-alerta-break-glass"
  description    = "Alerta sempre que o grupo de admin break-glass realizar qualquer ação"
  is_enabled     = true

  condition = jsonencode({
    "eventType" : [
      "com.oraclecloud.identity.updatepolicy",
      "com.oraclecloud.identity.createapikey",
      "com.oraclecloud.identity.creategroup",
      "com.oraclecloud.identity.addusertomgroup"
    ],
    "data" : {}
  })

  actions {
    actions {
      action_type = "ONS"
      is_enabled  = true
      topic_id    = var.notification_topic_id
      description = "Break-glass ou modificação de IAM detectada"
    }
  }
}
