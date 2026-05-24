# Módulo OCI Vault
# Gerenciamento de segredos com chaves de criptografia gerenciadas pelo cliente
# Always Free: até 20 chaves de criptografia mestras e 150 segredos

terraform {
  required_providers {
    oci = {
      source  = "oracle/oci"
      version = ">= 5.0"
    }
  }
}

# ─── Vault ────────────────────────────────────────────────────────────────────

resource "oci_kms_vault" "main" {
  compartment_id = var.security_compartment_id
  display_name   = "${var.prefix}-vault"
  vault_type     = "DEFAULT"
  # Tipo DEFAULT é gratuito; VIRTUAL_PRIVATE exige HSM dedicado (pago)
}

# ─── Chaves de Criptografia Mestras ───────────────────────────────────────────

resource "oci_kms_key" "database" {
  compartment_id      = var.security_compartment_id
  display_name        = "${var.prefix}-chave-bd"
  management_endpoint = oci_kms_vault.main.management_endpoint

  key_shape {
    algorithm = "AES"
    length    = 32 # AES-256
  }

  protection_mode = "SOFTWARE" # Gratuito; modo HSM tem custo
}

resource "oci_kms_key" "storage" {
  compartment_id      = var.security_compartment_id
  display_name        = "${var.prefix}-chave-armazenamento"
  management_endpoint = oci_kms_vault.main.management_endpoint

  key_shape {
    algorithm = "AES"
    length    = 32
  }

  protection_mode = "SOFTWARE"
}

resource "oci_kms_key" "application" {
  compartment_id      = var.security_compartment_id
  display_name        = "${var.prefix}-chave-aplicacao"
  management_endpoint = oci_kms_vault.main.management_endpoint

  key_shape {
    algorithm = "AES"
    length    = 32
  }

  protection_mode = "SOFTWARE"
}

# ─── Segredos ─────────────────────────────────────────────────────────────────

resource "oci_vault_secret" "db_password" {
  compartment_id = var.security_compartment_id
  vault_id       = oci_kms_vault.main.id
  key_id         = oci_kms_key.database.id
  secret_name    = "db-password"
  description    = "Senha mestre do banco de dados de produção — rotacionada a cada 90 dias"

  secret_content {
    content_type = "BASE64"
    # Valor inicial temporário — rotate-secrets.py atualizará este valor
    content = base64encode(var.initial_db_password)
    name    = "db-password-v1"
    stage   = "CURRENT"
  }

  metadata = {
    intervalo_rotacao_dias = "90"
    responsavel            = "ops-banco"
    ambiente               = "producao"
  }
}

resource "oci_vault_secret" "smtp_credentials" {
  compartment_id = var.security_compartment_id
  vault_id       = oci_kms_vault.main.id
  key_id         = oci_kms_key.application.id
  secret_name    = "smtp-credentials"
  description    = "Credenciais SMTP do OCI Email Delivery para notificações da aplicação"

  secret_content {
    content_type = "BASE64"
    content      = base64encode(jsonencode({
      username = var.smtp_username
      password = var.smtp_password
    }))
    name  = "smtp-credentials-v1"
    stage = "CURRENT"
  }
}

resource "oci_vault_secret" "api_key" {
  compartment_id = var.security_compartment_id
  vault_id       = oci_kms_vault.main.id
  key_id         = oci_kms_key.application.id
  secret_name    = "application-api-key"
  description    = "Chave de API externa para integrações com terceiros"

  secret_content {
    content_type = "BASE64"
    content      = base64encode(var.application_api_key)
    name         = "api-key-v1"
    stage        = "CURRENT"
  }
}

# ─── Regra de Alerta de Expiração (Events aciona rotate-secrets.py) ───────────

resource "oci_events_rule" "secret_expiry_alert" {
  compartment_id = var.security_compartment_id
  display_name   = "${var.prefix}-alerta-expiracao-segredo"
  description    = "Dispara notificação 14 dias antes da expiração do segredo"
  is_enabled     = true

  condition = jsonencode({
    "eventType" : ["com.oraclecloud.vaultControlPlane.secret.expiring"],
    "data" : {}
  })

  actions {
    actions {
      action_type = "ONS"
      is_enabled  = true
      topic_id    = var.notification_topic_id
      description = "Notifica o time de segurança sobre expiração iminente de segredo"
    }
  }
}

resource "oci_events_rule" "vault_access_alert" {
  compartment_id = var.security_compartment_id
  display_name   = "${var.prefix}-alerta-admin-vault"
  description    = "Alerta sobre qualquer tentativa de exclusão ou desabilitação de chave do vault"
  is_enabled     = true

  condition = jsonencode({
    "eventType" : [
      "com.oraclecloud.vaultControlPlane.deleteKey",
      "com.oraclecloud.vaultControlPlane.disableKey",
      "com.oraclecloud.vaultControlPlane.deleteVault"
    ],
    "data" : {}
  })

  actions {
    actions {
      action_type = "ONS"
      is_enabled  = true
      topic_id    = var.notification_topic_id
      description = "CRÍTICO: tentativa de destruição de chave do vault detectada"
    }
  }
}
