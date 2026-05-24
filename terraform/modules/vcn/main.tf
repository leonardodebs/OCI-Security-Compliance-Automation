# Módulo de Hardening de VCN
# Segmentação de rede com defesa em profundidade e NSGs por camada de serviço

terraform {
  required_providers {
    oci = {
      source  = "oracle/oci"
      version = ">= 5.0"
    }
  }
}

# ─── VCN ──────────────────────────────────────────────────────────────────────

resource "oci_core_vcn" "main" {
  compartment_id = var.network_compartment_id
  display_name   = "${var.prefix}-vcn"
  cidr_blocks    = [var.vcn_cidr]
  dns_label      = replace(var.prefix, "-", "")
}

resource "oci_core_internet_gateway" "main" {
  compartment_id = var.network_compartment_id
  vcn_id         = oci_core_vcn.main.id
  display_name   = "${var.prefix}-igw"
  enabled        = true
}

resource "oci_core_nat_gateway" "main" {
  compartment_id = var.network_compartment_id
  vcn_id         = oci_core_vcn.main.id
  display_name   = "${var.prefix}-natgw"
  block_traffic  = false
}

resource "oci_core_service_gateway" "main" {
  compartment_id = var.network_compartment_id
  vcn_id         = oci_core_vcn.main.id
  display_name   = "${var.prefix}-svcgw"

  services {
    service_id = data.oci_core_services.all.services[0].id
  }
}

data "oci_core_services" "all" {
  filter {
    name   = "name"
    values = ["All .* Services In Oracle Services Network"]
    regex  = true
  }
}

# ─── Sub-redes ────────────────────────────────────────────────────────────────

resource "oci_core_subnet" "lb" {
  compartment_id             = var.network_compartment_id
  vcn_id                     = oci_core_vcn.main.id
  display_name               = "${var.prefix}-subnet-lb"
  cidr_block                 = cidrsubnet(var.vcn_cidr, 4, 0)
  prohibit_public_ip_on_vnic = false # Load balancer precisa de IP público
  dns_label                  = "lb"
  security_list_ids          = [oci_core_security_list.lb.id]
  route_table_id             = oci_core_route_table.public.id
}

resource "oci_core_subnet" "compute" {
  compartment_id             = var.network_compartment_id
  vcn_id                     = oci_core_vcn.main.id
  display_name               = "${var.prefix}-subnet-compute"
  cidr_block                 = cidrsubnet(var.vcn_cidr, 4, 1)
  prohibit_public_ip_on_vnic = true # Sem IPs públicos em compute — usar Bastion
  dns_label                  = "compute"
  security_list_ids          = [oci_core_security_list.deny_all.id]
  route_table_id             = oci_core_route_table.private.id
}

resource "oci_core_subnet" "database" {
  compartment_id             = var.network_compartment_id
  vcn_id                     = oci_core_vcn.main.id
  display_name               = "${var.prefix}-subnet-bd"
  cidr_block                 = cidrsubnet(var.vcn_cidr, 4, 2)
  prohibit_public_ip_on_vnic = true
  dns_label                  = "bd"
  security_list_ids          = [oci_core_security_list.deny_all.id]
  route_table_id             = oci_core_route_table.db.id
}

resource "oci_core_subnet" "bastion" {
  compartment_id             = var.network_compartment_id
  vcn_id                     = oci_core_vcn.main.id
  display_name               = "${var.prefix}-subnet-bastion"
  cidr_block                 = cidrsubnet(var.vcn_cidr, 8, 255)
  prohibit_public_ip_on_vnic = false # Serviço Bastion precisa de endpoint público
  dns_label                  = "bastion"
  security_list_ids          = [oci_core_security_list.deny_all.id]
  route_table_id             = oci_core_route_table.public.id
}

# ─── Tabelas de Rotas ─────────────────────────────────────────────────────────

resource "oci_core_route_table" "public" {
  compartment_id = var.network_compartment_id
  vcn_id         = oci_core_vcn.main.id
  display_name   = "${var.prefix}-rt-publico"

  route_rules {
    destination       = "0.0.0.0/0"
    destination_type  = "CIDR_BLOCK"
    network_entity_id = oci_core_internet_gateway.main.id
  }
}

resource "oci_core_route_table" "private" {
  compartment_id = var.network_compartment_id
  vcn_id         = oci_core_vcn.main.id
  display_name   = "${var.prefix}-rt-privado"

  route_rules {
    destination       = "0.0.0.0/0"
    destination_type  = "CIDR_BLOCK"
    network_entity_id = oci_core_nat_gateway.main.id
  }

  route_rules {
    destination       = data.oci_core_services.all.services[0].cidr_block
    destination_type  = "SERVICE_CIDR_BLOCK"
    network_entity_id = oci_core_service_gateway.main.id
  }
}

resource "oci_core_route_table" "db" {
  compartment_id = var.network_compartment_id
  vcn_id         = oci_core_vcn.main.id
  display_name   = "${var.prefix}-rt-bd"

  # Sub-rede do BD roteia somente para serviços OCI — sem acesso à internet
  route_rules {
    destination       = data.oci_core_services.all.services[0].cidr_block
    destination_type  = "SERVICE_CIDR_BLOCK"
    network_entity_id = oci_core_service_gateway.main.id
  }
}

# ─── Security Lists ───────────────────────────────────────────────────────────

resource "oci_core_security_list" "deny_all" {
  compartment_id = var.network_compartment_id
  vcn_id         = oci_core_vcn.main.id
  display_name   = "${var.prefix}-sl-nega-tudo"
  # Sem regras de ingresso = nega todo tráfego de entrada. NSGs tratam as regras de liberação.
  egress_security_rules {
    destination = "0.0.0.0/0"
    protocol    = "all"
    description = "Permite todo o egresso — regras de egresso NSG restringem por serviço"
  }
}

resource "oci_core_security_list" "lb" {
  compartment_id = var.network_compartment_id
  vcn_id         = oci_core_vcn.main.id
  display_name   = "${var.prefix}-sl-lb"

  ingress_security_rules {
    source      = "0.0.0.0/0"
    protocol    = "6" # TCP
    description = "HTTPS da internet"
    tcp_options {
      min = 443
      max = 443
    }
  }

  ingress_security_rules {
    source      = "0.0.0.0/0"
    protocol    = "6"
    description = "Redirect HTTP — retorna 301 para HTTPS"
    tcp_options {
      min = 80
      max = 80
    }
  }

  # Explicitamente SEM ingresso na porta 22/3389 — SSH somente via OCI Bastion

  egress_security_rules {
    destination = var.vcn_cidr
    protocol    = "all"
    description = "Permite que o LB alcance o compute backend"
  }
}

# ─── Network Security Groups ──────────────────────────────────────────────────

resource "oci_core_network_security_group" "lb" {
  compartment_id = var.network_compartment_id
  vcn_id         = oci_core_vcn.main.id
  display_name   = "${var.prefix}-nsg-lb"
}

resource "oci_core_network_security_group" "compute" {
  compartment_id = var.network_compartment_id
  vcn_id         = oci_core_vcn.main.id
  display_name   = "${var.prefix}-nsg-compute"
}

resource "oci_core_network_security_group" "database" {
  compartment_id = var.network_compartment_id
  vcn_id         = oci_core_vcn.main.id
  display_name   = "${var.prefix}-nsg-bd"
}

resource "oci_core_network_security_group" "bastion" {
  compartment_id = var.network_compartment_id
  vcn_id         = oci_core_vcn.main.id
  display_name   = "${var.prefix}-nsg-bastion"
}

# Regras NSG — Camada LB
resource "oci_core_network_security_group_security_rule" "lb_ingress_https" {
  network_security_group_id = oci_core_network_security_group.lb.id
  direction                 = "INGRESS"
  protocol                  = "6"
  source                    = "0.0.0.0/0"
  source_type               = "CIDR_BLOCK"
  description               = "HTTPS da internet"
  tcp_options {
    destination_port_range {
      min = 443
      max = 443
    }
  }
}

resource "oci_core_network_security_group_security_rule" "lb_egress_compute" {
  network_security_group_id = oci_core_network_security_group.lb.id
  direction                 = "EGRESS"
  protocol                  = "6"
  destination               = oci_core_network_security_group.compute.id
  destination_type          = "NETWORK_SECURITY_GROUP"
  description               = "LB para porta da aplicação no compute"
  tcp_options {
    destination_port_range {
      min = 8080
      max = 8080
    }
  }
}

# Regras NSG — Camada Compute
resource "oci_core_network_security_group_security_rule" "compute_ingress_lb" {
  network_security_group_id = oci_core_network_security_group.compute.id
  direction                 = "INGRESS"
  protocol                  = "6"
  source                    = oci_core_network_security_group.lb.id
  source_type               = "NETWORK_SECURITY_GROUP"
  description               = "Tráfego da aplicação somente via LB"
  tcp_options {
    destination_port_range {
      min = 8080
      max = 8080
    }
  }
}

resource "oci_core_network_security_group_security_rule" "compute_ingress_bastion_ssh" {
  network_security_group_id = oci_core_network_security_group.compute.id
  direction                 = "INGRESS"
  protocol                  = "6"
  source                    = oci_core_network_security_group.bastion.id
  source_type               = "NETWORK_SECURITY_GROUP"
  description               = "SSH somente via OCI Bastion — sem SSH direto da internet"
  tcp_options {
    destination_port_range {
      min = 22
      max = 22
    }
  }
}

resource "oci_core_network_security_group_security_rule" "compute_egress_db" {
  network_security_group_id = oci_core_network_security_group.compute.id
  direction                 = "EGRESS"
  protocol                  = "6"
  destination               = oci_core_network_security_group.database.id
  destination_type          = "NETWORK_SECURITY_GROUP"
  description               = "Compute para porta do BD apenas"
  tcp_options {
    destination_port_range {
      min = 1521
      max = 1522 # Faixa do listener Oracle DB
    }
  }
}

# Regras NSG — Camada Banco de Dados
resource "oci_core_network_security_group_security_rule" "db_ingress_compute" {
  network_security_group_id = oci_core_network_security_group.database.id
  direction                 = "INGRESS"
  protocol                  = "6"
  source                    = oci_core_network_security_group.compute.id
  source_type               = "NETWORK_SECURITY_GROUP"
  description               = "Conexões com o BD somente via camada de compute"
  tcp_options {
    destination_port_range {
      min = 1521
      max = 1522
    }
  }
}

# ─── VCN Flow Logs ────────────────────────────────────────────────────────────

resource "oci_logging_log_group" "vcn_flow" {
  compartment_id = var.network_compartment_id
  display_name   = "${var.prefix}-logs-flow-vcn"
  description    = "Flow logs de VCN para análise de tráfego e alerta de pico de REJECT"
}

resource "oci_logging_log" "compute_subnet_flow" {
  display_name = "${var.prefix}-flow-compute"
  log_group_id = oci_logging_log_group.vcn_flow.id
  log_type     = "SERVICE"
  is_enabled   = true

  configuration {
    source {
      category    = "all"
      resource    = oci_core_subnet.compute.id
      service     = "flowlogs"
      source_type = "OCISERVICE"
    }
    compartment_id = var.network_compartment_id
  }

  retention_duration = 30
}

resource "oci_logging_log" "lb_subnet_flow" {
  display_name = "${var.prefix}-flow-lb"
  log_group_id = oci_logging_log_group.vcn_flow.id
  log_type     = "SERVICE"
  is_enabled   = true

  configuration {
    source {
      category    = "all"
      resource    = oci_core_subnet.lb.id
      service     = "flowlogs"
      source_type = "OCISERVICE"
    }
    compartment_id = var.network_compartment_id
  }

  retention_duration = 30
}

# ─── Alarme: Detecção de Pico de REJECT ──────────────────────────────────────

resource "oci_monitoring_alarm" "reject_spike" {
  compartment_id        = var.network_compartment_id
  display_name          = "${var.prefix}-pico-reject"
  is_enabled            = true
  metric_compartment_id = var.network_compartment_id
  namespace             = "oci_vcn"
  query                 = "VnicFromNetworkPackets[1m]{action='REJECT'}.sum() > ${var.reject_spike_threshold}"
  severity              = "CRITICAL"
  destinations          = [var.notification_topic_id]
  message_format        = "ONS_OPTIMIZED"
  body                  = "ALERTA: Alta taxa de pacotes REJECT detectada na VCN — possível port scan ou DDoS. Investigue os flow logs da VCN imediatamente."
}
