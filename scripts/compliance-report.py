#!/usr/bin/env python3
"""
Relatório de Conformidade OCI — CIS OCI Benchmark Nível 1 e 2
Verificações: buckets públicos, security lists abertas, usuários sem MFA,
              boot volumes não criptografados, chaves de API com mais de 90 dias.
Saída: relatório JSON + resumo legível por humanos.
Envia notificação ONS se houver findings CRÍTICOS.
"""

import json
import sys
import os
import datetime
from dataclasses import dataclass, field, asdict
from typing import Optional

import oci

# ─── Modelos de Dados ─────────────────────────────────────────────────────────

@dataclass
class Finding:
    check_id: str
    severity: str          # CRÍTICO | ALTO | MÉDIO | BAIXO | INFO
    title: str
    resource_id: str
    resource_name: str
    compartment_id: str
    details: str
    cis_control: str       # ex.: "CIS OCI 3.1"
    remediation: str

@dataclass
class ComplianceReport:
    report_id: str
    generated_at: str
    tenancy_ocid: str
    region: str
    findings: list[Finding] = field(default_factory=list)
    summary: dict = field(default_factory=dict)

    def add_finding(self, finding: Finding):
        self.findings.append(finding)

    def build_summary(self):
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        self.summary = {
            "total_findings": len(self.findings),
            "by_severity": counts,
            "has_critical": counts["CRITICAL"] > 0,
        }
        return self.summary

# ─── Fábrica de Clientes OCI ──────────────────────────────────────────────────

def build_clients(config: dict, signer=None) -> dict:
    kwargs = {"config": config}
    if signer:
        kwargs["signer"] = signer

    return {
        "identity":     oci.identity.IdentityClient(**kwargs),
        "object_store": oci.object_storage.ObjectStorageClient(**kwargs),
        "core":         oci.core.VirtualNetworkClient(**kwargs),
        "compute":      oci.core.ComputeClient(**kwargs),
        "ons":          oci.ons.NotificationDataPlaneClient(**kwargs),
        "monitoring":   oci.monitoring.MonitoringClient(**kwargs),
    }

# ─── Auxiliares ───────────────────────────────────────────────────────────────

def paginate(client_fn, **kwargs) -> list:
    results = []
    response = client_fn(**kwargs)
    results.extend(response.data)
    while response.has_next_page:
        response = client_fn(**kwargs, page=response.next_page)
        results.extend(response.data)
    return results

def days_old(date_str: str) -> int:
    if not date_str:
        return 0
    dt = datetime.datetime.fromisoformat(str(date_str).replace("Z", "+00:00"))
    now = datetime.datetime.now(datetime.timezone.utc)
    return (now - dt).days

# ─── Verificação 1: Buckets Públicos de Object Storage (CIS OCI 3.1) ─────────

def check_public_buckets(clients: dict, tenancy_ocid: str, compartment_ids: list) -> list[Finding]:
    findings = []
    os_client = clients["object_store"]
    namespace = os_client.get_namespace().data

    for comp_id in compartment_ids:
        try:
            buckets = paginate(
                os_client.list_buckets,
                namespace_name=namespace,
                compartment_id=comp_id,
            )
        except oci.exceptions.ServiceError:
            continue

        for bucket_summary in buckets:
            bucket = os_client.get_bucket(
                namespace_name=namespace,
                bucket_name=bucket_summary.name,
            ).data

            if bucket.public_access_type != "NoPublicAccess":
                findings.append(Finding(
                    check_id="CIS-OCI-3.1",
                    severity="CRITICAL",
                    title="Bucket de Object Storage está acessível publicamente",
                    resource_id=f"{namespace}/{bucket.name}",
                    resource_name=bucket.name,
                    compartment_id=comp_id,
                    details=f"public_access_type={bucket.public_access_type}",
                    cis_control="CIS OCI Benchmark 3.1",
                    remediation=(
                        "Defina a visibilidade do bucket como Privado via Console ou execute: "
                        f"oci os bucket update -ns {namespace} -bn {bucket.name} "
                        "--public-access-type NoPublicAccess"
                    ),
                ))

    return findings

# ─── Verificação 2: Security Lists Abertas (CIS OCI 2.1, 2.2) ────────────────

def check_open_security_lists(clients: dict, compartment_ids: list) -> list[Finding]:
    findings = []
    vnet_client = clients["core"]
    portas_perigosas = {22: "SSH", 3389: "RDP"}

    for comp_id in compartment_ids:
        try:
            security_lists = paginate(
                vnet_client.list_security_lists,
                compartment_id=comp_id,
            )
        except oci.exceptions.ServiceError:
            continue

        for sl in security_lists:
            for rule in sl.ingress_security_rules:
                if rule.source not in ("0.0.0.0/0", "::/0"):
                    continue

                if rule.protocol == "all":
                    findings.append(Finding(
                        check_id="CIS-OCI-2.1-ALL",
                        severity="CRITICAL",
                        title="Security List permite TODO o tráfego da internet",
                        resource_id=sl.id,
                        resource_name=sl.display_name,
                        compartment_id=comp_id,
                        details=f"regra de ingresso source={rule.source}, protocolo=all",
                        cis_control="CIS OCI Benchmark 2.1",
                        remediation="Remova a regra de ingresso coringa e use NSGs para liberar origens específicas",
                    ))
                    continue

                if rule.protocol == "6" and rule.tcp_options:  # TCP
                    port_range = rule.tcp_options.destination_port_range
                    if port_range:
                        for port, service in portas_perigosas.items():
                            if port_range.min <= port <= port_range.max:
                                findings.append(Finding(
                                    check_id=f"CIS-OCI-2.{1 if service == 'SSH' else 2}",
                                    severity="CRITICAL",
                                    title=f"Security List permite {service} (porta {port}) de 0.0.0.0/0",
                                    resource_id=sl.id,
                                    resource_name=sl.display_name,
                                    compartment_id=comp_id,
                                    details=f"ingresso source={rule.source}, tcp porta {port_range.min}-{port_range.max}",
                                    cis_control=f"CIS OCI Benchmark 2.{1 if service == 'SSH' else 2}",
                                    remediation=(
                                        f"Remova a regra {service} aberta; use o serviço OCI Bastion "
                                        "para acesso administrativo"
                                    ),
                                ))

    return findings

# ─── Verificação 3: Usuários Sem MFA (CIS OCI 1.7) ───────────────────────────

def check_mfa(clients: dict, tenancy_ocid: str) -> list[Finding]:
    findings = []
    identity_client = clients["identity"]

    users = paginate(identity_client.list_users, compartment_id=tenancy_ocid)

    for user in users:
        if user.lifecycle_state != "ACTIVE":
            continue
        if user.is_mfa_activated:
            continue

        # Usuários com apenas chaves de API (contas de serviço) podem não exigir MFA
        api_keys = identity_client.list_api_keys(user_id=user.id).data
        has_api_keys_only = len(api_keys) > 0

        if not has_api_keys_only or user.can_use_console_password:
            findings.append(Finding(
                check_id="CIS-OCI-1.7",
                severity="HIGH",
                title="Usuário IAM não possui MFA habilitado",
                resource_id=user.id,
                resource_name=user.name,
                compartment_id=tenancy_ocid,
                details=f"lifecycle={user.lifecycle_state}, can_use_console_password={user.can_use_console_password}",
                cis_control="CIS OCI Benchmark 1.7",
                remediation=(
                    "Habilite MFA no OCI Console: Perfil → Segurança → Habilitar MFA. "
                    "Ou imponha via política IAM: exija request.user.mfaTotpVerified='true'"
                ),
            ))

    return findings

# ─── Verificação 4: Boot Volumes Não Criptografados (CIS OCI 4.1.2) ──────────

def check_unencrypted_boot_volumes(clients: dict, compartment_ids: list) -> list[Finding]:
    findings = []
    compute_client = clients["compute"]

    for comp_id in compartment_ids:
        try:
            boot_volumes = paginate(
                compute_client.list_boot_volume_attachments,
                compartment_id=comp_id,
                availability_domain="",
            )
        except oci.exceptions.ServiceError:
            continue

        for bv_attachment in boot_volumes:
            if not bv_attachment.encryption_in_transit_type or \
               bv_attachment.encryption_in_transit_type == "NONE":
                findings.append(Finding(
                    check_id="CIS-OCI-4.1.2",
                    severity="HIGH",
                    title="Boot volume sem criptografia em trânsito habilitada",
                    resource_id=bv_attachment.boot_volume_id,
                    resource_name=bv_attachment.display_name or bv_attachment.boot_volume_id,
                    compartment_id=comp_id,
                    details=f"encryption_in_transit={bv_attachment.encryption_in_transit_type}",
                    cis_control="CIS OCI Benchmark 4.1.2",
                    remediation=(
                        "Encerre e recrie a instância com 'Usar criptografia em trânsito' habilitado, "
                        "ou habilite no boot volume attachment existente"
                    ),
                ))

    return findings

# ─── Verificação 5: Chaves de API com Mais de 90 Dias (CIS OCI 1.12) ─────────

def check_api_key_age(clients: dict, tenancy_ocid: str, max_age_days: int = 90) -> list[Finding]:
    findings = []
    identity_client = clients["identity"]

    users = paginate(identity_client.list_users, compartment_id=tenancy_ocid)

    for user in users:
        if user.lifecycle_state != "ACTIVE":
            continue
        api_keys = identity_client.list_api_keys(user_id=user.id).data

        for key in api_keys:
            if key.lifecycle_state != "ACTIVE":
                continue
            age = days_old(str(key.time_created))
            if age > max_age_days:
                severity = "CRITICAL" if age > 180 else "HIGH"
                findings.append(Finding(
                    check_id="CIS-OCI-1.12",
                    severity=severity,
                    title=f"Chave de API com {age} dias (máximo {max_age_days})",
                    resource_id=key.key_id,
                    resource_name=f"{user.name}/{key.fingerprint}",
                    compartment_id=tenancy_ocid,
                    details=f"usuário={user.name}, criada={key.time_created}, idade={age}d",
                    cis_control="CIS OCI Benchmark 1.12",
                    remediation=(
                        f"Rotacione a chave de API do usuário {user.name}: "
                        "exclua a chave antiga e gere uma nova. "
                        "Use rotate-secrets.py para rotação automatizada."
                    ),
                ))

    return findings

# ─── Notificação ──────────────────────────────────────────────────────────────

def send_notification(clients: dict, topic_id: str, report: "ComplianceReport"):
    summary = report.summary
    critical_count = summary["by_severity"]["CRITICAL"]
    high_count = summary["by_severity"]["HIGH"]

    body = f"""Relatório de Conformidade OCI — {report.generated_at}
Tenancy: {report.tenancy_ocid}
Região:  {report.region}

RESUMO DE FINDINGS
  CRÍTICO : {critical_count}
  ALTO    : {high_count}
  MÉDIO   : {summary['by_severity']['MEDIUM']}
  BAIXO   : {summary['by_severity']['LOW']}
  Total   : {summary['total_findings']}

PRINCIPAIS FINDINGS CRÍTICOS:
"""
    criticals = [f for f in report.findings if f.severity == "CRITICAL"][:10]
    for f in criticals:
        body += f"\n[{f.check_id}] {f.title}\n  Recurso: {f.resource_name}\n  Remediação: {f.remediation}\n"

    body += "\nRelatório JSON completo disponível como artefato do GitHub Actions."

    clients["ons"].publish_message(
        topic_id=topic_id,
        message_details=oci.ons.models.MessageDetails(
            title=f"Conformidade OCI: {critical_count} finding(s) CRÍTICO(s) — ação necessária",
            body=body,
        ),
    )

# ─── Principal ────────────────────────────────────────────────────────────────

def main():
    # Auth: instance principal quando executando na OCI, chave de API localmente
    try:
        signer = oci.auth.signers.InstancePrincipalsSecurityTokenSigner()
        config = {}
    except Exception:
        config = oci.config.from_file()
        signer = None

    tenancy_ocid = config.get("tenancy") or os.environ.get("OCI_TENANCY_OCID", "")
    region = config.get("region") or os.environ.get("OCI_REGION", "us-ashburn-1")
    notification_topic_id = os.environ.get("OCI_NOTIFICATION_TOPIC_ID", "")
    api_key_max_age = int(os.environ.get("API_KEY_MAX_AGE_DAYS", "90"))

    clients = build_clients(config, signer)

    # Descobrir todos os compartimentos
    identity_client = clients["identity"]
    all_compartments = paginate(
        identity_client.list_compartments,
        compartment_id=tenancy_ocid,
        compartment_id_in_subtree=True,
        lifecycle_state="ACTIVE",
    )
    compartment_ids = [tenancy_ocid] + [c.id for c in all_compartments]

    report = ComplianceReport(
        report_id=f"conformidade-{datetime.datetime.utcnow().strftime('%Y%m%d-%H%M%S')}",
        generated_at=datetime.datetime.utcnow().isoformat() + "Z",
        tenancy_ocid=tenancy_ocid,
        region=region,
    )

    print("Executando verificações de conformidade...")

    checks = [
        ("Buckets públicos",                check_public_buckets(clients, tenancy_ocid, compartment_ids)),
        ("Security Lists abertas",          check_open_security_lists(clients, compartment_ids)),
        ("Usuários sem MFA",               check_mfa(clients, tenancy_ocid)),
        ("Boot volumes não criptografados", check_unencrypted_boot_volumes(clients, compartment_ids)),
        ("Chaves de API com +90 dias",     check_api_key_age(clients, tenancy_ocid, api_key_max_age)),
    ]

    for name, findings in checks:
        print(f"  {name}: {len(findings)} finding(s)")
        for f in findings:
            report.add_finding(f)

    summary = report.build_summary()

    # Gravar relatório JSON
    report_path = os.environ.get("REPORT_OUTPUT", "compliance-report.json")
    with open(report_path, "w") as fp:
        json.dump(asdict(report), fp, indent=2, default=str)

    # Imprimir resumo legível
    print("\n" + "=" * 60)
    print(f"RELATÓRIO DE CONFORMIDADE — {report.generated_at}")
    print("=" * 60)
    print(f"  CRÍTICO : {summary['by_severity']['CRITICAL']}")
    print(f"  ALTO    : {summary['by_severity']['HIGH']}")
    print(f"  MÉDIO   : {summary['by_severity']['MEDIUM']}")
    print(f"  BAIXO   : {summary['by_severity']['LOW']}")
    print(f"  TOTAL   : {summary['total_findings']}")
    print(f"\nRelatório completo: {report_path}")

    if summary["by_severity"]["CRITICAL"] > 0:
        print("\n[!] Findings CRÍTICOS exigem atenção imediata:")
        for f in report.findings:
            if f.severity == "CRITICAL":
                print(f"    [{f.check_id}] {f.title}")
                print(f"      Recurso: {f.resource_name}")
                print(f"      Correção: {f.remediation}")

        if notification_topic_id:
            print("\nEnviando notificação via OCI ONS...")
            send_notification(clients, notification_topic_id, report)

    sys.exit(1 if summary["has_critical"] else 0)


if __name__ == "__main__":
    main()
