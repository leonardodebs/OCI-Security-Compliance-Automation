#!/usr/bin/env python3
"""
Script de Auditoria de Chaves de API — OCI IAM
Lista todos os usuários ativos com chaves de API mais antigas que N dias.
Gera uma tabela e, opcionalmente, um relatório JSON como artefato do GitHub Actions.

Uso:
  python audit-api-keys.py [--max-age 90] [--json-output relatorio.json]
  python audit-api-keys.py --disable-expired   # sinaliza chaves vencidas > 180 dias

CIS OCI Benchmark: 1.12 — Garantir rotação de chaves de API a cada 90 dias.
"""

import argparse
import datetime
import json
import os
import sys

import oci

# ─── Auxiliares ───────────────────────────────────────────────────────────────

def days_old(time_created) -> int:
    if not time_created:
        return 0
    dt = datetime.datetime.fromisoformat(str(time_created).replace("Z", "+00:00"))
    now = datetime.datetime.now(datetime.timezone.utc)
    return (now - dt).days


def severidade(age_days: int, max_age: int) -> str:
    if age_days > max_age * 2:
        return "CRITICAL"
    if age_days > max_age:
        return "HIGH"
    if age_days > max_age * 0.8:
        return "MEDIUM"
    return "OK"


def paginate(fn, **kwargs) -> list:
    results = []
    response = fn(**kwargs)
    results.extend(response.data)
    while response.has_next_page:
        response = fn(**kwargs, page=response.next_page)
        results.extend(response.data)
    return results

# ─── Auditoria ────────────────────────────────────────────────────────────────

def audit_api_keys(
    identity_client,
    tenancy_ocid: str,
    max_age_days: int = 90,
    disable_expired: bool = False,
) -> list[dict]:
    findings = []

    users = paginate(identity_client.list_users, compartment_id=tenancy_ocid)

    for user in users:
        if user.lifecycle_state != "ACTIVE":
            continue

        api_keys = identity_client.list_api_keys(user_id=user.id).data

        for key in api_keys:
            if key.lifecycle_state != "ACTIVE":
                continue

            age = days_old(key.time_created)
            sev = severidade(age, max_age_days)

            finding = {
                "nome_usuario":      user.name,
                "user_id":           user.id,
                "fingerprint_chave": key.fingerprint,
                "key_id":            key.key_id,
                "idade_dias":        age,
                "criada_em":         str(key.time_created),
                "severidade":        sev,
                "acao_tomada":       None,
            }

            if disable_expired and age > max_age_days * 2:
                # Sinaliza chaves criticamente vencidas (> 2x a idade máxima) para exclusão
                # A API OCI não permite desabilitar uma chave diretamente — é necessário excluí-la
                finding["acao_tomada"] = "SINALIZADA_PARA_EXCLUSAO"
                print(f"[AÇÃO] {user.name}/{key.fingerprint} sinalizada para exclusão ({age} dias de idade)")

            findings.append(finding)

    return findings

# ─── Relatório ────────────────────────────────────────────────────────────────

def print_table(findings: list[dict], max_age: int):
    vencidas = [f for f in findings if f["idade_dias"] > max_age]
    ok       = [f for f in findings if f["idade_dias"] <= max_age]

    print(f"\nAUDITORIA DE CHAVES DE API — CIS OCI Benchmark 1.12 (idade máxima: {max_age} dias)")
    print(f"Verificadas: {len(findings)} chave(s) de API ativa(s)")
    print(f"Vencidas: {len(vencidas)}  |  OK: {len(ok)}")

    if vencidas:
        print(f"\n{'SEV':<10} {'IDADE':>7} {'USUÁRIO':<35} {'FINGERPRINT':<50}")
        print("-" * 105)
        for f in sorted(vencidas, key=lambda x: x["idade_dias"], reverse=True):
            print(
                f"{f['severidade']:<10} {f['idade_dias']:>5}d "
                f"{f['nome_usuario']:<35} {f['fingerprint_chave']:<50}"
            )
    else:
        print("\nTodas as chaves de API estão dentro da política de rotação.")

# ─── Principal ────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Auditar idades de chaves de API OCI IAM")
    parser.add_argument("--max-age",         type=int, default=int(os.environ.get("API_KEY_MAX_AGE_DAYS", "90")))
    parser.add_argument("--tenancy-ocid",    default=os.environ.get("OCI_TENANCY_OCID", ""))
    parser.add_argument("--json-output",     default=os.environ.get("REPORT_OUTPUT", ""))
    parser.add_argument(
        "--disable-expired",
        action="store_true",
        help="Sinaliza automaticamente chaves criticamente vencidas (> 2x a idade máxima)",
    )
    args = parser.parse_args()

    try:
        signer = oci.auth.signers.InstancePrincipalsSecurityTokenSigner()
        config = {}
    except Exception:
        config = oci.config.from_file()
        signer = None

    kwargs = {"config": config}
    if signer:
        kwargs["signer"] = signer

    identity_client = oci.identity.IdentityClient(**kwargs)
    tenancy_ocid = args.tenancy_ocid or config.get("tenancy", "")

    if not tenancy_ocid:
        print(
            "Erro: OCID do tenancy não encontrado. Defina OCI_TENANCY_OCID ou configure ~/.oci/config",
            file=sys.stderr,
        )
        sys.exit(1)

    findings = audit_api_keys(
        identity_client=identity_client,
        tenancy_ocid=tenancy_ocid,
        max_age_days=args.max_age,
        disable_expired=args.disable_expired,
    )

    print_table(findings, args.max_age)

    vencidas = [f for f in findings if f["idade_dias"] > args.max_age]

    if args.json_output:
        relatorio = {
            "gerado_em":       datetime.datetime.utcnow().isoformat() + "Z",
            "max_age_dias":    args.max_age,
            "total_chaves":    len(findings),
            "chaves_vencidas": len(vencidas),
            "findings":        findings,
        }
        with open(args.json_output, "w") as fp:
            json.dump(relatorio, fp, indent=2, default=str)
        print(f"\nRelatório JSON: {args.json_output}")

    # Sai com código 1 se houver findings CRITICAL (para gate no CI)
    criticos = [f for f in findings if f["severidade"] == "CRITICAL"]
    if criticos:
        print(f"\n[!] {len(criticos)} chave(s) de API CRÍTICA(s) exigem rotação imediata.")
        sys.exit(1)

    sys.exit(0)


if __name__ == "__main__":
    main()
