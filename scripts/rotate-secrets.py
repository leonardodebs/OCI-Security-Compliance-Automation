#!/usr/bin/env python3
"""
Script de Rotação de Segredos — OCI Vault
Rotaciona a senha do banco de dados no OCI Vault e atualiza a
configuração da aplicação no OCI Object Storage. Projetado para
ser executado como job agendado ou acionado por uma regra de
Events na expiração de segredos.

Uso:
  python rotate-secrets.py --secret-name db-password [--dry-run]
  OCI_SECRET_NAME=db-password python rotate-secrets.py

Auth: instance principal (em compute/functions OCI) ou chave de API (local).
"""

import argparse
import base64
import json
import os
import secrets
import string
import sys
import datetime

import oci

# ─── Geração de Senha ─────────────────────────────────────────────────────────

TAMANHO_SENHA = 24
ALFABETO_SENHA = string.ascii_letters + string.digits + "!@#$%^&*"
# Deve satisfazer as regras de senha do OCI DB: maiúscula, minúscula, dígito, especial
EXCLUIDOS = set("OIl01")


def gerar_senha(tamanho: int = TAMANHO_SENHA) -> str:
    alfabeto = [c for c in ALFABETO_SENHA if c not in EXCLUIDOS]
    while True:
        senha = "".join(secrets.choice(alfabeto) for _ in range(tamanho))
        tem_maiuscula = any(c.isupper() for c in senha)
        tem_minuscula = any(c.islower() for c in senha)
        tem_digito    = any(c.isdigit() for c in senha)
        tem_especial  = any(c in "!@#$%^&*" for c in senha)
        if tem_maiuscula and tem_minuscula and tem_digito and tem_especial:
            return senha

# ─── Autenticação OCI ─────────────────────────────────────────────────────────

def get_clients():
    try:
        signer = oci.auth.signers.InstancePrincipalsSecurityTokenSigner()
        config = {}
    except Exception:
        config = oci.config.from_file()
        signer = None

    kwargs = {"config": config}
    if signer:
        kwargs["signer"] = signer

    return {
        "secrets":  oci.vault.VaultsClient(**kwargs),
        "kms":      oci.key_management.KmsManagementClient(
                        config,
                        service_endpoint=os.environ.get("OCI_VAULT_MANAGEMENT_ENDPOINT", ""),
                    ) if not signer else None,
        "identity": oci.identity.IdentityClient(**kwargs),
    }

# ─── Localizar Segredo pelo Nome ──────────────────────────────────────────────

def find_secret(vault_client, compartment_id: str, vault_id: str, secret_name: str):
    lista_segredos = oci.pagination.list_call_get_all_results(
        vault_client.list_secrets,
        compartment_id=compartment_id,
        vault_id=vault_id,
        lifecycle_state="ACTIVE",
    ).data

    for segredo in lista_segredos:
        if segredo.secret_name == secret_name:
            return segredo

    raise ValueError(f"Segredo '{secret_name}' não encontrado no vault {vault_id}")

# ─── Rotacionar Senha do BD ───────────────────────────────────────────────────

def rotate_db_password(
    vault_client,
    compartment_id: str,
    vault_id: str,
    secret_name: str,
    dry_run: bool = False,
) -> str:
    segredo = find_secret(vault_client, compartment_id, vault_id, secret_name)
    nova_senha = gerar_senha()
    agora = datetime.datetime.utcnow().strftime("%Y%m%d-%H%M%S")
    nome_versao = f"{secret_name}-v-{agora}"

    print(f"Segredo encontrado: {segredo.id}")
    print(f"Estado atual do lifecycle: {segredo.lifecycle_state}")
    print(f"Nome da nova versão: {nome_versao}")

    if dry_run:
        print("[SIMULAÇÃO] Atualizaria o conteúdo do segredo — nenhuma alteração feita")
        return nova_senha

    # Cria uma nova versão do segredo com a senha rotacionada
    vault_client.update_secret(
        secret_id=segredo.id,
        update_secret_details=oci.vault.models.UpdateSecretDetails(
            secret_content=oci.vault.models.Base64SecretContentDetails(
                content_type=oci.vault.models.SecretContentDetails.CONTENT_TYPE_BASE64,
                name=nome_versao,
                stage="CURRENT",
                content=base64.b64encode(nova_senha.encode()).decode(),
            ),
            metadata={
                "rotacionado_em":           agora,
                "intervalo_rotacao_dias":   "90",
            },
        ),
    )

    print(f"Segredo '{secret_name}' rotacionado com sucesso. Versão: {nome_versao}")
    return nova_senha

# ─── Atualizar Config da Aplicação (Object Storage) ──────────────────────────

def update_app_config(
    nova_senha: str,
    namespace: str,
    bucket: str,
    config_object: str,
    dry_run: bool = False,
):
    """
    Atualiza um arquivo JSON de configuração no Object Storage com a nova senha.
    A instância de compute lê essa configuração na inicialização.
    Em produção, prefira ler diretamente do Vault usando instance principal.
    """
    try:
        config = oci.config.from_file()
        signer = None
    except Exception:
        signer = oci.auth.signers.InstancePrincipalsSecurityTokenSigner()
        config = {}

    os_client = oci.object_storage.ObjectStorageClient(config=config, signer=signer)

    try:
        obj_existente = os_client.get_object(
            namespace_name=namespace,
            bucket_name=bucket,
            object_name=config_object,
        )
        app_config = json.loads(obj_existente.data.content)
    except oci.exceptions.ServiceError as e:
        if e.status == 404:
            app_config = {}
        else:
            raise

    app_config["db_password"]            = nova_senha
    app_config["db_password_updated_at"] = datetime.datetime.utcnow().isoformat() + "Z"

    if dry_run:
        print(f"[SIMULAÇÃO] Atualizaria {bucket}/{config_object}")
        return

    os_client.put_object(
        namespace_name=namespace,
        bucket_name=bucket,
        object_name=config_object,
        put_object_body=json.dumps(app_config, indent=2).encode(),
    )
    print(f"Configuração da aplicação atualizada: {bucket}/{config_object}")

# ─── Principal ────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Rotacionar segredos do OCI Vault")
    parser.add_argument(
        "--secret-name",
        default=os.environ.get("OCI_SECRET_NAME", "db-password"),
        help="Nome do segredo a rotacionar (padrão: db-password)",
    )
    parser.add_argument(
        "--compartment-id",
        default=os.environ.get("OCI_COMPARTMENT_ID", ""),
        help="OCID do compartimento que contém o vault",
    )
    parser.add_argument(
        "--vault-id",
        default=os.environ.get("OCI_VAULT_ID", ""),
        help="OCID do Vault",
    )
    parser.add_argument(
        "--update-app-config",
        action="store_true",
        help="Também atualiza o JSON de configuração no Object Storage",
    )
    parser.add_argument(
        "--config-bucket",
        default=os.environ.get("OCI_CONFIG_BUCKET", ""),
    )
    parser.add_argument(
        "--config-object",
        default="app-config.json",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Exibe o que seria feito sem realizar alterações",
    )
    args = parser.parse_args()

    if not args.compartment_id or not args.vault_id:
        print(
            "Erro: --compartment-id e --vault-id são obrigatórios "
            "(ou defina OCI_COMPARTMENT_ID / OCI_VAULT_ID nas variáveis de ambiente)",
            file=sys.stderr,
        )
        sys.exit(1)

    clients = get_clients()

    print(f"Rotacionando segredo: {args.secret_name}")
    print(f"Vault: {args.vault_id}")
    print(f"Simulação: {args.dry_run}")
    print()

    nova_senha = rotate_db_password(
        vault_client=clients["secrets"],
        compartment_id=args.compartment_id,
        vault_id=args.vault_id,
        secret_name=args.secret_name,
        dry_run=args.dry_run,
    )

    if args.update_app_config and args.config_bucket:
        os_client = oci.object_storage.ObjectStorageClient(config=oci.config.from_file())
        namespace = os_client.get_namespace().data
        update_app_config(
            nova_senha=nova_senha,
            namespace=namespace,
            bucket=args.config_bucket,
            config_object=args.config_object,
            dry_run=args.dry_run,
        )

    print("\nRotação concluída.")
    print("Próximos passos:")
    print("  1. Atualize a senha do usuário do BD para corresponder ao novo segredo")
    print("  2. Reinicie as instâncias da aplicação para carregar as novas credenciais")
    print("  3. Verifique a conectividade antes da próxima implantação")


if __name__ == "__main__":
    main()
