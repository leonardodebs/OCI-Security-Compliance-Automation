# Runbook — OCI Security Hardening

## Sumário

- [Implantação Inicial](#implantação-inicial)
- [Operações Rotineiras](#operações-rotineiras)
- [Resposta a Incidentes](#resposta-a-incidentes)
- [Troubleshooting](#troubleshooting)
- [Procedimentos de Manutenção](#procedimentos-de-manutenção)
- [Rollback e Recuperação](#rollback-e-recuperação)
- [Contatos e Escalonamento](#contatos-e-escalonamento)

---

## Implantação Inicial

### Pré-requisitos

```bash
# Verificar versões mínimas
terraform version    # >= 1.5
python --version     # >= 3.12
oci --version        # >= 3.x
```

### Passo 1 — Configurar OCI CLI

```bash
oci setup config
# Responda às perguntas:
#   - Tenancy OCID: ocid1.tenancy.oc1..xxxxx
#   - User OCID: ocid1.user.oc1..xxxxx
#   - Region: us-ashburn-1 (ou sua região)
#   - Key file path: ~/.oci/oci_api_key.pem (padrão)

# Fazer upload da chave pública gerada:
# OCI Console → Perfil → Chaves de API → Adicionar chave de API
```

### Passo 2 — Criar bucket de estado Terraform

```bash
# Obter namespace do Object Storage
OCI_NAMESPACE=$(oci os ns get --query 'data' --raw-output)
echo "Namespace: $OCI_NAMESPACE"

# Criar bucket com versionamento
oci os bucket create \
  --compartment-id <tenancy-ocid> \
  --name oci-sec-tfstate \
  --versioning Enabled \
  --public-access-type NoPublicAccess

# Criar credenciais S3-compatíveis para o Terraform
oci iam customer-secret-key create \
  --user-id <user-ocid> \
  --display-name "terraform-state-key"
# Salve os valores de access-key e secret-key gerados
```

### Passo 3 — Configurar variáveis

```bash
cd terraform/environments/prod
cp terraform.tfvars.example terraform.tfvars

# Editar terraform.tfvars com os valores reais
# Ver docs/variaveis-de-ambiente.env para referência completa
```

Editar também o `main.tf` para inserir o namespace correto no backend:

```hcl
# terraform/environments/prod/main.tf — linha 16
endpoint = "https://<SEU-NAMESPACE>.compat.objectstorage.us-ashburn-1.oraclecloud.com"
```

### Passo 4 — Implantar

```bash
terraform init
terraform plan    # Revisar cuidadosamente antes de aplicar
terraform apply
```

**Saídas esperadas após apply:**
- OCID do tópico ONS (`security_notification_topic_id`)
- IDs dos compartimentos criados
- ID do bastion

### Passo 5 — Configurar GitHub Secrets

Acessar o repositório → Settings → Secrets and variables → Actions e adicionar todos os secrets listados em `docs/variaveis-de-ambiente.env`.

### Passo 6 — Confirmar deploy

```bash
# Instalar dependências Python
pip install -r scripts/requirements.txt

# Rodar relatório de conformidade localmente
export OCI_TENANCY_OCID=$(terraform output -raw tenancy_ocid)
python scripts/compliance-report.py

# Resultado esperado: zero findings CRÍTICOS em ambiente recém-implantado
```

---

## Operações Rotineiras

### Rotação Manual de Segredos

**Quando usar:** troca de senha de emergência, suspeita de vazamento, antes de uma auditoria.

```bash
# Verificar segredos disponíveis
oci vault secret list \
  --compartment-id <security-compartment-ocid> \
  --all

# Rotacionar senha do banco de dados (dry-run primeiro)
python scripts/rotate-secrets.py \
  --secret-name db-password \
  --compartment-id <security-compartment-ocid> \
  --vault-id <vault-ocid> \
  --dry-run

# Rotacionar de fato
python scripts/rotate-secrets.py \
  --secret-name db-password \
  --compartment-id <security-compartment-ocid> \
  --vault-id <vault-ocid>

# Após rotação: atualizar senha no Autonomous DB
oci db autonomous-database update \
  --autonomous-database-id <adb-ocid> \
  --admin-password <nova-senha>

# Reiniciar instâncias da aplicação para carregar nova senha
oci compute instance action \
  --instance-id <instance-ocid> \
  --action SOFTRESET
```

**Tempo estimado:** 10–15 minutos.

### Execução Manual do Relatório de Conformidade

```bash
export OCI_TENANCY_OCID=<tenancy-ocid>
export OCI_REGION=us-ashburn-1
export OCI_NOTIFICATION_TOPIC_ID=<topic-ocid>  # opcional — envia e-mail se CRÍTICO
export REPORT_OUTPUT=compliance-report.json

python scripts/compliance-report.py

# O relatório JSON fica em compliance-report.json
# Código de saída 0 = sem findings CRÍTICOS
# Código de saída 1 = há findings CRÍTICOS
```

### Auditoria de Chaves de API

```bash
export OCI_TENANCY_OCID=<tenancy-ocid>

# Só auditoria (sem desabilitar)
python scripts/audit-api-keys.py \
  --max-age 90 \
  --json-output api-key-audit.json

# Com desabilitação automática de chaves críticas (> 180 dias)
python scripts/audit-api-keys.py \
  --max-age 90 \
  --disable-critical \
  --json-output api-key-audit.json
```

### Adicionar Usuário a um Grupo

```bash
# Obter OCID do usuário
oci iam user list --name <nome-usuario> --query 'data[0].id' --raw-output

# Obter OCID do grupo
oci iam group list --name <nome-grupo> --query 'data[0].id' --raw-output

# Adicionar ao grupo
oci iam group add-user \
  --group-id <group-ocid> \
  --user-id <user-ocid>
```

### Abrir Sessão via Bastion

```bash
# Listar bastions disponíveis
oci bastion bastion list \
  --compartment-id <network-compartment-ocid> \
  --all

# Criar sessão de SSH port-forwarding (sem IP público na instância)
oci bastion session create-port-forwarding \
  --bastion-id <bastion-ocid> \
  --display-name "acesso-manutencao-$(date +%Y%m%d)" \
  --target-resource-id <instance-ocid> \
  --target-private-ip <instance-private-ip> \
  --target-port 22 \
  --session-ttl-in-seconds 3600

# Aguardar sessão ficar ACTIVE (~30s) e usar o comando SSH gerado pelo console
```

---

## Resposta a Incidentes

### INC-01 — Finding CRÍTICO no Relatório Semanal

**Sintoma:** e-mail do ONS com assunto `Conformidade OCI: N finding(s) CRÍTICO(s)` ou job do GitHub Actions falhou.

**Procedimento:**

1. Baixar artefato `compliance-report.json` do GitHub Actions:
   - Actions → Relatório Semanal de Conformidade → run mais recente → Artifacts

2. Analisar findings:

```bash
# Resumo rápido
python -c "
import json
r = json.load(open('compliance-report.json'))
for f in r['findings']:
    if f['severity'] == 'CRITICAL':
        print(f'[{f[\"check_id\"]}] {f[\"title\"]}')
        print(f'  Recurso: {f[\"resource_name\"]}')
        print(f'  Correção: {f[\"remediation\"]}')
        print()
"
```

3. Remediar conforme tipo de finding:

| Finding | Remediação Rápida |
|---|---|
| `CIS-OCI-3.1` — Bucket público | `oci os bucket update -ns <ns> -bn <nome> --public-access-type NoPublicAccess` |
| `CIS-OCI-2.1` — SSH aberto | Remover regra de ingresso na Security List via console ou Terraform |
| `CIS-OCI-1.7` — Usuário sem MFA | Notificar usuário; se não responder em 24h, desabilitar acesso ao console |
| `CIS-OCI-1.12` — Chave de API velha | `python scripts/audit-api-keys.py --disable-critical` |

4. Após remediação, executar relatório manualmente para confirmar:
   ```bash
   python scripts/compliance-report.py
   # Deve retornar código 0
   ```

5. Re-executar o workflow manualmente: Actions → Relatório Semanal → Run workflow.

**SLA esperado:** findings CRÍTICOS devem ser resolvidos em < 4 horas.

---

### INC-02 — Alerta de Bucket Público

**Sintoma:** e-mail do ONS com `Cloud Guard — bucket público detectado`.

**O Cloud Guard já remedeia automaticamente** (< 5 min). Porém verificar:

```bash
# Confirmar que o bucket voltou a ser privado
oci os bucket get \
  --namespace-name <namespace> \
  --bucket-name <bucket-name> \
  --query 'data."public-access-type"' \
  --raw-output
# Esperado: NoPublicAccess

# Verificar quem tornou o bucket público (OCI Audit)
oci audit event list \
  --compartment-id <compartment-ocid> \
  --start-time "$(date -u -d '2 hours ago' +%Y-%m-%dT%H:%M:%SZ)" \
  --end-time "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  | python -c "
import json, sys
events = json.load(sys.stdin)
for e in events['data']:
    if 'UpdateBucket' in e.get('eventType', ''):
        print(e['eventTime'], e['data']['identity']['principalName'], e['eventType'])
"
```

**Ações de follow-up:**
- Identificar o usuário que fez a mudança
- Verificar se foi acidental ou intencional
- Se intencional por usuário não autorizado: acionar INC-05 (conta comprometida)

---

### INC-03 — Alerta de Uso do Break-Glass

**Sintoma:** e-mail do ONS com `Acesso break-glass detectado`.

> Qualquer uso do grupo break-glass deve ser tratado como potencial incidente até prova em contrário.

**Procedimento:**

1. Identificar quem usou e o que fez:

```bash
oci audit event list \
  --compartment-id <tenancy-ocid> \
  --start-time "$(date -u -d '1 hour ago' +%Y-%m-%dT%H:%M:%SZ)" \
  --end-time "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  | python -c "
import json, sys
events = json.load(sys.stdin)
for e in events['data']:
    identity = e.get('data', {}).get('identity', {})
    groups = identity.get('userGroupMembership', [])
    if any('break-glass' in g.lower() for g in groups):
        print(e['eventTime'])
        print('  Usuário:', identity.get('principalName'))
        print('  Ação:', e.get('eventType'))
        print('  IP:', identity.get('ipAddress'))
        print()
"
```

2. Verificar se era esperado: contatar o usuário diretamente (fora de banda — não por e-mail da OCI).

3. Se não autorizado:
   - Suspender o usuário imediatamente: `oci iam user update --user-id <ocid> --lifecycle-state INACTIVE`
   - Revogar todas as API keys do usuário
   - Abrir chamado de segurança

4. Documentar o incidente com: data, usuário, ações realizadas, justificativa (ou ausência de).

---

### INC-04 — Pico de REJECT na VCN

**Sintoma:** e-mail do ONS com `OCI Monitoring — pico de REJECT detectado`.

**Diagnóstico:**

```bash
# Ver flow logs das últimas 2 horas
oci logging-search search-logs \
  --search-query "search \"<log-group-ocid>/<log-ocid>\" | where action = 'REJECT' | stats count() by sourceAddress" \
  --time-start "$(date -u -d '2 hours ago' +%Y-%m-%dT%H:%M:%SZ)" \
  --time-end "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
```

**Ações conforme diagnóstico:**

| Cenário | Ação |
|---|---|
| IPs repetidos tentando mesma porta | Port scan — bloquear IP no NSG ou reportar abuso |
| Tráfego volumétrico de múltiplos IPs | Possível DDoS — contatar OCI Support para proteção em nível de borda |
| REJECT interno (compute → BD) | Verificar se regra NSG foi alterada; corrigir via Terraform |
| Pico momentâneo e cessa | Falso positivo — ajustar limiar `var.reject_spike_threshold` |

---

### INC-05 — Conta IAM Comprometida

**Sintoma:** atividade suspeita detectada pelo Cloud Guard ou reportada por usuário.

**Procedimento imediato (< 15 minutos):**

```bash
# 1. Desabilitar usuário
oci iam user update \
  --user-id <user-ocid> \
  --lifecycle-state INACTIVE

# 2. Revogar todas as API keys
for key_id in $(oci iam user api-key list --user-id <user-ocid> --query 'data[*]."fingerprint"' --raw-output | tr ',' '\n'); do
  oci iam user api-key delete --user-id <user-ocid> --fingerprint $key_id --force
done

# 3. Invalidar auth tokens
oci iam auth-token list --user-id <user-ocid>
# Deletar cada token listado

# 4. Listar recursos criados/modificados pelo usuário nas últimas 24h
oci audit event list \
  --compartment-id <tenancy-ocid> \
  --start-time "$(date -u -d '24 hours ago' +%Y-%m-%dT%H:%M:%SZ)" \
  --end-time "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  | python -c "
import json, sys
data = json.load(sys.stdin)
for e in data['data']:
    if e.get('data', {}).get('identity', {}).get('principalId') == '<user-ocid>':
        print(e['eventTime'], e['eventType'], e.get('data', {}).get('resourceId', ''))
"
```

**Escalonamento:** se o usuário tiver usado o grupo `admins` ou `break-glass`, envolver o time de segurança e considerar auditoria completa do tenancy.

---

### INC-06 — Alerta de Destruição de Chave do Vault

**Sintoma:** e-mail do ONS com `OCI Events — chave do Vault deletada`.

> Este é o incidente mais crítico — dados criptografados com a chave podem se tornar irrecuperáveis.

**Procedimento:**

```bash
# Verificar estado atual da chave
oci kms management key get \
  --key-id <key-ocid> \
  --endpoint <vault-management-endpoint>

# Se lifecycle_state = PENDING_DELETION, cancelar imediatamente
oci kms management key cancel-key-deletion \
  --key-id <key-ocid> \
  --endpoint <vault-management-endpoint>
```

OCI tem um período de carência de **7 a 30 dias** antes da deleção efetiva. Cancele imediatamente.

Se a chave já foi deletada definitivamente, os dados criptografados com ela **não podem ser recuperados**. Restore de backup será necessário.

---

## Troubleshooting

### TF-01 — `terraform init` falha com erro de backend S3

**Erro:** `Error: Failed to get existing workspaces: S3 bucket does not exist`

**Causa:** bucket de estado não criado ou endpoint incorreto.

**Solução:**
```bash
# Verificar se o bucket existe
oci os bucket get \
  --namespace-name <namespace> \
  --bucket-name oci-sec-tfstate

# Verificar o namespace correto
oci os ns get --query 'data' --raw-output

# Corrigir endpoint no main.tf — deve ser:
# https://<namespace>.compat.objectstorage.<region>.oraclecloud.com
```

---

### TF-02 — `terraform apply` falha em Security Zones

**Erro:** `Error: 409-Conflict, The resource already has a security zone`

**Causa:** o compartimento já foi associado a uma Security Zone manualmente no console.

**Solução:**
```bash
# Listar security zones existentes no compartimento
oci cloud-guard security-zone list \
  --compartment-id <compartment-ocid>

# Importar o recurso existente para o estado Terraform
terraform import module.security_zones.oci_cloud_guard_security_zone.prod <security-zone-ocid>
```

---

### TF-03 — `terraform apply` falha em Cloud Guard

**Erro:** `Error: Cloud Guard is not enabled for this tenancy`

**Causa:** Cloud Guard precisa ser habilitado manualmente no console antes do Terraform.

**Solução:**
1. OCI Console → Security → Cloud Guard → Enable
2. Selecionar a região como reporting region
3. Re-executar `terraform apply`

---

### PY-01 — `compliance-report.py` retorna zero findings mas há violações

**Possível causa:** verificação de boot volumes falhando silenciosamente.

**Diagnóstico:**
```bash
# Testar a chamada diretamente
python -c "
import oci
config = oci.config.from_file()
client = oci.core.ComputeClient(config=config)
# availability_domain é obrigatório — listar ADs primeiro
identity = oci.identity.IdentityClient(config=config)
ads = identity.list_availability_domains(compartment_id=config['tenancy']).data
for ad in ads:
    try:
        bv = client.list_boot_volume_attachments(
            compartment_id=config['tenancy'],
            availability_domain=ad.name,
        ).data
        print(f'AD {ad.name}: {len(bv)} boot volumes')
    except Exception as e:
        print(f'AD {ad.name}: erro — {e}')
"
```

**Solução temporária:** passar o `availability_domain` correto via variável de ambiente `OCI_AVAILABILITY_DOMAIN` e ajustar o script.

---

### PY-02 — `rotate-secrets.py` falha com `NotAuthenticated`

**Erro:** `oci.exceptions.ServiceError: 401-NotAuthenticated`

**Causas comuns:**

| Causa | Diagnóstico | Solução |
|---|---|---|
| Rodando localmente sem `~/.oci/config` | `ls ~/.oci/config` | `oci setup config` |
| API key expirada/deletada | `oci iam user api-key list --user-id <ocid>` | Gerar nova API key |
| Instance Principal sem permissão | Verificar política do dynamic group | Corrigir política IAM |
| Tenant/região errado no config | `cat ~/.oci/config` | Corrigir tenancy e region |

---

### CI-01 — Job `aplicar` falha por falta de aprovação

**Erro:** workflow fica aguardando sem prosseguir.

**Causa:** o `environment: production` exige aprovação de um revisor configurado no GitHub.

**Solução:**
1. Repository → Settings → Environments → production
2. Adicionar reviewers autorizados
3. Aprovar o deployment pendente na aba Actions

---

### CI-02 — tfsec ou Checkov bloqueando pipeline

**Comportamento:** os scanners estão configurados com `soft_fail: true` — **não bloqueiam o pipeline**. Os resultados são carregados como SARIF no GitHub Security tab.

Para ver os findings:
- Repository → Security → Code scanning → tfsec / Checkov

Se um finding for falso positivo, criar arquivo `.tfsec/ignore.yml` ou adicionar anotação `#checkov:skip` com justificativa no código.

---

## Procedimentos de Manutenção

### Atualizar Versão do Terraform

1. Alterar `TF_VERSION` em `.github/workflows/terraform.yml`
2. Atualizar `required_version` em `terraform/environments/prod/main.tf`
3. Rodar localmente:
   ```bash
   terraform init -upgrade
   terraform plan  # verificar se há breaking changes
   ```
4. Abrir PR e aguardar pipeline

### Adicionar Nova Verificação de Conformidade

1. Criar função `check_nova_verificacao()` em `scripts/compliance-report.py` seguindo o padrão:
   ```python
   def check_nova_verificacao(clients: dict, ...) -> list[Finding]:
       findings = []
       # ... lógica de verificação ...
       findings.append(Finding(
           check_id="CIS-OCI-X.Y",
           severity="CRITICAL|HIGH|MEDIUM|LOW",
           title="...",
           ...
       ))
       return findings
   ```

2. Adicionar à lista `checks` na função `main()`:
   ```python
   ("Nova verificação", check_nova_verificacao(clients, ...)),
   ```

3. Atualizar a cobertura CIS no `README.md`

### Rotacionar Credenciais do CI/CD

```bash
# 1. Gerar nova API key para o usuário de serviço
oci iam user api-key upload \
  --user-id <service-user-ocid> \
  --key "<public-key-pem>"

# 2. Atualizar GitHub Secrets:
#    - OCI_FINGERPRINT → novo fingerprint
#    - OCI_PRIVATE_KEY → nova chave privada

# 3. Deletar a chave antiga
oci iam user api-key delete \
  --user-id <service-user-ocid> \
  --fingerprint <fingerprint-antigo> \
  --force
```

### Backup do Estado Terraform

O bucket `oci-sec-tfstate` tem versionamento habilitado — todas as versões anteriores do estado são mantidas automaticamente.

Para restaurar uma versão anterior:
```bash
# Listar versões disponíveis
oci os object list-object-versions \
  --namespace-name <namespace> \
  --bucket-name oci-sec-tfstate

# Restaurar versão específica (copiar para sobrescrever a atual)
oci os object copy \
  --namespace-name <namespace> \
  --bucket-name oci-sec-tfstate \
  --source-object-name prod/terraform.tfstate \
  --destination-bucket oci-sec-tfstate \
  --destination-object-name prod/terraform.tfstate \
  --source-version-id <version-id>
```

---

## Rollback e Recuperação

### Rollback de Configuração Terraform

```bash
# Ver histórico de estados
oci os object list-object-versions \
  --namespace-name <namespace> \
  --bucket-name oci-sec-tfstate \
  --prefix prod/terraform.tfstate

# Baixar estado anterior
oci os object get \
  --namespace-name <namespace> \
  --bucket-name oci-sec-tfstate \
  --name prod/terraform.tfstate \
  --version-id <version-id> \
  --file terraform.tfstate.backup

# Substituir estado atual (com cuidado)
cp terraform.tfstate.backup terraform.tfstate
terraform plan  # verificar diff antes de aplicar
```

> **Atenção:** nunca edite o arquivo de estado manualmente. Use `terraform state mv` ou `terraform import` para ajustes finos.

### Recuperação após Deleção Acidental de Compartimento

Os compartimentos têm `enable_delete = false` no Terraform — o OCI não permite deleção acidental via API enquanto houver recursos dentro deles.

Se um compartimento for deletado via console:
```bash
# Verificar se está no período de carência (30 dias)
oci iam compartment get --compartment-id <compartment-ocid>

# Recuperar
oci iam compartment recover --compartment-id <compartment-ocid>

# Re-sincronizar estado Terraform
terraform plan  # identificar recursos que precisam ser re-importados
```

---

## Contatos e Escalonamento

| Situação | Responsável | Canal |
|---|---|---|
| Finding CRÍTICO — remediação | Time de Operações | Runbook INC-01 → Slack #segurança |
| Conta comprometida | CISO / Security Lead | Ligação direta + Runbook INC-05 |
| Deleção de chave Vault | Security Lead + DBA Lead | Urgente — Runbook INC-06 |
| Falha de pipeline CI | Time de DevOps | GitHub Actions → Slack #ci-cd |
| Dúvidas sobre políticas OCI | Qualquer | [OCI Documentation](https://docs.oracle.com/en-us/iaas/Content/Security/home.htm) |
| Bug no projeto | Qualquer | GitHub Issues |
