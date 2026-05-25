# OCI Security Hardening

![Banner de Defesa em Profundidade na OCI](docs/banner.png)

> Automação de segurança e conformidade com defesa em profundidade na Oracle Cloud Infrastructure — 100% no nível Always Free.

[![Terraform](https://img.shields.io/badge/Terraform-%3E%3D1.5-623CE4?logo=terraform)](https://www.terraform.io)
[![OCI Provider](https://img.shields.io/badge/OCI_Provider-%3E%3D5.0-F80000?logo=oracle)](https://registry.terraform.io/providers/oracle/oci/latest)
[![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python)](https://python.org)
[![Licença: MIT](https://img.shields.io/badge/Licen%C3%A7a-MIT-green.svg)](LICENSE)
[![Conformidade Semanal](https://github.com/leonardodebs/OCI-Security-Compliance-Automation/actions/workflows/weekly-compliance.yml/badge.svg)](https://github.com/leonardodebs/OCI-Security-Compliance-Automation/actions/workflows/weekly-compliance.yml)
[![Custo](https://img.shields.io/badge/Custo_Mensal-US%240%2C00-brightgreen)](https://www.oracle.com/cloud/free/)

---

## Arquitetura

```mermaid
flowchart TD
    subgraph Internet["Internet / Ameaças Externas"]
        ATK([Atacante])
    end

    subgraph OCI["Oracle Cloud Infrastructure"]
        subgraph IAM_LAYER["Camada 1 — Identidade e Acesso (IAM)"]
            AUTH["Política de Autenticação\n(MFA obrigatório para admins)"]
            GROUPS["Grupos com Menor Privilégio\n(6 grupos × políticas por compartimento)"]
            PASSWD["Política de Senha\n(14 chars, complexidade, rotação 90 dias)"]
            BKGLS["Grupo Break-Glass\n(auditado, alerta a cada uso)"]
        end

        subgraph ZONE_LAYER["Camada 2 — Conformidade (Security Zones)"]
            SZ_PROD["Security Zone — Produção\n(nega buckets públicos,\nnega volumes não criptografados,\nnega instâncias sem NSG)"]
            SZ_DB["Security Zone — Banco de Dados\n(nega endpoints públicos,\nimpõe criptografia CMK)"]
        end

        subgraph NETWORK_LAYER["Camada 3 — Segmentação de Rede (VCN)"]
            SL["Security Lists\n(negar todo ingresso por padrão)"]
            NSG_LB["NSG: Load Balancer\n(somente 443/80)"]
            NSG_COMP["NSG: Compute\n(8080 via LB, 22 via Bastion)"]
            NSG_DB["NSG: Banco de Dados\n(1521 somente via Compute)"]
            BASTION["OCI Managed Bastion\n(SSH sem IP público)"]
        end

        subgraph DETECT_LAYER["Camada 4 — Detecção de Ameaças (Cloud Guard)"]
            ACT_DET["Detector de Atividade\n(chamadas de API suspeitas)"]
            CFG_DET["Detector de Configuração\n(buckets públicos, portas 22/3389 abertas)"]
            RESP["Receita de Resposta\n(auto: tornar bucket privado)"]
        end

        subgraph SECRETS_LAYER["Camada 5 — Gerenciamento de Segredos (Vault)"]
            MEK["Chaves de Criptografia Mestras\n(AES-256, modo SOFTWARE — gratuito)"]
            SECS["Segredos: senha do BD,\nSMTP, chaves de API"]
            ROT["rotate-secrets.py\n(rotação a cada 90 dias)"]
        end

        subgraph AUDIT_LAYER["Camada 6 — Auditoria e Alertas"]
            AUDIT["OCI Audit\n(todas as chamadas de API, 365 dias)"]
            LOGS["OCI Logging\n(flow logs VCN + Cloud Guard)"]
            ONS["OCI Notifications\n(alertas por e-mail — gratuito)"]
            MON["OCI Monitoring\n(alarme de pico de REJECT)"]
        end
    end

    subgraph CICD["CI/CD — GitHub Actions"]
        TF_CI["terraform.yml\n(validar → planejar → aplicar)"]
        COMP_CI["weekly-compliance.yml\n(verificações CIS Benchmark semanais)"]
    end

    ATK -->|"bloqueado pela SL\n(nega todo ingresso)"| NETWORK_LAYER
    ATK -->|"detectado pelo Cloud Guard"| DETECT_LAYER
    IAM_LAYER --> ZONE_LAYER
    ZONE_LAYER --> NETWORK_LAYER
    NETWORK_LAYER --> DETECT_LAYER
    DETECT_LAYER --> SECRETS_LAYER
    DETECT_LAYER -->|"remediação automática"| RESP
    RESP -->|"torna bucket privado"| DETECT_LAYER
    SECRETS_LAYER --> AUDIT_LAYER
    AUDIT_LAYER -->|"alertas"| ONS
    CICD -->|"implanta e audita"| OCI
```

---

## OCI vs AWS — Comparação de Serviços de Segurança

| Serviço OCI | Equivalente AWS | Observações |
|---|---|---|
| **Cloud Guard** | Security Hub + GuardDuty | O Cloud Guard combina gerenciamento de postura (Hub) e detecção de ameaças (GuardDuty) em um único serviço gratuito |
| **OCI Vault** | Secrets Manager + KMS | Até 20 chaves mestras e 150 segredos gratuitos; AWS cobra por chave/mês e por 10k chamadas de API |
| **Security Zones** | Service Control Policies (SCPs) | Security Zones atuam no nível do recurso (ex.: nega bucket público); SCPs restringem ações IAM |
| **OCI Bastion** | Systems Manager Session Manager | Ambos fornecem SSH sem IPs públicos; OCI Bastion é gratuito, SSM requer SSM Agent e configuração IAM |
| **OCI Audit** | CloudTrail | Ambos registram todas as chamadas de API; OCI Audit retém até 365 dias gratuitamente vs. 90 dias no free tier do CloudTrail |
| **VCN Flow Logs** | VPC Flow Logs | Funcionalidade equivalente; OCI integra nativamente com OCI Logging e Monitoring para alertas gratuitos |
| **OCI Notifications (ONS)** | SNS | Primeiro 1M de e-mails/mês gratuitos; SNS cobra após 1k publicações de e-mail/mês |
| **OCI Logging** | CloudWatch Logs | Gratuito para logs de serviço; Log Analytics (OCI) é equivalente ao CloudWatch Insights (AWS) |
| **IAM Authentication Policy** | AWS IAM Password Policy | Regras de complexidade, comprimento e rotação de senha — ambos gratuitos |
| **OCI Events** | EventBridge | Ambos roteiam eventos de nuvem para destinos; OCI Events é gratuito dentro do tenancy |

---

## Modelo de Ameaças

### O Que Cada Camada Protege

| Camada | Ameaça Mitigada | Cenário de Ataque Bloqueado |
|---|---|---|
| **IAM + MFA** | Roubo de credenciais, phishing | Senha roubada não pode ser usada sem o dispositivo TOTP; uso do break-glass é auditado e alertado |
| **Política de Senha (14 chars)** | Força bruta, credential stuffing | Política de 14 caracteres com complexidade torna ataques offline impraticáveis |
| **Grupos com Menor Privilégio** | Escalada de privilégio, movimento lateral | Time de rede não acessa o Vault; time de BD não lê credenciais SMTP |
| **Security Zones** | Configuração incorreta por usuários privilegiados | Mesmo um admin não consegue criar bucket público ou volume não criptografado na zona de produção |
| **VCN Deny-All SL** | Ataques originados na internet | Nenhuma regra de ingresso = nenhuma porta exposta; atacantes não alcançam compute ou BD diretamente |
| **NSGs por camada** | Movimento lateral leste-oeste | Compute não conecta ao BD em portas arbitrárias; LB não alcança BD de forma alguma |
| **OCI Bastion** | Exposição de SSH | Sem IP público nas instâncias; SSH somente via sessões de bastion com tempo limitado (registradas) |
| **Cloud Guard (Atividade)** | Ameaça interna, tomada de conta | Detecta padrões incomuns de API — exclusões em massa, mudanças de política em horários suspeitos |
| **Cloud Guard (Configuração)** | Drift, configuração incorreta | Varredura contínua detecta buckets públicos ou porta 22 aberta em minutos após a criação |
| **Cloud Guard Responder** | Persistência de configuração incorreta | Remedia automaticamente buckets públicos — tempo médio de remediação < 5 minutos |
| **OCI Vault + MEK** | Credenciais em texto claro, vazamento de segredos | Senhas de BD, chaves de API e credenciais SMTP nunca aparecem no código ou variáveis de ambiente |
| **Rotação de Segredos (90d)** | Exposição de credenciais de longa vida | Limita o impacto de uma credencial vazada a < 90 dias |
| **VCN Flow Logs + Alarme REJECT** | Port scanning, reconhecimento de DDoS | Alta taxa de REJECT dispara e-mail antes que o ataque escale |
| **OCI Audit (365d)** | Destruição de evidências, lacunas forenses | Log imutável e à prova de adulteração de todas as chamadas de API; satisfaz a maioria dos frameworks de conformidade |
| **CI de Conformidade Semanal** | Drift de configuração ao longo do tempo | Verificações CIS Benchmark semanais; findings CRÍTICOS reprovam o job e disparam e-mail |

---

## Cobertura do CIS OCI Benchmark

### Identidade e Gerenciamento de Acesso

| Controle CIS | Descrição | Implementação |
|---|---|---|
| 1.1 | Política de senha: tamanho mínimo | `oci_identity_authentication_policy` — 14 caracteres |
| 1.2 | Complexidade de senha | Maiúsculas, minúsculas, números e caracteres especiais obrigatórios |
| 1.3 | MFA para usuários admin | Condição na política IAM `request.user.mfaTotpVerified='true'` |
| 1.7 | MFA para todos os usuários com acesso ao console | Verificação 3 do `compliance-report.py` — alerta para usuários sem MFA |
| 1.12 | Rotação de chave de API ≤ 90 dias | `audit-api-keys.py` + gate semanal no CI |
| 1.14 | Políticas IAM com menor privilégio | 6 grupos × políticas com escopo por compartimento |
| 1.15 | Auditoria do grupo break-glass | Regra de evento para cada ação do grupo break-glass |

### Rede

| Controle CIS | Descrição | Implementação |
|---|---|---|
| 2.1 | Nenhuma Security List permite SSH de 0.0.0.0/0 | SL deny-all + detector Cloud Guard + verificação de conformidade |
| 2.2 | Nenhuma Security List permite RDP de 0.0.0.0/0 | Mesma regra de detector cobre a porta 3389 |
| 2.3 | Nenhuma Security List permite todo o tráfego | Security List com ingresso deny-all como padrão |
| 2.5 | VCN Flow Logs habilitados | `oci_logging_log` nas sub-redes de compute e LB |
| 2.6 | OCI Bastion para acesso SSH | `oci_bastion_bastion` — sem IPs públicos nas instâncias de compute |

### Object Storage

| Controle CIS | Descrição | Implementação |
|---|---|---|
| 3.1 | Sem buckets de Object Storage públicos | Detector Cloud Guard + política de Security Zone + verificação de conformidade |

### Compute e Block Storage

| Controle CIS | Descrição | Implementação |
|---|---|---|
| 4.1.2 | Criptografia em trânsito no boot volume | Verificação 4 do `compliance-report.py` |
| 4.1.3 | Criptografia no block volume | Política de Security Zone: nega block volumes não criptografados |

### Banco de Dados

| Controle CIS | Descrição | Implementação |
|---|---|---|
| 5.1 | ADB com endpoint privado (sem acesso público) | Política de Security Zone + sub-rede de BD é privada |

### Auditoria e Monitoramento

| Controle CIS | Descrição | Implementação |
|---|---|---|
| 6.1 | OCI Audit habilitado com retenção de 365 dias | `oci_audit_configuration` — retenção máxima gratuita |
| 6.2 | Alarmes de monitoramento para eventos de segurança | Alarme de break-glass, alarme de pico REJECT, alarme de exclusão de chave do Vault |
| 6.3 | Retenção de log ≥ 90 dias | Flow logs VCN 30 dias, logs Cloud Guard 90 dias |

---

## Custo — Always Free

| Serviço | Uso | Custo Mensal |
|---|---|---|
| OCI Cloud Guard | Habilitado no tenancy | **R$ 0,00** — sempre gratuito |
| OCI Security Zones | Aplicado aos compartimentos | **R$ 0,00** — sempre gratuito |
| OCI Vault | 1 vault, 3 chaves, 3 segredos | **R$ 0,00** — gratuito até 20 chaves / 150 segredos |
| OCI Audit | Log de todas as chamadas de API, 365 dias | **R$ 0,00** — sempre gratuito |
| OCI Logging | Logs de serviço (flow VCN, Cloud Guard) | **R$ 0,00** — gratuito |
| OCI Notifications | Alertas por e-mail | **R$ 0,00** — gratuito até 1M de e-mails/mês |
| OCI Events | 10+ regras de evento | **R$ 0,00** — sempre gratuito |
| OCI Monitoring | Alarmes (pico REJECT, etc.) | **R$ 0,00** — gratuito até 500 métricas |
| OCI Bastion | Serviço de bastion gerenciado | **R$ 0,00** — sempre gratuito |
| OCI Object Storage (estado TF) | < 20 GB | **R$ 0,00** — nível gratuito |
| GitHub Actions | Minutos de CI/CD | **R$ 0,00** — gratuito para repositórios públicos |
| **TOTAL** | | **US$ 0,00 / mês** |

> Custos só surgiriam com: OCI Vault no modo Virtual Private Vault (chaves HSM), Log Analytics além do limite gratuito de ingestão ou recursos de compute/BD fora do Always Free.

---

## Habilidades Demonstradas

### Hardening de IAM
- Isolamento por compartimentos com estrutura de 4 camadas (segurança / rede / compute / banco de dados)
- Princípio do menor privilégio: 6 grupos IAM com políticas com escopo — nenhum grupo acessa recursos de outro compartimento
- Imposição de MFA via condição em política IAM (`request.user.mfaTotpVerified='true'`)
- Padrão de admin break-glass com alerta automático de auditoria a cada uso
- Política de senha de 14 caracteres com requisitos de complexidade
- Dynamic Groups para instâncias de compute e functions — autenticação baseada em recurso, sem chaves estáticas

### Gerenciamento de Segredos
- Chaves de criptografia mestras gerenciadas pelo cliente (AES-256) no OCI Vault para segredos de BD, armazenamento e aplicação
- Segredos nunca armazenados em código, variáveis de ambiente ou estado Terraform (`sensitive = true`)
- Rotação automatizada a cada 90 dias via `rotate-secrets.py` — gera senhas criptograficamente seguras
- Alerta de destruição de chave do Vault via OCI Events + ONS
- Alerta de expiração de segredo 14 dias antes do prazo de rotação
- Política de Dynamic Group restringe instâncias de compute a ler somente seus segredos designados

### Detecção de Ameaças
- Cloud Guard com receitas de detectores de Atividade + Configuração em todo o tenancy
- Regras de detector personalizadas: SSH público (porta 22 de 0.0.0.0/0) e Object Storage público
- Resposta automática: buckets públicos tornados privados sem intervenção humana
- Findings do Cloud Guard exportados para OCI Logging para integração com SIEM
- Alertas de ação break-glass via OCI Events

### Remediação Automatizada
- Receita de Resposta do Cloud Guard: define buckets públicos como privados automaticamente (tempo médio < 5 min)
- `rotate-secrets.py`: rotação completa de segredos com atualização de configuração da aplicação
- `audit-api-keys.py`: sinaliza e opcionalmente desabilita chaves de API criticamente vencidas
- Gate de CI no GitHub Actions: execução semanal de conformidade falha em findings CRÍTICOS

### Conformidade como Código
- `compliance-report.py`: 5 verificações do CIS OCI Benchmark em um único script Python
- Relatório JSON + resumo legível por humanos enviado como artefato do GitHub Actions
- Notificação por e-mail via ONS em qualquer finding CRÍTICO
- Varredura de IaC: tfsec + Checkov no pipeline de CI detecta erros de configuração antes do apply
- Estado Terraform no OCI Object Storage (gratuito) — sem necessidade de backend de estado externo

### Defesa em Profundidade na Rede
- Security List com ingresso deny-all como padrão — baseline de rede com confiança zero
- NSGs por camada de serviço (LB / compute / BD) com regras explícitas de origem para destino
- Sem IPs públicos em instâncias de compute ou banco de dados
- OCI Managed Bastion para SSH — sessões com tempo limitado e log de auditoria automático
- VCN Flow Logs em todas as sub-redes com alarme de monitoramento de pico REJECT
- Service Gateway para tráfego de serviços OCI — nunca atravessa a internet

---

## Estrutura do Projeto

```
oci-security-hardening/
├── terraform/
│   ├── modules/
│   │   ├── iam/               # Compartimentos, grupos, políticas, política de senha
│   │   ├── cloud-guard/       # Receitas de detector, resposta, exportação de log
│   │   ├── security-zones/    # Security zones de produção + banco de dados
│   │   ├── vault/             # MEKs, segredos, regras de evento de rotação
│   │   ├── vcn/               # VCN, sub-redes, SLs, NSGs, flow logs, alarmes
│   │   └── bastion/           # Bastion gerenciado + regras de evento de auditoria
│   └── environments/
│       └── prod/              # Módulo raiz — conecta todos os módulos
│           ├── main.tf
│           ├── variables.tf
│           ├── outputs.tf
│           └── terraform.tfvars.example
├── scripts/
│   ├── compliance-report.py   # Verificações CIS OCI → JSON + e-mail
│   ├── rotate-secrets.py      # Rotação de segredos do Vault com atualização de config
│   ├── audit-api-keys.py      # Auditoria de idade de chaves de API com gate de CI
│   └── requirements.txt
├── .github/workflows/
│   ├── terraform.yml          # Validar → planejar → aplicar com tfsec + Checkov
│   └── weekly-compliance.yml  # Verificações CIS semanais + auditoria de chaves de API
├── .gitignore
└── README.md
```

---

## Início Rápido

### Pré-requisitos
- Conta OCI (Always Free — não é necessário cartão de crédito além do cadastro)
- OCI CLI configurado: `oci setup config`
- Terraform >= 1.5: `brew install terraform` / [download](https://developer.hashicorp.com/terraform/install)
- Python 3.12+: `pip install oci`

### 1. Configurar credenciais OCI

```bash
oci setup config
# Siga as instruções — cria ~/.oci/config e gera o par de chaves de API
# Faça upload da chave pública no OCI Console → Perfil → Chaves de API
```

### 2. Clonar e configurar

```bash
git clone https://github.com/leonardodebs/OCI-Security-Compliance-Automation.git
cd oci-security-hardening/terraform/environments/prod
cp terraform.tfvars.example terraform.tfvars
# Edite terraform.tfvars — preencha tenancy_ocid, user_ocid, fingerprint, alert_email
```

### 3. Criar o bucket de estado do TF (uma vez)

```bash
oci os bucket create \
  --compartment-id <tenancy-ocid> \
  --name oci-sec-tfstate \
  --versioning Enabled
```

### 4. Implantar

```bash
terraform init
terraform plan    # Revise — nenhuma alteração é feita
terraform apply   # Cria toda a infraestrutura de segurança
```

### 5. Executar o relatório de conformidade localmente

```bash
cd ../../..
pip install -r scripts/requirements.txt
OCI_TENANCY_OCID=$(terraform -chdir=terraform/environments/prod output -raw tenancy_ocid) \
  python scripts/compliance-report.py
```

### 6. Configurar secrets do GitHub Actions

| Secret | Descrição |
|---|---|
| `OCI_TENANCY_OCID` | OCID do seu tenancy |
| `OCI_USER_OCID` | OCID do usuário de serviço de CI/CD |
| `OCI_FINGERPRINT` | Fingerprint da chave de API |
| `OCI_PRIVATE_KEY` | Conteúdo da chave privada PEM |
| `OCI_REGION` | Ex.: `us-ashburn-1` |
| `OCI_ACCESS_KEY_ID` | Chave de acesso S3-compat para bucket de estado TF |
| `OCI_SECRET_ACCESS_KEY` | Chave secreta S3-compat para bucket de estado TF |
| `OCI_NOTIFICATION_TOPIC_ID` | OCID do tópico ONS (saída do Terraform) |
| `ALERT_EMAIL` | E-mail para alertas de segurança |
| `INITIAL_DB_PASSWORD` | Senha inicial do BD (rotacionada na primeira execução) |
| `SMTP_USERNAME` | Usuário SMTP do OCI Email Delivery |
| `SMTP_PASSWORD` | Senha SMTP do OCI Email Delivery |
| `APPLICATION_API_KEY` | Chave de API de terceiros para armazenar no Vault |

---

## Políticas de Security Zone — Justificativas

| Política | Controle CIS | Justificativa |
|---|---|---|
| Negar Object Storage público | CIS 3.1 | Buckets públicos são o principal vetor de exposição de dados na OCI; imposto no nível da plataforma, sem possibilidade de substituição por admin |
| Negar boot volumes não criptografados | CIS 4.1.2 | Boot volumes podem conter binários e configurações da aplicação; criptografia em trânsito protege contra interceptação no nível do hypervisor |
| Negar block volumes não criptografados | CIS 4.1.3 | Volumes de banco de dados com dados em repouso não criptografados violam a maioria dos frameworks de conformidade (SOC 2, ISO 27001, PCI DSS) |
| Negar instâncias sem NSG | CIS 2.3 | Security Lists são controles amplos por VCN; a imposição de NSG garante que a micro-segmentação por instância seja sempre aplicada |
| Negar VCN sem flow logs | CIS 2.5 | Flow logs são o único registro forense de tráfego de rede; a ausência cria uma lacuna de evidências |
| Negar ADB com acesso público | CIS 5.1 | Bancos de dados autônomos nunca devem ser acessíveis diretamente pela internet; endpoint privado é o único padrão de acesso aceitável |

---

## Tópicos

`oracle-cloud` `oci` `security` `cloud-guard` `vault` `terraform` `compliance` `devsecops` `iam` `bastion` `security-zones` `cis-benchmark` `always-free`
