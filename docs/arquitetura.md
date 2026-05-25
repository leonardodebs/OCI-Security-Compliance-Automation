# Documentação de Arquitetura — OCI Security Hardening

## Sumário

- [Visão Geral](#visão-geral)
- [Princípios de Design](#princípios-de-design)
- [Estrutura de Compartimentos](#estrutura-de-compartimentos)
- [Camada 1 — Identidade e Acesso (IAM)](#camada-1--identidade-e-acesso-iam)
- [Camada 2 — Conformidade (Security Zones)](#camada-2--conformidade-security-zones)
- [Camada 3 — Segmentação de Rede (VCN)](#camada-3--segmentação-de-rede-vcn)
- [Camada 4 — Detecção de Ameaças (Cloud Guard)](#camada-4--detecção-de-ameaças-cloud-guard)
- [Camada 5 — Gerenciamento de Segredos (Vault)](#camada-5--gerenciamento-de-segredos-vault)
- [Camada 6 — Auditoria e Alertas](#camada-6--auditoria-e-alertas)
- [Pipeline CI/CD](#pipeline-cicd)
- [Fluxos de Dados Sensíveis](#fluxos-de-dados-sensíveis)
- [Decisões de Design (ADRs)](#decisões-de-design-adrs)
- [Limites do Tier Always Free](#limites-do-tier-always-free)

---

## Visão Geral

O projeto implementa **defesa em profundidade** na Oracle Cloud Infrastructure usando exclusivamente recursos do tier Always Free. A segurança é tratada como código: toda configuração é declarativa (Terraform), versionada (Git) e auditada (CI/CD).

![Diagrama de Arquitetura da Segurança OCI](arquitetura.png)

```
Atacante
   │
   ├─▶ Camada 3: VCN Security List deny-all bloqueia todo ingresso
   │
   ├─▶ Camada 4: Cloud Guard detecta padrões suspeitos de API
   │
   └─▶ (Se passar) Camada 1: IAM exige MFA + menor privilégio
                   Camada 2: Security Zones negam configurações incorretas
                   Camada 5: Vault protege credenciais
                   Camada 6: Audit registra tudo por 365 dias
```

**Repositório de estado Terraform:** OCI Object Storage (bucket `oci-sec-tfstate`, versionamento habilitado).

---

## Princípios de Design

| Princípio | Implementação |
|---|---|
| **Menor privilégio** | 6 grupos IAM com escopo estrito por compartimento; nenhum grupo acessa recursos de outro |
| **Confiança zero na rede** | Security List com deny-all como padrão; acesso explícito apenas via NSG por camada de serviço |
| **Imutabilidade de credenciais** | Segredos nunca em código, variáveis de ambiente ou estado Terraform (`sensitive = true`); somente via OCI Vault |
| **Detecção contínua** | Cloud Guard escaneia configuração e atividade em tempo real; relatório CIS semanal via CI |
| **Remediação automática** | Cloud Guard Responder torna buckets públicos privados sem intervenção humana (< 5 min) |
| **Rastreabilidade total** | Toda chamada de API registrada no OCI Audit por 365 dias; flow logs VCN em todas as sub-redes |

---

## Estrutura de Compartimentos

```
Tenancy (root)
├── {prefix}-seguranca      → Cloud Guard, Vault, OCI Audit, ONS
├── {prefix}-rede           → VCN, sub-redes, Security Lists, NSGs, Bastion
├── {prefix}-compute        → Instâncias, pools de instâncias, boot volumes
└── {prefix}-banco-dados    → Autonomous DB, MySQL, Block Volumes de BD
```

**Isolamento:** cada compartimento tem sua própria política IAM. Um engenheiro de rede (`ops-rede`) não pode ler segredos do compartimento `seguranca`; um DBA (`ops-banco`) não pode visualizar credenciais SMTP. O isolamento é imposto pela plataforma OCI, não por convenção de equipe.

---

## Camada 1 — Identidade e Acesso (IAM)

### Grupos e Políticas

| Grupo | Escopo | Restrição MFA |
|---|---|---|
| `{prefix}-admins` | `manage all-resources in tenancy` | **Obrigatório** — `request.user.mfaTotpVerified='true'` |
| `{prefix}-break-glass` | `manage all-resources in tenancy` | Não exigido (emergência) — cada uso dispara alerta |
| `{prefix}-ops-seguranca` | `read all` + `manage cloud-guard-family`, `vaults`, `keys`, `secret-family`, `ons-family` | Via política de admin |
| `{prefix}-ops-rede` | `manage virtual-network-family` e `bastion-family` somente em `compartimento-rede` | Via política de admin |
| `{prefix}-ops-compute` | `manage instance-family` e `volume-family` somente em `compartimento-compute` | Via política de admin |
| `{prefix}-ops-banco` | `manage autonomous-database-family`, `mysql-family`, `volume-family` somente em `compartimento-banco` | Via política de admin |
| `{prefix}-somente-leitura` | `read all-resources in tenancy` + `inspect secret-family` (sem leitura de conteúdo) | Via política de admin |

### Dynamic Groups

| Dynamic Group | Regra de Matching | Permissão Concedida |
|---|---|---|
| `{prefix}-instancias-compute` | `ALL {instance.compartment.id = '<compute-compartment-id>'}` | Ler `secret-bundle` no compartimento de segurança (exceto `smtp-credentials`) |
| `{prefix}-functions` | `ALL {resource.type = 'fnfunc', resource.compartment.id = '<security-compartment-id>'}` | `manage buckets`, `manage security-lists`, `read cloud-guard-family`, `use ons-topics` |

### Política de Senha

```
Comprimento mínimo:    14 caracteres
Maiúsculas:            Obrigatório
Minúsculas:            Obrigatório
Números:               Obrigatório
Caracteres especiais:  Obrigatório
Rotação:               90 dias (imposta via finding ALTO do Cloud Guard)
```

### Network Policy (Restrição de Rede para Console)

A `oci_identity_authentication_policy` aceita `network_source_ids` para restringir acesso ao console a origens de rede específicas. Quando configurado, logins fora das faixas de IP autorizadas são bloqueados antes da autenticação.

---

## Camada 2 — Conformidade (Security Zones)

Security Zones são **políticas de plataforma** que nenhum administrador pode sobrescrever. Operam no nível do resource manager da OCI, anteriores ao IAM.

### Security Zone de Produção (compartimento `compute`)

| Política | Ação | Controle CIS |
|---|---|---|
| `deny public-bucket-access` | Nega criação de bucket com acesso público | CIS 3.1 |
| `deny boot-volume-without-transit-encryption` | Nega boot volumes sem criptografia em trânsito | CIS 4.1.2 |
| `deny block-volume-without-cmk` | Nega block volumes sem CMK (Customer-Managed Key) | CIS 4.1.3 |
| `deny compute-without-nsg` | Nega instâncias sem pelo menos um NSG associado | CIS 2.3 |
| `deny vcn-without-flow-logs` | Nega VCNs sem flow logs habilitados | CIS 2.5 |

### Security Zone de Banco de Dados (compartimento `banco-dados`)

| Política | Ação | Controle CIS |
|---|---|---|
| `deny public-database-endpoint` | Nega Autonomous DB com endpoint público | CIS 5.1 |
| `deny block-volume-without-cmk` | Nega block volumes sem CMK | CIS 4.1.3 |

**Diferença de Security Zones vs IAM:** Políticas IAM restringem *quem* pode fazer *o quê*. Security Zones restringem *o que pode existir*, independente de quem criou. Um admin com `manage all-resources` ainda não consegue criar um bucket público em uma Security Zone.

---

## Camada 3 — Segmentação de Rede (VCN)

### Topologia

```
VCN (CIDR: var.vcn_cidr, ex.: 10.0.0.0/16)
├── Sub-rede Pública: Load Balancer (10.0.0.0/24)
│   ├── NSG-LB: ingresso 443/TCP e 80/TCP de 0.0.0.0/0
│   └── NSG-LB: egresso para NSG-Compute na porta 8080
│
├── Sub-rede Privada: Compute (10.0.1.0/24)
│   ├── NSG-Compute: ingresso 8080/TCP somente de NSG-LB
│   ├── NSG-Compute: ingresso 22/TCP somente de NSG-Bastion
│   └── NSG-Compute: egresso para NSG-BD na porta 1521
│
├── Sub-rede Privada: Banco de Dados (10.0.2.0/24)
│   ├── NSG-BD: ingresso 1521/TCP somente de NSG-Compute
│   └── NSG-BD: sem egresso para internet
│
└── Sub-rede Privada: Bastion (10.0.3.0/24)
    ├── NSG-Bastion: ingresso somente de CIDRs autorizados (var.bastion_allowed_cidrs)
    └── NSG-Bastion: egresso 22/TCP somente para NSG-Compute
```

### Security List (Baseline Deny-All)

A Security List padrão da VCN possui **zero regras de ingresso**. Toda liberação de tráfego é feita via NSG nos recursos específicos — Security Lists nunca são ampliadas.

### Flow Logs e Alarme de REJECT

- Flow logs habilitados em todas as sub-redes via `oci_logging_log`
- Alarme no OCI Monitoring detecta pico de conexões REJECTED (limiar: `var.reject_spike_threshold`)
- Alarme dispara notificação via ONS (e-mail) antes de o ataque escalar

### Service Gateway

Tráfego para serviços OCI (Object Storage, Vault, etc.) passa pelo **Service Gateway** — nunca atravessa a internet pública, mesmo partindo de sub-redes privadas.

---

## Camada 4 — Detecção de Ameaças (Cloud Guard)

### Receitas de Detector

| Tipo | Detector | O que detecta |
|---|---|---|
| Configuração | `OCI Configuration Detector Recipe` | Buckets públicos, Security Lists com porta 22/3389 abertas, volumes não criptografados |
| Atividade | `OCI Activity Detector Recipe` | Chamadas de API suspeitas: exclusões em massa, mudanças de política fora do horário comercial, acesso ao break-glass |

### Receita de Resposta (Remediação Automática)

| Trigger | Ação Automática | Tempo Médio |
|---|---|---|
| Finding: bucket público | Definir `public_access_type = NoPublicAccess` | < 5 minutos |

### Exportação de Findings

Findings do Cloud Guard são exportados para **OCI Logging** via log group dedicado, permitindo integração com SIEM externo (ex.: Splunk, Elastic) via API de logs.

---

## Camada 5 — Gerenciamento de Segredos (Vault)

### Recursos

```
OCI Vault (tipo: DEFAULT — SOFTWARE, gratuito)
├── Master Encryption Key (MEK): AES-256
│   └── Usada para criptografar os segredos abaixo
├── Segredo: db-password         (senha do Autonomous DB)
├── Segredo: smtp-credentials    (usuário/senha do OCI Email Delivery)
└── Segredo: application-api-key (chave de API de terceiros)
```

**Limites do tier gratuito:** até 20 chaves mestras e 150 segredos por vault.

### Rotação de Segredos (`rotate-secrets.py`)

```
1. Autentica via Instance Principal (em compute) ou API Key (local)
2. Localiza o segredo pelo nome no vault
3. Gera nova senha com secrets.choice() — criptograficamente seguro
4. Cria nova versão do segredo com stage=CURRENT
5. (Opcional) Atualiza app-config.json no Object Storage
```

**Política de geração:**
- 24 caracteres
- Alfabeto: `[a-zA-Z0-9!@#$%^&*]` excluindo caracteres ambíguos (`O`, `I`, `l`, `0`, `1`)
- Validação de requisitos: maiúscula + minúscula + dígito + especial

### Alerta de Destruição de Chave

Uma regra de OCI Events monitora `com.oraclecloud.vault.key.delete` e publica no tópico ONS — e-mail imediato se qualquer chave MEK for deletada.

---

## Camada 6 — Auditoria e Alertas

### OCI Audit

- Retenção: **365 dias** (máximo do tier gratuito)
- Cobertura: **toda chamada de API** no tenancy, incluindo ações do Terraform e scripts Python
- Imutabilidade: logs não podem ser alterados ou deletados por nenhum usuário IAM

### OCI Logging

| Log Group | Origem | Retenção |
|---|---|---|
| Flow logs VCN | Todas as sub-redes | 30 dias |
| Cloud Guard findings | Cloud Guard | 90 dias |

### ONS (Notificações por E-mail)

| Evento | Trigger | Severidade |
|---|---|---|
| Finding CRÍTICO no relatório CIS | `compliance-report.py` via CI semanal | Crítico |
| Uso do grupo break-glass | Regra OCI Events | Crítico |
| Pico de REJECT na VCN | Alarme OCI Monitoring | Alto |
| Destruição de chave do Vault | Regra OCI Events | Crítico |
| Expiração de segredo (14 dias antes) | Regra OCI Events | Médio |

---

## Pipeline CI/CD

### `terraform.yml` — Implantação de Infraestrutura

```
Push/PR em terraform/**
        │
        ▼
   [validar]
   ├── terraform fmt -check
   ├── terraform init -backend=false (sem credenciais reais)
   ├── terraform validate
   ├── tfsec (varredura SAST — soft_fail)
   └── Checkov (varredura SAST — soft_fail)
        │
        ├── (PR) ──▶ [planejar]
        │           ├── terraform init (com backend real)
        │           ├── terraform plan -out=tfplan
        │           ├── Publicar plan como comentário no PR
        │           └── Salvar tfplan como artefato
        │
        └── (push em main) ──▶ [aplicar]
                            ├── terraform init
                            └── terraform apply -auto-approve
                                (environment: production — requer aprovação no GitHub)
```

### `weekly-compliance.yml` — Conformidade Semanal

```
Toda segunda às 08:00 UTC
        │
        ▼
   [relatorio-conformidade]
   ├── compliance-report.py → compliance-report.json
   ├── audit-api-keys.py → api-key-audit.json
   ├── Salvar artefatos (retenção 90 dias)
   └── Se findings CRÍTICOS → exit 1 (job falha + alerta visível no GitHub)
        │
        ▼
   [auditoria-rotacao-chaves]
   └── audit-api-keys.py --max-age 90
```

---

## Fluxos de Dados Sensíveis

### Credenciais no CI/CD

```
GitHub Secrets ──▶ env vars TF_VAR_* ──▶ Terraform (na memória)
                                               │
                                               ▼
                                   OCI Vault (persistido, criptografado)
                                   terraform.tfstate (sensitive=true, no OCI Object Storage)
```

Credenciais **nunca aparecem** em:
- Logs do GitHub Actions (mascaradas automaticamente como secrets)
- Saída do `terraform plan` (campos marcados como `sensitive`)
- Estado Terraform em texto claro (campos `sensitive = true`)

### Acesso a Segredos em Runtime

```
Instância de Compute
   │
   ├── Autentica via Instance Principal (sem chave estática)
   │
   ▼
OCI Vault API
   │
   ├── Política: lê somente secret-bundle no compartimento de segurança
   ├── Restrição: NÃO pode ler smtp-credentials (filtro por nome)
   │
   ▼
Segredo retornado (Base64) ──▶ decodificado em memória ──▶ nunca escrito em disco
```

---

## Decisões de Design (ADRs)

### ADR-01: Backend S3-compatível para estado Terraform

**Decisão:** usar OCI Object Storage com API S3-compatível como backend Terraform.  
**Alternativas consideradas:** Terraform Cloud (pago além do limite), bucket S3 AWS (custo e dependência externa).  
**Motivo:** gratuito no tier OCI, versionamento nativo do bucket protege contra corrupção de estado, sem dependência externa.

### ADR-02: Vault tipo SOFTWARE (não HSM)

**Decisão:** usar vault do tipo DEFAULT (chaves em software).  
**Alternativas consideradas:** Virtual Private Vault com HSM.  
**Motivo:** HSM custa ~US$1.200/mês — fora do Always Free. O modo SOFTWARE ainda usa AES-256 gerenciado pelo OCI Key Management Service, adequado para a maioria dos cenários não-PCI.

### ADR-03: Security Zones em vez de apenas políticas IAM

**Decisão:** aplicar Security Zones nos compartimentos de produção e banco de dados.  
**Motivo:** Security Zones operam no nível do resource manager, anterior ao IAM. Mesmo um admin com `manage all-resources` não consegue violar as políticas da zona — elimina a classe de ataques de escalada de privilégio que criam recursos inseguros.

### ADR-04: Instance Principal para autenticação de scripts

**Decisão:** scripts Python usam Instance Principal como autenticação primária.  
**Motivo:** elimina chaves de API estáticas em instâncias de compute. A identidade é derivada do OCID da instância, auditada pelo OCI Audit, e revogável sem rotação de chaves.

---

## Limites do Tier Always Free

| Recurso | Limite Gratuito | Uso no Projeto |
|---|---|---|
| OCI Vault — chaves mestras | 20 chaves | 1 chave (MEK AES-256) |
| OCI Vault — segredos | 150 segredos | 3 segredos |
| OCI Audit — retenção | 365 dias | 365 dias (máximo) |
| OCI Notifications — e-mails | 1.000.000/mês | < 100/mês estimado |
| OCI Monitoring — métricas | 500 métricas | ~10 métricas |
| Object Storage — estado TF | 20 GB | < 1 MB |
| GitHub Actions — CI/CD | Ilimitado (repo público) | ~30 min/semana |

**Custos só surgiriam com:** Virtual Private Vault (HSM), Log Analytics além do limite de ingestão, ou instâncias de compute/banco fora do Always Free tier.
