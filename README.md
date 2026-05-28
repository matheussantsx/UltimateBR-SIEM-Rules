# UltimateBR-SIEM-Rules

> Repositório curado de regras **Sigma** extraídas de ambientes reais de operação de SOC no Brasil — testadas em produção, mapeadas para MITRE ATT&CK e prontas para conversão em queries nativas dos principais SIEMs.

[![Casos de uso](https://img.shields.io/badge/casos%20de%20uso-356-blueviolet)](rules/)
[![Sigma](https://img.shields.io/badge/format-Sigma-blue)](https://github.com/SigmaHQ/sigma)
[![MITRE ATT&CK](https://img.shields.io/badge/mapped%20to-MITRE%20ATT%26CK-red)](https://attack.mitre.org/)
[![Region](https://img.shields.io/badge/region-Brasil-yellow)](#)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen)](CONTRIBUTING.md)

**Total atual: 356 casos de uso** distribuídos em 20 providers/produtos diferentes.
Queries KQL standalone (com cabeçalho de comentários) ficam no repositório companheiro [**KQLqueries**](https://github.com/matheussantsx/KQLqueries).

---

## Sobre o projeto

O **UltimateBR-SIEM-Rules** nasceu da necessidade de centralizar detecções que *de fato funcionam* em SOCs brasileiros em produção. A maior parte dos repositórios públicos de Sigma traz regras genéricas, muitas vezes nunca validadas contra telemetria real — geram ruído, falsos positivos em série ou simplesmente não disparam.

Aqui o foco é diferente:

- **Regras testadas em ambiente produtivo BR**, com taxa de FP conhecida e contexto de triagem documentado.
- **Cobertura por caso de uso real** observado em operações de SOC no Brasil (MSSP e in-house).
- **Mapeamento MITRE ATT&CK** consistente em todas as regras.
- **Notas de tuning** para reduzir ruído conforme o perfil do ambiente (corporativo, governo, financeiro, indústria, etc.).
- **Documentação em português-BR**, pensada para analistas que operam o dia a dia em times brasileiros.

---

## Estrutura do repositório

```
UltimateBR-SIEM-Rules/
├── rules/                                          # 356 regras Sigma (.yml)
│   ├── edr/microsoft-defender/                     # 85 regras (Defender for Endpoint)
│   ├── cloud/azure-ad/                             # 58 regras (Entra ID / SigninLogs)
│   ├── cloud/azure/                                # 47 regras (Azure Activity)
│   ├── cloud/microsoft-365/                        # 36 regras (Office Activity)
│   ├── identity/active-directory/                  # 30 regras (SecurityEvent / Sysmon)
│   ├── web-application-firewall/aws-waf/           # 14 regras
│   ├── xdr/microsoft-defender-xdr/                 # 12 regras
│   ├── identity/defender-for-identity/             # 10 regras (MDI)
│   ├── web-application-firewall/imperva/           # 10 regras
│   ├── analytics/correlation-custom/               # 9 regras (correlação)
│   ├── identity/azure-ad-identity-protection/      # 9 regras (Entra IdP)
│   ├── cloud/orca-security/                        # 8 regras
│   ├── cloud/defender-for-cloud-apps/              # 7 regras (MCAS)
│   ├── email-security/defender-for-office-365/     # 6 regras
│   ├── monitoring/heartbeat/                       # 5 regras (saúde de coleta)
│   ├── analytics/sentinel-ueba/                    # 3 regras
│   ├── database/azure-sql/                         # 2 regras
│   ├── email-security/microsoft-exchange/          # 2 regras
│   ├── network/syslog-generic/                     # 2 regras
│   └── misc/uncategorized/                         # 1 regra
├── tools/
│   └── process_sentinel.py                         # Processador: Sentinel export → Sigma + KQL
└── README.md
```

Cada regra é um arquivo `<slug>.yml` Sigma com metadados (título PT-BR, descrição, tags MITRE, severidade, logsource) e a query KQL embedada no campo customizado `kql:` — pronta para uso direto no Microsoft Sentinel.

As versões `.kql` standalone (com cabeçalho de comentários separado) estão em [**KQLqueries**](https://github.com/matheussantsx/KQLqueries).

Veja [`rules/README.md`](rules/README.md) para a tabela completa de providers e o detalhamento da anonimização aplicada.

---

## SIEMs suportados (via conversão Sigma)

As regras estão no formato Sigma neutro e podem ser convertidas para:

| SIEM / Backend            | Status      | Comando                              |
|---------------------------|-------------|--------------------------------------|
| Microsoft Sentinel (KQL)  | Suportado   | `sigma convert -t kusto ...`         |
| Splunk (SPL)              | Suportado   | `sigma convert -t splunk ...`        |
| Elastic (ES\|QL / Lucene) | Suportado   | `sigma convert -t esql ...`          |
| QRadar (AQL)              | Suportado   | `sigma convert -t qradar ...`        |
| Chronicle (UDM)           | Suportado   | `sigma convert -t chronicle ...`     |
| CrowdStrike (LogScale)    | Suportado   | `sigma convert -t crowdstrike ...`   |
| Wazuh                     | Parcial     | conversão manual via template        |

---

## Como usar

### 1. Pré-requisitos

```bash
pip install sigma-cli
sigma plugin install kusto splunk elasticsearch qradar chronicle
```

### 2. Converter uma regra

```bash
# KQL para Microsoft Sentinel
sigma convert -t kusto rules/windows/process_creation/proc_creation_win_lolbas_certutil_download.yml

# SPL para Splunk
sigma convert -t splunk rules/identity/aad/aad_brute_force_password_spray.yml
```

### 3. Conversão em lote (PowerShell)

```powershell
.\tools\convert.ps1 -Source rules\windows -Target kusto -Output build\sentinel
```

---

## Critérios de aceite de uma regra

Toda regra adicionada ao repositório passa por um checklist:

- [x] **Validada em produção** — disparou em pelo menos um cenário real ou red team exercise em ambiente BR.
- [x] **Taxa de FP documentada** — campo `falsepositives` preenchido com cenários conhecidos.
- [x] **Mapeada para MITRE ATT&CK** — `tags` com `attack.tXXXX` e técnica/subtécnica corretas.
- [x] **Nível de severidade calibrado** — `low` / `medium` / `high` / `critical` justificado.
- [x] **Notas de triagem** — comentário `# Triagem:` explicando o que o analista deve verificar.
- [x] **Sem PII de cliente** — nenhum hostname, IP interno, usuário ou domínio de cliente real.

Veja [`docs/methodology.md`](docs/methodology.md) para o processo completo.

---

## Exemplo de regra

```yaml
title: Download Suspeito via Certutil para Domínio Externo
id: e1c2d4a8-7b3f-4c1d-9a2e-1f5b8d3c0e7a
status: stable
description: |
  Detecta uso de certutil.exe como downloader (LOLBAS) — técnica frequente
  em estágios iniciais de comprometimento, especialmente em campanhas de
  commodity malware e living-off-the-land observadas em ambientes BR.
references:
  - https://lolbas-project.github.io/lolbas/Binaries/Certutil/
author: Matheus Santos
date: 2026/05/27
tags:
  - attack.command_and_control
  - attack.t1105
  - attack.defense_evasion
  - attack.t1218
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\certutil.exe'
    CommandLine|contains:
      - '-urlcache'
      - '-split'
      - '-f'
  filter_internal:
    CommandLine|contains:
      - 'http://wsus.'
      - 'https://internal-pki.'
  condition: selection and not filter_internal
falsepositives:
  - Scripts legítimos de administração que baixam CRLs internas
  - Ferramentas de inventário corporativo
level: high
# Triagem:
#   1. Verificar reputação da URL no CommandLine (VT, URLhaus)
#   2. Confirmar usuário e contexto de execução (interativo? scheduled task?)
#   3. Coletar hash do binário baixado (se ainda em disco) e analisar
```

---

## Contribuindo

Contribuições são extremamente bem-vindas — especialmente de analistas de SOC brasileiros com regras validadas em ambiente real.

1. Faça fork do repositório
2. Crie uma branch (`git checkout -b feat/nova-regra-xxx`)
3. Adicione a regra seguindo a estrutura de pastas e o template (`docs/template.yml`)
4. Valide com `sigma check rules/...`
5. Abra um Pull Request descrevendo:
   - Caso de uso real que motivou a regra
   - Telemetria necessária (Sysmon config, audit policy, etc.)
   - Taxa de FP observada e cenários de tuning

Leia [`CONTRIBUTING.md`](CONTRIBUTING.md) antes de submeter.

---

## Roadmap

- [ ] Pipeline CI para validação automática (`sigma check` + `sigma convert`)
- [ ] Cobertura mínima do Top 20 técnicas ATT&CK mais observadas em IR no BR
- [ ] Templates de Analytic Rules prontas para Microsoft Sentinel (ARM)
- [ ] Saved Searches empacotadas para Splunk (`.tar.gz`)
- [ ] Dashboard de cobertura ATT&CK Navigator gerado automaticamente
- [ ] Regras específicas para ambientes OT/ICS (Modbus, S7, DNP3)
- [ ] Casos de uso adaptados a regulações BR (LGPD, BACEN, ANPD)

---

## Aviso legal

Este repositório contém **detecções defensivas**. Nenhuma regra, payload, IOC ou amostra aqui presente foi extraída de incidente de cliente identificável. Todas as referências a hosts, usuários e domínios são fictícias ou públicas (LOLBAS, MITRE, samples open-source).

Use por sua conta e risco — toda regra deve ser tunada para o contexto do seu ambiente antes de ir para produção.

---

## Licença

[MIT](LICENSE) — uso livre, inclusive comercial. Atribuição apreciada.

---

## Autor

**Matheus Santos** — Analista de SOC / Threat Detection Engineer
[GitHub](https://github.com/matheussantsx) · [LinkedIn](https://www.linkedin.com/in/matheussantsx)

> Se uma regra deste repositório te salvou de um incidente, abra uma issue contando — feedback de campo é o que mantém o projeto vivo.
