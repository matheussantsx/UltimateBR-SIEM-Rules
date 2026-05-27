# Catalogo de Regras

100 regras anonimizadas extraidas de um workspace Microsoft Sentinel em producao,
organizadas por provider. Cada regra esta disponivel em **dois formatos**:

- **`<slug>.yml`** — regra Sigma com metadados (titulo, descricao, MITRE ATT&CK, severidade, logsource e a query KQL embedada em campo `kql`).
- **`<slug>.kql`** — query KQL pronta para o Microsoft Sentinel com cabecalho de comentarios contendo titulo, descricao, severidade, TTPs, recorrencia sugerida e janela de lookup.

## Distribuicao por provider

| Provider | Pasta | Qtd |
|---|---|---|
| Microsoft Azure (Activity / Sign-ins) | `cloud/azure/` | 7 |
| CrowdStrike Falcon EDR | `edr/crowdstrike/` | 3 |
| Cisco Email Security Appliance | `email-security/cisco-esa/` | 3 |
| Cisco ASA / FTD | `firewall/cisco-asa/` | 6 |
| Fortinet FortiGate | `firewall/fortinet/` | 2 |
| Palo Alto PAN-OS | `firewall/palo-alto/` | 20 |
| Active Directory / Windows Security | `identity/active-directory/` | 46 |
| Sentinel Heartbeat (monitoramento de coleta) | `monitoring/heartbeat/` | 6 |
| Cisco IOS Router | `network/cisco-router/` | 1 |
| Citrix NetScaler / Gateway | `network/citrix-gateway/` | 3 |
| Forcepoint Cloud Security Gateway | `web-gateway/forcepoint/` | 3 |
| **TOTAL** | | **100** |

## Anonimizacao aplicada

Todas as regras passaram por processo automatizado de remocao de dados sensiveis. Os seguintes elementos foram substituidos por placeholders genericos:

| Dado original | Placeholder |
|---|---|
| URLs internas (SharePoint, playbooks) | Linha removida |
| IDs de subscription Azure | `<SUBSCRIPTION_ID>` |
| Resource groups e workspaces | `<RESOURCE_GROUP>`, `<LOG_ANALYTICS_WORKSPACE>` |
| Dominios de cliente (`.fesp.corp`, `.coop.br`) | `<DOMINIO_INTERNO>` |
| Hostnames internos (`UNI*`, `esa*`) | `<HOSTNAME_INTERNO>`, `<HOSTNAME_ESA>` |
| E-mails de usuarios | `<USUARIO@DOMINIO>` |
| Watchlists com nomes proprietarios | `<WATCHLIST_NOME_CUSTOMIZAR>` |
| Departamentos / unidades de negocio | `<DEPARTAMENTO>` |
| URLs de aplicacoes especificas | `<URL_APLICACAO_EXTERNA>` |
| Nomes de cliente (Logicalis, FESP, COPEL, SEFAZ etc.) | `<CLIENTE>` ou `<TOKEN_CLIENTE>` |
| Comentarios com referencias internas | `// <comentario removido na anonimizacao>` |

**Antes de usar em producao**, abra a regra e revise todos os placeholders `<...>`, ajustando-os ao contexto do seu ambiente (watchlists, IPs confiaveis, usuarios excecao, etc.).

## Convencao de nomenclatura

Os arquivos seguem **kebab-case** baseado no titulo descritivo em PT-BR. Quando duas regras geram o mesmo slug (mesma tatica + mesmo refinement), e adicionado um sufixo numerico (`-2`, `-3`, ...).

Cada `title` na regra Sigma esta prefixado pelo provider entre colchetes, por exemplo:

- `[Palo Alto] Possivel Exfiltracao por Protocolo Alternativo - LDAP`
- `[AD / Windows] Persistencia em Auto-Start - PowerShell`
- `[Azure] Modificacao de Recurso de Computacao em Cloud - Cryptomining`

## Metadados em cada regra

Todo arquivo `.yml` traz:

- `title` — titulo descritivo em PT-BR
- `id` — UUID estavel (preservado do Sentinel original)
- `description` — descricao traduzida e anonimizada
- `tags` — MITRE ATT&CK (taticas + tecnicas)
- `logsource` — abstracao Sigma (product / service)
- `level` — severidade (`informational`, `low`, `medium`, `high`, `critical`)
- `kql` — query KQL completa anonimizada
- **Recorrencia sugerida** (`queryFrequency`) e **janela de dados** (`queryPeriod`) nos comentarios

Todo arquivo `.kql` traz no cabecalho:

- Titulo, descricao, provider, severidade
- MITRE Tactics e Techniques
- Recorrencia e janela de lookup
- Referencia ao arquivo Sigma equivalente

## Regeneracao

As regras sao geradas pelo script `tools/process_sentinel.py`. Para regerar a partir de um novo export do Sentinel:

```powershell
python tools\process_sentinel.py "C:\caminho\Scheduled.json" rules
```

O script faz parsing, classifica por provider, anonimiza e produz ambos os formatos automaticamente.
