# Catalogo de Regras Sigma

356 regras **Sigma** anonimizadas extraidas de um workspace Microsoft Sentinel em
producao, organizadas por provider.

Cada `<slug>.yml` inclui metadados (titulo, descricao, MITRE ATT&CK, severidade,
logsource) e a query KQL embedada no campo customizado `kql:` (para uso direto
no Sentinel).

> As versoes `.kql` standalone (com cabecalho de comentarios separado) ficam no
> repositorio companheiro [**KQLqueries**](https://github.com/matheussantsx/KQLqueries).

## Distribuicao por provider

| Provider | Regras |
|---|---|
| `edr/microsoft-defender/` | 85 |
| `cloud/azure-ad/` | 58 |
| `cloud/azure/` | 47 |
| `cloud/microsoft-365/` | 36 |
| `identity/active-directory/` | 30 |
| `web-application-firewall/aws-waf/` | 14 |
| `xdr/microsoft-defender-xdr/` | 12 |
| `identity/defender-for-identity/` | 10 |
| `web-application-firewall/imperva/` | 10 |
| `analytics/correlation-custom/` | 9 |
| `identity/azure-ad-identity-protection/` | 9 |
| `cloud/orca-security/` | 8 |
| `cloud/defender-for-cloud-apps/` | 7 |
| `email-security/defender-for-office-365/` | 6 |
| `monitoring/heartbeat/` | 5 |
| `analytics/sentinel-ueba/` | 3 |
| `database/azure-sql/` | 2 |
| `email-security/microsoft-exchange/` | 2 |
| `network/syslog-generic/` | 2 |
| `misc/uncategorized/` | 1 |
| **Total** | **356** |

## Anonimizacao

Todas as regras passaram pelo pipeline `tools/process_sentinel.py`, que:
- Remove tokens e dominios de cliente (substitui por `<CLIENTE>`, `<DOMINIO_INTERNO>`, `<TENANT_DOMINIO>`, etc.).
- Limpa URLs internas de SharePoint, hostnames de ESA, watchlists customizadas e tickets ITSM.
- Traduz heuristicamente descricoes EN -> PT-BR e gera titulo descritivo por MITRE Tactic/Technique.
- Classifica em pasta `provider/<vendor>` por codigo no displayName (ex.: `BR-05-EDR-MCS`) ou heuristica sobre a query KQL.

Antes de usar em producao, revise placeholders `<...>` (watchlists, dominios, hostnames) e adapte o `logsource` Sigma para o SIEM destino.
