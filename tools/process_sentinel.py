"""
Processador de exportacao Sentinel -> Regras anonimizadas (Sigma YAML + KQL).

Le um arquivo JSON exportado do Microsoft Sentinel (analytic rules / Scheduled.json),
anonimiza dados sensiveis de cliente, classifica por provider e gera artefatos duplos:
  - {slug}.yml  -> regra Sigma com metadados
  - {slug}.kql  -> query KQL pronta para o Sentinel com cabecalho de comentarios

Uso:
    python tools/process_sentinel.py <caminho-Scheduled.json> <pasta-saida-rules>
"""

from __future__ import annotations

import json
import os
import re
import sys
import unicodedata
import uuid
from pathlib import Path

# ============================================================
# 1. CONFIG DE PROVIDERS
# ============================================================

# Mapa: codigo no displayName (BR-NN-XXX-YYY-...) -> (pasta, vendor, produto)
PROVIDER_BY_CODE = {
    # Firewalls
    ("FWL", "PAT"): ("firewall/palo-alto",                       "Palo Alto",       "PAN-OS"),
    ("FWL", "CSC"): ("firewall/cisco-asa",                       "Cisco",           "Cisco ASA / FTD"),
    ("FWL", "FRN"): ("firewall/fortinet",                        "Fortinet",        "FortiGate"),
    # WAF
    ("WAF", "AWS"): ("web-application-firewall/aws-waf",         "Amazon Web Services", "AWS WAF"),
    ("WAF", "IPV"): ("web-application-firewall/imperva",         "Imperva",         "Imperva WAF"),
    # Cloud
    ("AZR", "MCS"): ("cloud/azure",                              "Microsoft",       "Azure Activity"),
    ("CNP", "ORS"): ("cloud/orca-security",                      "Orca Security",   "Orca Cloud Security"),
    ("DCA", "MCS"): ("cloud/defender-for-cloud-apps",            "Microsoft",       "Defender for Cloud Apps (MCAS)"),
    # Identity
    ("ACD", "MCS"): ("identity/active-directory",                "Microsoft",       "Active Directory / Windows Security"),
    ("DFI", "MCS"): ("identity/defender-for-identity",           "Microsoft",       "Defender for Identity (MDI)"),
    ("IDP", "MCS"): ("identity/azure-ad-identity-protection",    "Microsoft",       "Entra ID Identity Protection"),
    # EDR / XDR
    ("EDR", "CRW"): ("edr/crowdstrike",                          "CrowdStrike",     "Falcon"),
    ("EDR", "MCS"): ("edr/microsoft-defender",                   "Microsoft",       "Defender for Endpoint"),
    ("MDE", "MCS"): ("edr/microsoft-defender",                   "Microsoft",       "Defender for Endpoint"),
    ("MCS", "EDR"): ("edr/microsoft-defender",                   "Microsoft",       "Defender for Endpoint"),
    ("SRW", "MCS"): ("edr/microsoft-defender",                   "Microsoft",       "Defender for Endpoint (Sysmon-equivalent)"),
    ("XDR", "MCS"): ("xdr/microsoft-defender-xdr",               "Microsoft",       "Defender XDR"),
    # Email
    ("EML", "CSC"): ("email-security/cisco-esa",                 "Cisco",           "Email Security Appliance"),
    ("DFO", "MCS"): ("email-security/defender-for-office-365",   "Microsoft",       "Defender for Office 365"),
    # Microsoft 365 / Office Activity
    ("365", "MCS"): ("cloud/microsoft-365",                      "Microsoft",       "Microsoft 365 / Office Activity"),
    ("M365", "MCS"): ("cloud/microsoft-365",                     "Microsoft",       "Microsoft 365 / Office Activity"),
    # Database
    ("SQL", "MCS"): ("database/azure-sql",                       "Microsoft",       "Azure SQL / SQL Audit"),
    # Network
    ("ROT", "CSC"): ("network/cisco-router",                     "Cisco",           "IOS Router"),
    ("CGW", "CTX"): ("network/citrix-gateway",                   "Citrix",          "NetScaler / Gateway"),
    ("SLG", "GDC"): ("network/syslog-generic",                   "Generico",        "Syslog (Generic Data Collector)"),
    # Web gateway
    ("SWG", "FCP"): ("web-gateway/forcepoint",                   "Forcepoint",      "Cloud Security Gateway"),
    # Analytics
    ("UEB", "MCS"): ("analytics/sentinel-ueba",                  "Microsoft",       "Sentinel UEBA"),
    ("COR", "MCS"): ("analytics/correlation-custom",             "Microsoft",       "Correlacao Customizada"),
}

# Heuristica fallback por conteudo da query (ordem importa: especifico antes do generico)
HEURISTIC_PRODUCT = [
    # EDR / XDR especificos
    (re.compile(r"\bCrowdStrikeFalconEventStream\b", re.I),  ("edr/crowdstrike",                       "CrowdStrike",  "Falcon")),
    (re.compile(r"\bDeviceProcessEvents\b|\bDeviceNetworkEvents\b|\bDeviceFileEvents\b|\bDeviceRegistryEvents\b|\bDeviceLogonEvents\b", re.I),
                                                              ("edr/microsoft-defender",                "Microsoft",    "Defender for Endpoint")),
    (re.compile(r"\bAlertEvidence\b|\bDeviceInfo\b",   re.I),  ("xdr/microsoft-defender-xdr",            "Microsoft",    "Defender XDR")),
    # Email / O365
    (re.compile(r"\bEmailEvents\b|\bEmailUrlInfo\b|\bEmailAttachmentInfo\b|\bEmailPostDeliveryEvents\b", re.I),
                                                              ("email-security/defender-for-office-365","Microsoft",    "Defender for Office 365")),
    (re.compile(r"\bOfficeActivity\b",               re.I),   ("cloud/microsoft-365",                   "Microsoft",    "Microsoft 365 / Office Activity")),
    (re.compile(r"CiscoSegEvent|ESA_CONSOLIDATED",   re.I),   ("email-security/cisco-esa",              "Cisco",        "Email Security Appliance")),
    (re.compile(r"Exchange|OABVirtualDirectory|MailItemsAccessed", re.I),
                                                              ("email-security/microsoft-exchange",     "Microsoft",    "Exchange Server")),
    # Identity
    (re.compile(r"\bIdentityLogonEvents\b|\bIdentityQueryEvents\b|\bIdentityDirectoryEvents\b", re.I),
                                                              ("identity/defender-for-identity",        "Microsoft",    "Defender for Identity (MDI)")),
    (re.compile(r"\bSigninLogs\b|\bAADSignInEvents\b|\bAADNonInteractiveUserSignInLogs\b|\bAuditLogs\b", re.I),
                                                              ("cloud/azure-ad",                        "Microsoft",    "Entra ID (Azure AD)")),
    (re.compile(r"\bIdentityProtection|RiskyUsers?|RiskDetections?", re.I),
                                                              ("identity/azure-ad-identity-protection", "Microsoft",    "Entra Identity Protection")),
    # Cloud
    (re.compile(r"\bAzureActivity\b",                re.I),   ("cloud/azure",                           "Microsoft",    "Azure Activity")),
    (re.compile(r"\bAzureDiagnostics\b",             re.I),   ("cloud/azure",                           "Microsoft",    "Azure Diagnostics")),
    (re.compile(r"\bOrcaAlerts_CL\b",                re.I),   ("cloud/orca-security",                   "Orca Security","Orca Cloud Security")),
    (re.compile(r"McasShadowItReporting|MCAS|CloudAppEvents", re.I),
                                                              ("cloud/defender-for-cloud-apps",         "Microsoft",    "Defender for Cloud Apps (MCAS)")),
    # WAF
    (re.compile(r"\bAWSCloudTrail\b.*WAF|AWS.*\bWAF\b", re.I),("web-application-firewall/aws-waf",      "Amazon Web Services", "AWS WAF")),
    (re.compile(r"Imperva|ImpervaWAFCloud", re.I),            ("web-application-firewall/imperva",      "Imperva",      "Imperva WAF")),
    # Database
    (re.compile(r"\bSQLSecurityAuditEvents\b|\bAzureSQL\b", re.I),
                                                              ("database/azure-sql",                    "Microsoft",    "Azure SQL")),
    # Network / Firewall
    (re.compile(r"PAN-?OS",                          re.I),   ("firewall/palo-alto",                    "Palo Alto",    "PAN-OS")),
    (re.compile(r"Forcepoint",                       re.I),   ("web-gateway/forcepoint",                "Forcepoint",   "Cloud Security Gateway")),
    (re.compile(r"FTNTFGT|Fortinet|FortiGate",       re.I),   ("firewall/fortinet",                     "Fortinet",     "FortiGate")),
    (re.compile(r"Citrix|Netscaler",                 re.I),   ("network/citrix-gateway",                "Citrix",       "NetScaler / Gateway")),
    # UEBA / generico
    (re.compile(r"\bBehaviorAnalytics\b|\bUEBA\b",   re.I),   ("analytics/sentinel-ueba",               "Microsoft",    "Sentinel UEBA")),
    (re.compile(r"\bSecurityAlert\b",                re.I),   ("analytics/correlation-custom",          "Microsoft",    "SecurityAlert Aggregation")),
    (re.compile(r"\bSecurityEvent\b|\bWindowsEvent\b", re.I), ("identity/active-directory",             "Microsoft",    "Active Directory / Windows Security")),
    (re.compile(r"\bSyslog\b",                       re.I),   ("network/syslog-generic",                "Generico",     "Syslog")),
    (re.compile(r"\bHeartbeat\b",                    re.I),   ("monitoring/heartbeat",                  "Microsoft",    "Sentinel Heartbeat")),
    (re.compile(r"\bThreatIntelligenceIndicator\b",  re.I),   ("analytics/correlation-custom",          "Microsoft",    "Threat Intelligence Correlacao")),
]

PROVIDER_FALLBACK = ("misc/uncategorized", "Diversos", "Diversos")

# ============================================================
# 2. ANONIMIZACAO
# ============================================================

# Tokens de cliente / nomes proprios a remover ou substituir (case insensitive)
CLIENT_TOKENS = [
    "logicalis", "latamlogicalis", "FESP", "fesp",
    "COPEL", "copel", "SEFAZ", "sefaz",
    "CONTAS MEDICAS", "Contas Medicas",
    "Logicalis", "LATAM Logicalis",
    # Cliente Brasilseg / BB Mapfre (export 2026-05)
    "brasilseg", "Brasilseg", "BRASILSEG",
    "brasilsegcorp", "BrasilsegCorp",
    "BBMapfre", "BB Mapfre", "bbmapfre", "BBMAPFRE",
    "mapfre", "Mapfre", "MAPFRE",
    "bbseg", "BBSeg", "BBSEG",
    # Site SharePoint interno do SOC (vaza contexto do cliente)
    "BR-OS-SOC-Cyber", "BR-OS-SOC",
    # Alianca do Brasil (relacionado BB Mapfre)
    "Alianca do Brasil", "Alianca-do-Brasil", "aliancadobrasil",
]

# Substituicoes especificas (regex compiladas + replacement)
SENSITIVE_PATTERNS = [
    # URL completa do SharePoint -> remove tudo da linha
    (re.compile(r"https?://[a-zA-Z0-9.-]*sharepoint\.com[^\s\"')]+", re.I), ""),
    (re.compile(r"\b[a-zA-Z0-9.-]+\.sharepoint\.com[^\s\"')]+", re.I), ""),
    # IDs Azure de subscription / resource groups
    (re.compile(r"/subscriptions/[0-9a-f-]{36}/[^\"')\s]+", re.I), "/subscriptions/<SUBSCRIPTION_ID>/<RESOURCE_PATH>"),
    (re.compile(r"\brg_[a-z0-9_-]+\b", re.I), "<RESOURCE_GROUP>"),
    (re.compile(r"\bla-[a-z0-9_-]+\b", re.I), "<LOG_ANALYTICS_WORKSPACE>"),
    # Dominios internos especificos (cliente)
    (re.compile(r"\b[a-zA-Z0-9_-]*fesp[a-zA-Z0-9_-]*\.(corp|coop|com)(?:\.br)?\b", re.I), "<DOMINIO_INTERNO>"),
    (re.compile(r"\b[a-z0-9-]+\.iphmx\.com\b", re.I), "<HOSTNAME_ESA>"),
    (re.compile(r"\b[a-z0-9-]+\.hc\d+-\d+\.iphmx\.com\b", re.I), "<HOSTNAME_ESA>"),
    # Dominios cliente Brasilseg / BB Mapfre (export 2026-05) - antes do regex generico de email
    (re.compile(r"\bbrasilsegcorp\.onmicrosoft\.com\b", re.I), "<TENANT_DOMINIO>"),
    (re.compile(r"\bbrasilsegcorp\.sharepoint\.com\b", re.I), "<SHAREPOINT_INTERNO>"),
    (re.compile(r"\bbrasilseg\.com\.br\b", re.I), "<DOMINIO_INTERNO>"),
    (re.compile(r"\bbrasilseg\.corp\b", re.I), "<DOMINIO_INTERNO>"),
    (re.compile(r"\bbrasilseg\.internal\b", re.I), "<DOMINIO_INTERNO>"),
    (re.compile(r"\bbbmapfre\.corp\b", re.I), "<DOMINIO_INTERNO>"),
    (re.compile(r"\bbbmapfre\.com\.br\b", re.I), "<DOMINIO_INTERNO>"),
    (re.compile(r"\bmapfre\.com\.br\b", re.I), "<DOMINIO_INTERNO>"),
    (re.compile(r"\baliancadobrasil\.com\.br\b", re.I), "<DOMINIO_INTERNO>"),
    (re.compile(r"\bcld\.brasilseg[a-z.]*\b", re.I), "<HOSTNAME_INTERNO>"),
    # URL encoded variants (e.g., 2fbrasilseg quando aparecem em URLs codificadas)
    (re.compile(r"%?2f?brasilseg(?:corp)?", re.I), "<CLIENTE_URL_ENCODED>"),
    # IDs de tickets internos (ServiceNow / ITSM)
    (re.compile(r"\bRITM\d{6,}\b", re.I), "<TICKET_ID>"),
    (re.compile(r"\bINC\d{6,}\b", re.I), "<TICKET_ID>"),
    (re.compile(r"\bCHG\d{6,}\b", re.I), "<TICKET_ID>"),
    # Hostnames de maquinas internos com sufixo de dominio cliente (ex: SISAB220.aliancadobrasil.com.br)
    (re.compile(r"\b[A-Z0-9][A-Z0-9_-]{2,}\.<DOMINIO_INTERNO>\b", re.I), "<HOSTNAME_INTERNO>"),
    # Hostnames internos no padrao UNI* (case-SENSITIVE para nao colidir com 'union' do KQL)
    # Aceita apenas formato ALL-CAPS terminando em digitos (ex: UNIRX01, UNIWBS02) ou com hifen/sufixo
    (re.compile(r"\bUNI[A-Z]{2,}\d+\b"), "<HOSTNAME_INTERNO>"),
    (re.compile(r"\bUNI[A-Z]{2,}-\d+\b"), "<HOSTNAME_INTERNO>"),
    (re.compile(r"\besa\d+\.[a-zA-Z0-9.-]+\b", re.I), "<HOSTNAME_ESA>"),
    # E-mails especificos -> anonimo (mantem estrutura). Inclui caso em que so o dominio ja foi anonimizado.
    (re.compile(r"\b[a-zA-Z0-9._%+-]+@<[A-Z_]+>"),                       "<USUARIO@DOMINIO>"),
    (re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b"),  "<USUARIO@DOMINIO>"),
    # Watchlist / nome de regra com token de cliente embutido
    (re.compile(r"\b\w*fesp\w*\b", re.I),                                "<TOKEN_CLIENTE>"),
    (re.compile(r"\b\w*logicalis\w*\b", re.I),                           "<TOKEN_CLIENTE>"),
    (re.compile(r"\b\w*brasilseg\w*\b", re.I),                           "<TOKEN_CLIENTE>"),
    (re.compile(r"\bBB\s*Mapfre\w*\b", re.I),                            "<TOKEN_CLIENTE>"),
    (re.compile(r"\bBR[-_]OS[-_]SOC(?:[-_][A-Za-z0-9]+)*\b", re.I),      "<SITE_SOC_INTERNO>"),
    # Domínios de aplicacao especificos / saas externos identificaveis
    (re.compile(r"\bapp\.nama\.ai\b", re.I), "<URL_APLICACAO_EXTERNA>"),
    (re.compile(r"\bfcamara\.com\b", re.I), "<DOMINIO_EXTERNO>"),
    (re.compile(r"\bgrupogbi\.com\b", re.I), "<DOMINIO_EXTERNO>"),
    # Watchlists com nomes que vazam contexto de cliente
    (re.compile(r"_GetWatchlist\(['\"]([A-Za-z0-9_]+)['\"]\)"),
     lambda m: f"_GetWatchlist('<WATCHLIST_{m.group(1).upper()}_CUSTOMIZAR>')"),
    # Departamentos / unidades de negocio
    (re.compile(r"\"CONTAS MEDICAS\"", re.I), "\"<DEPARTAMENTO>\""),
    (re.compile(r"'CONTAS MEDICAS'", re.I), "'<DEPARTAMENTO>'"),
    # Templates do Sentinel {{StartTimeISO}} mantemos como esta (sao do produto)
]

# Comentarios suspeitos a remover (PT/EN com nome de cliente)
COMMENT_REMOVAL = re.compile(
    r"//[^\n]*(?:logicalis|fesp|copel|sefaz|FESP|playbook)[^\n]*",
    re.I,
)

# URLs orfas / fragmentos deixados pela anonimizacao
ORPHAN_URL_RX = re.compile(r"\bhttps?://(?:\s|$|[<])")


def anonymize_text(text: str) -> str:
    """Aplica todas as substituicoes de anonimizacao."""
    if not text:
        return text

    # 1. Remove comentarios com tokens de cliente
    text = COMMENT_REMOVAL.sub("// <comentario removido na anonimizacao>", text)

    # 2. Aplica regex de padroes sensiveis
    for pattern, repl in SENSITIVE_PATTERNS:
        text = pattern.sub(repl, text)

    # 3. Remove tokens soltos de cliente
    for token in CLIENT_TOKENS:
        text = re.sub(rf"\b{re.escape(token)}\b", "<CLIENTE>", text, flags=re.I)

    # 4. Remove URLs orfas deixadas pela anonimizacao (https:// sozinho)
    text = re.sub(r"\bhttps?://\s*(?=<comentario)", "", text)
    text = re.sub(r"\bhttps?://\s*$", "", text, flags=re.M)
    text = re.sub(r"\bhttps?://\s+<", "<", text)
    # Remove referencias a URL truncada / Ref: orfa
    text = re.sub(r"\bRef:\s*$", "", text, flags=re.M)
    text = re.sub(r"\.\s*<comentario[^>]*>", ".", text)

    # 5. Limpa linhas "Playbook:" / "In the following path..." (referenciam SharePoint removido)
    lines = text.splitlines()
    cleaned = []
    skip_next_empty = False
    for line in lines:
        stripped = line.strip()
        low = stripped.lower()
        if low.startswith("playbook:") or "in the following path you will find the playbook" in low:
            skip_next_empty = True
            continue
        # Linhas com so URL_REMOVIDA tambem somem
        if stripped in ("<URL_REMOVIDA>", "https://", "http://"):
            continue
        if skip_next_empty and stripped == "":
            skip_next_empty = False
            continue
        skip_next_empty = False
        cleaned.append(line)

    return "\n".join(cleaned).strip()


def fix_encoding(text: str) -> str:
    """Tenta corrigir encoding quebrado (replacement characters) e mantem o legivel."""
    if not text:
        return text
    # Caracteres de replacement Unicode (��) viraram � - removemos
    text = text.replace("��", "")
    text = text.replace("�", "")
    # Trim espaco duplicado deixado pela remocao
    text = re.sub(r" {2,}", " ", text)
    return text


# ============================================================
# 3. CLASSIFICACAO DE PROVIDER
# ============================================================

CODE_RX = re.compile(r"^(?:AUTO\s+DISABLED\s+|HML[-_]?|HB[-_]?)*BR[-_]?\d+[-_]?([A-Z0-9]+)\s*[-_]\s*([A-Z]+)[-_]", re.I)
# Tolera tambem HML sem BR (regras de homologacao)
ALT_CODE_RX = re.compile(r"^(?:AUTO\s+DISABLED\s+|HML[-_]?)+\d+[-_]([A-Z0-9]+)\s*[-_]\s*([A-Z]+)[-_]", re.I)


def classify(display_name: str, query: str) -> tuple[str, str, str]:
    """Retorna (pasta_relativa, vendor, produto)."""
    # 1. Tenta extrair codigo no nome (BR-02-XXX-YYY-... ou HML-02-XXX-YYY-...)
    for rx in (CODE_RX, ALT_CODE_RX):
        m = rx.match(display_name.strip())
        if m:
            key = (m.group(1).upper(), m.group(2).upper())
            if key in PROVIDER_BY_CODE:
                return PROVIDER_BY_CODE[key]

    # 2. Heartbeat / monitoring (HB-*)
    if re.match(r"^(?:HML[-_]?)*HB[-_]?", display_name, re.I) or "Record delivery monitoring" in display_name:
        return ("monitoring/heartbeat", "Microsoft", "Sentinel Heartbeat")

    # 3. Heuristica por conteudo da query
    for rx, prov in HEURISTIC_PRODUCT:
        if rx.search(query or ""):
            return prov

    return PROVIDER_FALLBACK


# ============================================================
# 4. GERACAO DE TITULO PT-BR
# ============================================================

# Templates por tecnica MITRE (fallback)
MITRE_TITLES = {
    "T1003": "Tentativa de Dump de Credenciais",
    "T1014": "Possivel Uso de Rootkit",
    "T1018": "Reconhecimento Remoto de Sistemas",
    "T1021": "Movimento Lateral via Servicos Remotos",
    "T1027": "Execucao de Codigo Ofuscado",
    "T1036": "Tecnica de Mascaramento (Masquerading)",
    "T1041": "Possivel Exfiltracao por Canal C2",
    "T1046": "Varredura de Servicos de Rede",
    "T1047": "Execucao Remota via WMI",
    "T1048": "Possivel Exfiltracao por Protocolo Alternativo",
    "T1053": "Persistencia via Tarefa Agendada",
    "T1055": "Injecao de Codigo em Processo",
    "T1059": "Execucao de Interpretador de Comandos / Script",
    "T1068": "Possivel Escalacao de Privilegio por Exploit",
    "T1070": "Tentativa de Apagar Indicadores e Logs",
    "T1071": "Comunicacao C2 via Protocolo de Aplicacao",
    "T1078": "Uso Suspeito de Conta Valida",
    "T1098": "Modificacao de Conta para Persistencia",
    "T1105": "Download de Ferramenta / Payload Remoto",
    "T1110": "Tentativa de Brute Force / Password Spray",
    "T1112": "Modificacao de Chave de Registro",
    "T1133": "Acesso Externo via Servicos Remotos",
    "T1136": "Criacao Suspeita de Conta",
    "T1190": "Exploracao de Aplicacao Exposta",
    "T1204": "Execucao Iniciada pelo Usuario (Phishing Payload)",
    "T1210": "Exploracao de Servico Remoto",
    "T1218": "Execucao via Binario Assinado (LOLBin)",
    "T1219": "Uso de Ferramenta de Acesso Remoto",
    "T1486": "Possivel Ransomware (Criptografia de Dados)",
    "T1489": "Indisponibilidade de Servico / Coleta de Logs",
    "T1490": "Inibicao de Recuperacao do Sistema",
    "T1505": "Persistencia via Componente de Servidor (Webshell)",
    "T1543": "Persistencia via Servico do Sistema",
    "T1546": "Persistencia via Trigger de Evento",
    "T1547": "Persistencia em Auto-Start",
    "T1548": "Mecanismo de Elevacao de Privilegio",
    "T1552": "Coleta de Credenciais em Arquivos / Variaveis",
    "T1555": "Coleta de Credenciais de Gerenciador de Senhas",
    "T1562": "Tentativa de Desabilitar Defesas",
    "T1566": "Indicio de Phishing por E-mail",
    "T1567": "Exfiltracao para Servico Web",
    "T1571": "Uso de Porta Nao-Padrao",
    "T1572": "Tunelamento de Protocolo",
    "T1578": "Modificacao de Recurso de Computacao em Cloud",
    "T1580": "Reconhecimento de Infraestrutura Cloud",
}

# Palavras-chave -> termo em titulo (refinamento sobre tactic)
KEYWORD_TITLES = [
    (re.compile(r"\bldap\b", re.I),                              "LDAP"),
    (re.compile(r"\bcertutil\b", re.I),                          "Certutil"),
    (re.compile(r"\bpowershell\b", re.I),                        "PowerShell"),
    (re.compile(r"\bbitsadmin\b", re.I),                         "BITSAdmin"),
    (re.compile(r"\bmshta\b", re.I),                             "Mshta"),
    (re.compile(r"\bwmic\b", re.I),                              "WMIC"),
    (re.compile(r"\brundll32\b", re.I),                          "Rundll32"),
    (re.compile(r"\bregsvr32\b", re.I),                          "Regsvr32"),
    (re.compile(r"\bschtasks\b|scheduled\s+task", re.I),         "Tarefa Agendada"),
    (re.compile(r"\bbrute[\s-]?force\b|password\s+spray", re.I), "Brute Force / Password Spray"),
    (re.compile(r"\bphish", re.I),                               "Phishing"),
    (re.compile(r"\bransom", re.I),                              "Ransomware"),
    (re.compile(r"\bwebshell\b", re.I),                          "Webshell"),
    (re.compile(r"\bsdelete\b", re.I),                           "SDelete"),
    (re.compile(r"\bmimikatz\b", re.I),                          "Mimikatz"),
    (re.compile(r"\bnetcat\b|\bncat\b", re.I),                   "Netcat"),
    (re.compile(r"\bpsexec\b", re.I),                            "PsExec"),
    (re.compile(r"\bcobalt\s*strike\b", re.I),                   "Cobalt Strike"),
    (re.compile(r"\bsmb\b|port\s+445", re.I),                    "SMB"),
    (re.compile(r"\brdp\b|port\s+3389", re.I),                   "RDP"),
    (re.compile(r"\bvpn\b", re.I),                               "VPN"),
    (re.compile(r"crypto[\s-]?min", re.I),                       "Cryptomining"),
    (re.compile(r"\bgpu\b", re.I),                               "GPU"),
    (re.compile(r"generative\s+ai|chatgpt|copilot", re.I),       "IA Generativa"),
    (re.compile(r"data\s+exfil", re.I),                          "Exfiltracao de Dados"),
    (re.compile(r"\btor\b|onion", re.I),                         "Rede TOR"),
    (re.compile(r"\bdns\b.*tunnel|dns\s+tunneling", re.I),       "DNS Tunneling"),
    (re.compile(r"\bspn\b|kerberoast", re.I),                    "Kerberoasting"),
    (re.compile(r"\baslr\b|exploitation", re.I),                 "Exploit"),
    (re.compile(r"\bcurl\b|\bwget\b", re.I),                     "Curl/Wget"),
    (re.compile(r"\bbase64\b", re.I),                            "Base64"),
    (re.compile(r"\bcompress|deflate", re.I),                    "Codigo Comprimido / Ofuscado"),
    (re.compile(r"impossible\s+travel", re.I),                   "Impossible Travel"),
    (re.compile(r"failed\s+log[ io]n|login\s+failed", re.I),     "Falhas de Logon"),
    (re.compile(r"new\s+user|user\s+created", re.I),             "Criacao de Conta"),
    (re.compile(r"\bgroup\b.*(add|modif)|membership", re.I),     "Alteracao de Grupo"),
    (re.compile(r"\bfirewall\s+rule\b|policy\s+modif", re.I),    "Alteracao de Politica de Firewall"),
    (re.compile(r"\bmfa\b|multi-?factor", re.I),                 "MFA"),
    (re.compile(r"\bcve-\d{4}-\d+", re.I),                       "Exploracao de CVE"),
    (re.compile(r"\bgeo\b|country|paises?", re.I),               "Geolocalizacao Anomala"),
]

PROVIDER_PREFIX = {
    "firewall/palo-alto":                       "[Palo Alto]",
    "firewall/cisco-asa":                       "[Cisco ASA]",
    "firewall/fortinet":                        "[FortiGate]",
    "web-application-firewall/aws-waf":         "[AWS WAF]",
    "web-application-firewall/imperva":         "[Imperva WAF]",
    "cloud/azure":                              "[Azure]",
    "cloud/azure-ad":                           "[Entra ID]",
    "cloud/microsoft-365":                      "[Microsoft 365]",
    "cloud/orca-security":                      "[Orca Security]",
    "cloud/defender-for-cloud-apps":            "[Defender MCAS]",
    "identity/active-directory":                "[AD / Windows]",
    "identity/defender-for-identity":           "[Defender for Identity]",
    "identity/azure-ad-identity-protection":    "[Entra Identity Protection]",
    "edr/crowdstrike":                          "[CrowdStrike]",
    "edr/microsoft-defender":                   "[Defender Endpoint]",
    "xdr/microsoft-defender-xdr":               "[Defender XDR]",
    "email-security/cisco-esa":                 "[Cisco ESA]",
    "email-security/defender-for-office-365":   "[Defender O365]",
    "email-security/microsoft-exchange":        "[Exchange]",
    "database/azure-sql":                       "[Azure SQL]",
    "network/cisco-router":                     "[Cisco Router]",
    "network/citrix-gateway":                   "[Citrix Gateway]",
    "network/syslog-generic":                   "[Syslog]",
    "web-gateway/forcepoint":                   "[Forcepoint SWG]",
    "monitoring/heartbeat":                     "[Heartbeat]",
    "analytics/sentinel-ueba":                  "[Sentinel UEBA]",
    "analytics/correlation-custom":             "[Correlacao]",
    "misc/uncategorized":                       "[Generico]",
}


TACTIC_PT = {
    "Reconnaissance":      "Reconhecimento",
    "ResourceDevelopment": "Desenvolvimento de Recursos",
    "InitialAccess":       "Acesso Inicial",
    "Execution":           "Execucao Suspeita",
    "Persistence":         "Persistencia",
    "PrivilegeEscalation": "Escalacao de Privilegio",
    "DefenseEvasion":      "Evasao de Defesa",
    "CredentialAccess":    "Acesso a Credenciais",
    "Discovery":           "Reconhecimento Interno",
    "LateralMovement":     "Movimento Lateral",
    "Collection":          "Coleta de Dados",
    "CommandAndControl":   "Comunicacao C2",
    "Exfiltration":        "Exfiltracao",
    "Impact":              "Impacto",
}


def make_title(provider_folder: str, tactics: list[str], techniques: list[str], description: str, query: str) -> str:
    """Gera titulo descritivo em PT-BR."""
    prefix = PROVIDER_PREFIX.get(provider_folder, "[Regra]")
    base = None

    # 1. Tecnica MITRE principal
    for tech in techniques:
        tech_id = tech.split(".")[0].upper()
        if tech_id in MITRE_TITLES:
            base = MITRE_TITLES[tech_id]
            break

    # 2. Refina com palavra-chave (se houver)
    haystack = f"{description} {query}"
    refinement = None
    for rx, term in KEYWORD_TITLES:
        if rx.search(haystack):
            refinement = term
            break

    if base and refinement:
        title = f"{prefix} {base} - {refinement}"
    elif base:
        title = f"{prefix} {base}"
    elif refinement:
        title = f"{prefix} Atividade Suspeita - {refinement}"
    else:
        # Fallback: primeira tactic em PT-BR (NUNCA texto bruto em ingles)
        tactic_label = next((TACTIC_PT[t] for t in tactics if t in TACTIC_PT), None)
        if tactic_label:
            title = f"{prefix} {tactic_label} - Comportamento Anomalo"
        else:
            title = f"{prefix} Atividade Suspeita"

    return title[:120]


# ============================================================
# 5. TRADUCAO DE DESCRICAO (heuristica)
# ============================================================

TRANSLATIONS = [
    (re.compile(r"\blooks?\s+for\b", re.I),                 "Procura por"),
    (re.compile(r"\bidentif(?:y|ies|ied)\b", re.I),         "Identifica"),
    (re.compile(r"\bdetect(?:s|ed|ion)?\b", re.I),          "Detecta"),
    (re.compile(r"\bmonitor(?:s|ed|ing)?\b", re.I),         "Monitora"),
    (re.compile(r"\bquer(?:y|ies)\b", re.I),                "consulta"),
    (re.compile(r"\bsearches?\b", re.I),                    "Busca"),
    (re.compile(r"\bfound\s+in\b", re.I),                   "encontrados em"),
    (re.compile(r"\bnodes?\b", re.I),                       "nos"),
    (re.compile(r"\bIPs?\b", re.I),                         "IPs"),
    (re.compile(r"\bTOR network\b", re.I),                  "rede TOR"),
    (re.compile(r"\bconnections?\s+from\b", re.I),          "conexoes de"),
    (re.compile(r"\bconnections?\s+to\b", re.I),            "conexoes para"),
    (re.compile(r"\bnumber\s+of\b", re.I),                  "numero de"),
    (re.compile(r"\balert when\b", re.I),                   "Alerta quando"),
    (re.compile(r"\bwhen there are\b", re.I),               "quando houver"),
    (re.compile(r"\bmore than\b", re.I),                    "mais de"),
    (re.compile(r"\bMonitora\s+when\b", re.I),              "Monitora quando"),
    (re.compile(r"\blog\s+forwarder\b", re.I),              "log forwarder"),
    (re.compile(r"'s\s+disk\s+space\s+is\s+full", re.I),    " esta sem espaco em disco"),
    (re.compile(r"\bindicating a problem\b", re.I),         "indicando problema"),
    (re.compile(r"\bin LogRotate\b", re.I),                 "no LogRotate"),
    (re.compile(r"\bwill cause\b", re.I),                   "causara"),
    (re.compile(r"\bto be unavailable\b", re.I),            "ficar indisponivel"),
    (re.compile(r"\bthis search query\b", re.I),            "Esta consulta de busca"),
    (re.compile(r"\bchild processes?\b", re.I),             "processos filhos"),
    (re.compile(r"\bof w3wp\.exe\b", re.I),                 "de w3wp.exe"),
    (re.compile(r"\bthat\s+have\s+not\s+been\s+seen\b", re.I), "que nao foram observados"),
    (re.compile(r"\bbefore in this host\b", re.I),          "neste host antes"),
    (re.compile(r"\bin the last\b", re.I),                  "nos ultimos"),
    (re.compile(r"\bdays?\b", re.I),                        "dias"),
    (re.compile(r"\bexecution of suspicious\b", re.I),      "execucao de"),
    (re.compile(r"\bsuch as 'cmd\.exe", re.I),              "como 'cmd.exe"),
    (re.compile(r"\bresulting in\b", re.I),                 "resultando em"),
    (re.compile(r"\bcreation of script files\b", re.I),     "criacao de arquivos de script"),
    (re.compile(r"\bin web accessible folders\b", re.I),    "em pastas acessiveis pela web"),
    (re.compile(r"\bis a rare event\b", re.I),              "e um evento raro"),
    (re.compile(r"\bgenerally a strong indication\b", re.I),"geralmente um forte indicio"),
    (re.compile(r"\bof a web server compromise\b", re.I),   "de comprometimento do servidor web"),
    (re.compile(r"\band webshell installation\b", re.I),    "e instalacao de webshell"),
    (re.compile(r"\bRef:\s*", re.I),                        ""),
    (re.compile(r"\bdescription\b\s*:?\s*", re.I),          ""),
    (re.compile(r"\bbatch\b", re.I),                        "lote"),
    (re.compile(r"\battempts?\b", re.I),                    "tentativas"),
    (re.compile(r"\bsuccess(?:ful)?\b", re.I),              "bem-sucedido"),
    (re.compile(r"\bfailed\b", re.I),                       "falho"),
    (re.compile(r"\bagainst\b", re.I),                      "contra"),
    (re.compile(r"\binstall(?:ed|ation|s)?\b", re.I),       "instalacao"),
    (re.compile(r"\bencrypted?\b", re.I),                   "criptografado"),
    (re.compile(r"\bcommunication\b", re.I),                "comunicacao"),
    (re.compile(r"\bcould indicate\b", re.I),               "pode indicar"),
    (re.compile(r"\boutgoing\b", re.I),                     "de saida"),
    (re.compile(r"\bincoming\b", re.I),                     "de entrada"),
    (re.compile(r"\bnetwork connections\b", re.I),          "conexoes de rede"),
    (re.compile(r"\bnetwork connection\b", re.I),           "conexao de rede"),
    (re.compile(r"\bexternal IP\b", re.I),                  "IP externo"),
    (re.compile(r"\binternal IP\b", re.I),                  "IP interno"),
    (re.compile(r"\bmalicious\b", re.I),                    "malicioso"),
    (re.compile(r"\bsuspicious\b", re.I),                   "suspeito"),
    (re.compile(r"\bexploiting a vulnerability\b", re.I),   "exploracao de vulnerabilidade"),
    (re.compile(r"\bin the following path\b.*", re.I),      ""),
    (re.compile(r"\bsecurity incident\b", re.I),            "incidente de seguranca"),
    (re.compile(r"\busing the\b", re.I),                    "usando o"),
    (re.compile(r"\bthe creation of\b", re.I),              "a criacao de"),
    (re.compile(r"\bAdversary\b", re.I),                    "Adversario"),
    (re.compile(r"\bmay create\b", re.I),                   "pode criar"),
    (re.compile(r"\bnew or update\b", re.I),                "novas ou atualizar"),
    (re.compile(r"\bevade defenses\b", re.I),               "evadir defesas"),
    (re.compile(r"\bcryptomining purposes\b", re.I),        "fins de cryptomining"),
    (re.compile(r"\busers\b", re.I),                        "usuarios"),
    (re.compile(r"\baccount\b", re.I),                      "conta"),
    (re.compile(r"\baccounts\b", re.I),                     "contas"),
    (re.compile(r"\bfailed login attempts?\b", re.I),       "tentativas de logon falhas"),
    (re.compile(r"\bin router console\b", re.I),            "no console do roteador"),
    (re.compile(r"\bequipment\b", re.I),                    "equipamentos"),
    (re.compile(r"\bcategorized as\b", re.I),               "categorizados como"),
    (re.compile(r"\bplatforms?\b", re.I),                   "plataformas"),
    (re.compile(r"\bconstantly sending logs\b", re.I),      "enviando logs constantemente"),
    (re.compile(r"\bmaximum time\b", re.I),                 "tempo maximo"),
    (re.compile(r"\bgenerated is\b", re.I),                 "gerado e"),
    (re.compile(r"\bRegra de correlacao\b", re.I),          "Regra de correlacao"),
    (re.compile(r"\bbetween the\b", re.I),                  "entre a"),
    (re.compile(r"\bto detect\b", re.I),                    "para detectar"),
    (re.compile(r"\ballowed by\b", re.I),                   "permitidos pelo"),
    (re.compile(r"\bgang is known for\b", re.I),            "grupo e conhecido por"),
    (re.compile(r"\bcarrying out\b", re.I),                 "realizar"),
    (re.compile(r"\bmalicious activities involving\b",re.I),"atividades maliciosas envolvendo"),
    (re.compile(r"\bpotentially dangerous commands\b",re.I),"comandos potencialmente perigosos"),
    (re.compile(r"\bassociated with\b", re.I),              "associados com"),
    (re.compile(r"\bsuspicious log files\b", re.I),         "arquivos de log suspeitos"),
    (re.compile(r"\bregarding\b", re.I),                    "sobre"),
    (re.compile(r"\bevents that were not blocked\b", re.I), "eventos que nao foram bloqueados"),
    (re.compile(r"\bAPT\b", re.I),                          "APT"),
    (re.compile(r"\bemails\b", re.I),                       "e-mails"),
    (re.compile(r"\bThreat Intelligence Indicators\b",re.I),"Indicadores de Threat Intelligence"),
    (re.compile(r"\bquery time period\b", re.I),            "periodo da consulta"),
    (re.compile(r"\bdays prior\b", re.I),                   "dias anteriores"),
    (re.compile(r"\bhas not had\b", re.I),                  "nao teve"),
    (re.compile(r"\bthat IP address\b", re.I),              "esse endereco IP"),
    (re.compile(r"\bwhere\b", re.I),                        "onde"),
    (re.compile(r"\bin Azure\b", re.I),                     "no Azure"),
    (re.compile(r"\bexisting\b", re.I),                     "existentes"),
    (re.compile(r"\bvirtual machines?\b", re.I),            "maquinas virtuais"),
    (re.compile(r"\bsizes\b", re.I),                        "tamanhos"),
    (re.compile(r"\busers?\s+in\b", re.I),                  "usuarios em"),
    (re.compile(r"\bsuch as\b", re.I),                      "como"),
    (re.compile(r"\btrigger\b", re.I),                      "disparar"),
    (re.compile(r"\bconnection\b", re.I),                   "conexao"),
    (re.compile(r"\bserver\b", re.I),                       "servidor"),
    (re.compile(r"\bfollow the example below\b", re.I),     ""),
    (re.compile(r"\bPending for update\b", re.I),           ""),
    (re.compile(r"\bFor now\b", re.I),                      ""),
    (re.compile(r"\breferences:\s*", re.I),                 "Referencias: "),
    (re.compile(r"\bobfuscated\b", re.I),                   "ofuscado"),
    (re.compile(r"\bvia COMPRESS\b", re.I),                 "via compressao"),
    (re.compile(r"\bDescricao:\s*", re.I),                  ""),
]


_CLEANUP_TOKENS = [
    (re.compile(r"\bwhich\b", re.I),     "que"),
    (re.compile(r"\bthe\b", re.I),       ""),
    (re.compile(r"\bof\b", re.I),        "de"),
    (re.compile(r"\bin this\b", re.I),   "neste"),
    (re.compile(r"\bare\b", re.I),       ""),
    (re.compile(r"\bis\b", re.I),        "e"),
    (re.compile(r"\bwill\b", re.I),      ""),
    (re.compile(r"\bbe\b", re.I),        ""),
    (re.compile(r"\bnot\s+been\b", re.I),"nao foram"),
    (re.compile(r"\bgenerally\b", re.I), "geralmente"),
    (re.compile(r"\bsuch\b", re.I),      "tal"),
    (re.compile(r"\bevent\b", re.I),     "evento"),
    (re.compile(r"\bweb server\b", re.I),"servidor web"),
    (re.compile(r"\b[a-zA-Z]+(?:'s)\b"), lambda m: m.group(0).replace("'s", "")),
]


def translate_description(text: str) -> str:
    """Aplica traducoes heuristicas EN->PT-BR sobre descricao."""
    text = fix_encoding(text)
    for rx, repl in TRANSLATIONS:
        text = rx.sub(repl, text)
    for rx, repl in _CLEANUP_TOKENS:
        text = rx.sub(repl, text)
    # Pontuacao residual e espacos duplicados
    text = re.sub(r"\s+,", ",", text)
    text = re.sub(r"\s+\.", ".", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text


# ============================================================
# 6. SEVERIDADE / TEMPO
# ============================================================

SEVERITY_MAP = {
    "informational": "informational",
    "low":            "low",
    "medium":         "medium",
    "high":           "high",
    "critical":       "critical",
}
SEVERITY_PT = {
    "informational": "Informational",
    "low":           "Low",
    "medium":        "Medium",
    "high":          "High",
    "critical":      "Critical",
}


def iso8601_to_human(d: str) -> str:
    """PT15M -> 15 minutos, PT1H -> 1 hora, P1D -> 1 dia, P7D -> 7 dias."""
    if not d:
        return "nao definido"
    m = re.match(r"^P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?)?$", d)
    if not m:
        return d
    days, hours, minutes = m.groups()
    parts = []
    if days:    parts.append(f"{days} dia(s)")
    if hours:   parts.append(f"{hours} hora(s)")
    if minutes: parts.append(f"{minutes} minuto(s)")
    return " ".join(parts) if parts else d


# ============================================================
# 7. SLUG / NOME DE ARQUIVO
# ============================================================

def slugify(text: str) -> str:
    """kebab-case ASCII, sem prefixos de bracket."""
    text = re.sub(r"\[[^\]]*\]", "", text).strip()
    text = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode("ascii")
    text = re.sub(r"[^a-zA-Z0-9]+", "-", text).strip("-").lower()
    return text[:70] or "regra"


# ============================================================
# 8. GERACAO DOS ARTEFATOS
# ============================================================

LOGSOURCE_BY_PROVIDER = {
    "firewall/palo-alto":                          {"product": "paloalto",    "service": "panos"},
    "firewall/cisco-asa":                          {"product": "cisco",       "service": "asa"},
    "firewall/fortinet":                           {"product": "fortinet",    "service": "fortigate"},
    "web-application-firewall/aws-waf":            {"product": "aws",         "service": "waf"},
    "web-application-firewall/imperva":            {"product": "imperva",     "service": "waf"},
    "cloud/azure":                                 {"product": "azure",       "service": "activitylogs"},
    "cloud/azure-ad":                              {"product": "azure",       "service": "signinlogs"},
    "cloud/microsoft-365":                         {"product": "m365",        "service": "officeactivity"},
    "cloud/orca-security":                         {"product": "orca",        "service": "alerts"},
    "cloud/defender-for-cloud-apps":               {"product": "m365",        "service": "mcas"},
    "identity/active-directory":                   {"product": "windows",     "service": "security"},
    "identity/defender-for-identity":              {"product": "azure",       "service": "defender-for-identity"},
    "identity/azure-ad-identity-protection":       {"product": "azure",       "service": "identity-protection"},
    "edr/crowdstrike":                             {"product": "crowdstrike", "service": "falcon"},
    "edr/microsoft-defender":                      {"product": "windows",     "service": "defender-endpoint"},
    "xdr/microsoft-defender-xdr":                  {"product": "m365",        "service": "defender-xdr"},
    "email-security/cisco-esa":                    {"product": "cisco",       "service": "esa"},
    "email-security/defender-for-office-365":      {"product": "m365",        "service": "defender-office"},
    "email-security/microsoft-exchange":           {"product": "exchange",    "service": "exchange"},
    "database/azure-sql":                          {"product": "azure",       "service": "sql"},
    "network/cisco-router":                        {"product": "cisco",       "service": "ios"},
    "network/citrix-gateway":                      {"product": "citrix",      "service": "netscaler"},
    "network/syslog-generic":                      {"product": "linux",       "service": "syslog"},
    "web-gateway/forcepoint":                      {"product": "forcepoint",  "service": "swg"},
    "monitoring/heartbeat":                        {"product": "azure",       "service": "sentinel-heartbeat"},
    "analytics/sentinel-ueba":                     {"product": "azure",       "service": "sentinel-ueba"},
    "analytics/correlation-custom":                {"product": "azure",       "service": "sentinel-custom"},
    "misc/uncategorized":                          {"product": "generic",     "service": "generic"},
}

TACTIC_TO_SIGMA_TAG = {
    "Reconnaissance":      "attack.reconnaissance",
    "ResourceDevelopment": "attack.resource_development",
    "InitialAccess":       "attack.initial_access",
    "Execution":           "attack.execution",
    "Persistence":         "attack.persistence",
    "PrivilegeEscalation": "attack.privilege_escalation",
    "DefenseEvasion":      "attack.defense_evasion",
    "CredentialAccess":    "attack.credential_access",
    "Discovery":           "attack.discovery",
    "LateralMovement":     "attack.lateral_movement",
    "Collection":          "attack.collection",
    "CommandAndControl":   "attack.command_and_control",
    "Exfiltration":        "attack.exfiltration",
    "Impact":              "attack.impact",
}


def yaml_escape(s: str) -> str:
    """Escape para uso em bloco escalar simples (single quoted)."""
    return s.replace("'", "''")


def build_sigma_yaml(meta: dict) -> str:
    """Monta YAML Sigma com KQL embedada em campo customizado."""
    ls = LOGSOURCE_BY_PROVIDER.get(meta["provider"], {"product": "generic", "service": "generic"})
    tags = []
    for t in meta["tactics"]:
        if t in TACTIC_TO_SIGMA_TAG:
            tags.append(TACTIC_TO_SIGMA_TAG[t])
    for tech in meta["techniques"]:
        tag = tech.lower().replace(".", "_")
        tags.append(f"attack.{tag}")

    # Indenta descricao em bloco
    desc_lines = meta["description_pt"].splitlines() or [""]
    desc_block = "\n".join("  " + l for l in desc_lines)

    tags_block = "\n".join(f"  - {t}" for t in tags) if tags else "  - attack.unknown"

    # KQL como bloco literal (preserva quebras)
    kql_lines = meta["query"].splitlines() or [""]
    kql_block = "\n".join("  " + l for l in kql_lines)

    # Title precisa de aspas pois comeca com '[' (token YAML de lista)
    safe_title = meta["title"].replace('"', '\\"')

    yml = f"""title: "{safe_title}"
id: {meta["uuid"]}
status: experimental
description: |
{desc_block}
author: UltimateBR-SIEM-Rules
date: {meta["date"]}
references:
  - https://attack.mitre.org/
tags:
{tags_block}
logsource:
  product: {ls["product"]}
  service: {ls["service"]}
detection:
  selection:
    # Detalhe abstrato: a logica completa esta no campo `kql` abaixo (especifico do Microsoft Sentinel).
    # Para outros SIEMs, refatore conforme a fonte de log equivalente.
    EventSource: '{ls["product"]}'
  condition: selection
fields:
  - TimeGenerated
falsepositives:
  - Atividades administrativas legitimas devem ser validadas e tunadas conforme o ambiente.
level: {SEVERITY_MAP.get(meta["severity"].lower(), "medium")}
# --------------------------------------------------------------
# Metadados operacionais (Microsoft Sentinel)
# --------------------------------------------------------------
# Recorrencia sugerida (queryFrequency): {meta["frequency_human"]}
# Janela de dados (queryPeriod / lookup): {meta["period_human"]}
# Severidade original: {SEVERITY_PT.get(meta["severity"].lower(), meta["severity"])}
# Vendor: {meta["vendor"]} | Produto: {meta["product"]}
# --------------------------------------------------------------
kql: |
{kql_block}
"""
    return yml


def build_kql_file(meta: dict) -> str:
    """Monta arquivo .kql com cabecalho rico."""
    tact = ", ".join(meta["tactics"]) or "n/a"
    tech = ", ".join(meta["techniques"]) or "n/a"

    desc_lines = meta["description_pt"].splitlines() or [""]
    desc_block = "\n".join("// " + l for l in desc_lines)

    header = f"""// ============================================================
// {meta["title"]}
// ============================================================
//
// Descricao:
{desc_block}
//
// Provider:           {meta["vendor"]} - {meta["product"]}
// Severidade:         {SEVERITY_PT.get(meta["severity"].lower(), meta["severity"])}
// MITRE Tactics:      {tact}
// MITRE Techniques:   {tech}
// Recorrencia (run):  {meta["frequency_human"]}
// Janela de dados:    {meta["period_human"]}
// Sigma equivalente:  {meta["slug"]}.yml
//
// Observacao: query anonimizada - revise nomes de watchlists, dominios
// internos e hostnames marcados com <PLACEHOLDER> antes de produtizar.
// ============================================================

"""
    return header + meta["query"] + "\n"


# ============================================================
# 9. MAIN
# ============================================================

def process(input_jsons: list[Path], output_root: Path) -> dict:
    # Combina N exports em uma unica lista, deduplicando por UUID
    seen_uuid: set[str] = set()
    data: list[dict] = []
    for ij in input_jsons:
        raw = ij.read_text(encoding="utf-8")
        loaded = json.loads(raw)
        for r in loaded:
            uid = r.get("name") or json.dumps(r.get("properties", {}), sort_keys=True)[:50]
            if uid in seen_uuid:
                continue
            seen_uuid.add(uid)
            data.append(r)
    print(f"  Total apos deduplicacao por UUID: {len(data)} regras (de {sum(len(json.loads(p.read_text(encoding='utf-8'))) for p in input_jsons)} brutas)")

    stats = {"total": 0, "by_provider": {}}
    seen_slugs: set[str] = set()

    for rule in data:
        props = rule.get("properties", {}) or {}
        display = props.get("displayName", "") or ""
        query   = props.get("query", "") or ""
        desc    = props.get("description", "") or ""
        sev     = props.get("severity", "Medium") or "Medium"
        tactics = props.get("tactics", []) or []
        techs   = props.get("techniques", []) or []
        freq    = props.get("queryFrequency", "") or ""
        period  = props.get("queryPeriod", "") or ""
        last_mod = (props.get("lastModifiedUtc", "") or "")[:10] or "2026-01-01"

        # 1. Anonimizar
        query_clean = anonymize_text(query)
        desc_clean  = anonymize_text(fix_encoding(desc))

        # 2. Classificar
        provider, vendor, product = classify(display, query)

        # 3. Traduzir descricao
        desc_pt = translate_description(desc_clean)
        if not desc_pt.strip():
            desc_pt = (
                f"Regra de deteccao para {product} ({vendor}). Detalhes da logica "
                f"estao na query KQL abaixo."
            )

        # 4. Titulo descritivo PT-BR
        title = make_title(provider, tactics, techs, desc_pt, query)

        # 5. Slug + colisao
        slug = slugify(title)
        unique_slug = slug
        i = 2
        while unique_slug in seen_slugs:
            unique_slug = f"{slug}-{i}"
            i += 1
        seen_slugs.add(unique_slug)

        # 6. UUID estavel (mantem o do Sentinel quando disponivel, senao gera)
        rule_uuid = rule.get("name") or str(uuid.uuid4())

        meta = {
            "uuid": rule_uuid,
            "title": title,
            "slug": unique_slug,
            "provider": provider,
            "vendor": vendor,
            "product": product,
            "description_pt": desc_pt,
            "severity": sev,
            "tactics": tactics,
            "techniques": techs,
            "query": query_clean,
            "frequency_human": iso8601_to_human(freq),
            "period_human": iso8601_to_human(period),
            "date": last_mod.replace("-", "/"),
        }

        # 7. Criar pasta destino e escrever 2 arquivos
        dest = output_root / provider
        dest.mkdir(parents=True, exist_ok=True)

        (dest / f"{unique_slug}.yml").write_text(build_sigma_yaml(meta), encoding="utf-8")
        (dest / f"{unique_slug}.kql").write_text(build_kql_file(meta), encoding="utf-8")

        stats["total"] += 1
        stats["by_provider"][provider] = stats["by_provider"].get(provider, 0) + 1

    return stats


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Uso: python process_sentinel.py <Scheduled.json> [<Scheduled2.json> ...] <pasta-rules>")
        sys.exit(1)

    inputs = [Path(a) for a in sys.argv[1:-1]]
    out = Path(sys.argv[-1])
    out.mkdir(parents=True, exist_ok=True)

    print(f"Inputs: {[str(p) for p in inputs]}")
    result = process(inputs, out)
    print(f"\nProcessamento concluido: {result['total']} regras geradas\n")
    print("Distribuicao por provider:")
    for k, v in sorted(result["by_provider"].items()):
        print(f"  {v:>3}  rules/{k}/")
