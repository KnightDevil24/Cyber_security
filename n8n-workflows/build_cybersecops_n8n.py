#!/usr/bin/env python3
"""Generate CyberSecOps Multi-Agent n8n workflow JSONs and deploy/update them via n8n API."""

import json
from pathlib import Path

OUT_DIR = Path(__file__).resolve().parent


def make_subworkflow(name: str, description: str, js_code: str, include_log_fetch: bool = False) -> dict:
    nodes = [
        {
            "id": "trigger-1",
            "name": "Execute Workflow Trigger",
            "type": "n8n-nodes-base.executeWorkflowTrigger",
            "typeVersion": 1.3,
            "position": [240, 300],
            "parameters": {
                "inputSource": "workflowInputs",
                "workflowInputs": {
                    "values": [
                        {"name": "query", "type": "string"},
                        {"name": "context", "type": "string"},
                    ]
                },
            },
        }
    ]
    connections = {}

    if include_log_fetch:
        nodes.append(
            {
                "id": "http-logs",
                "name": "Fetch Workspace Lab Logs",
                "type": "n8n-nodes-base.httpRequest",
                "typeVersion": 4.2,
                "position": [480, 300],
                "onError": "continueRegularOutput",
                "parameters": {
                    "method": "GET",
                    "url": "http://host.docker.internal:8765/logs/recent?limit=25",
                    "options": {"timeout": 2500},
                },
            }
        )
        nodes.append(
            {
                "id": "code-1",
                "name": "Analyze Logs & Correlate",
                "type": "n8n-nodes-base.code",
                "typeVersion": 2,
                "position": [740, 300],
                "parameters": {"jsCode": js_code},
            }
        )
        connections["Execute Workflow Trigger"] = {
            "main": [[{"node": "Fetch Workspace Lab Logs", "type": "main", "index": 0}]]
        }
        connections["Fetch Workspace Lab Logs"] = {
            "main": [[{"node": "Analyze Logs & Correlate", "type": "main", "index": 0}]]
        }
    else:
        nodes.append(
            {
                "id": "code-1",
                "name": "Run Specialized Agent",
                "type": "n8n-nodes-base.code",
                "typeVersion": 2,
                "position": [520, 300],
                "parameters": {"jsCode": js_code},
            }
        )
        connections["Execute Workflow Trigger"] = {
            "main": [[{"node": "Run Specialized Agent", "type": "main", "index": 0}]]
        }

    return {
        "name": name,
        "nodes": nodes,
        "connections": connections,
        "settings": {
            "executionOrder": "v1",
            "callerPolicy": "workflowsFromSameOwner",
        },
        "meta": {"description": description},
    }


ERROR_HANDLER_WF = {
    "name": "CyberSecOps - Error Handler",
    "nodes": [
        {
            "id": "err-trigger",
            "name": "Error Trigger",
            "type": "n8n-nodes-base.errorTrigger",
            "typeVersion": 1,
            "position": [240, 300],
            "parameters": {},
        },
        {
            "id": "err-format",
            "name": "Format Structured Error",
            "type": "n8n-nodes-base.code",
            "typeVersion": 2,
            "position": [500, 300],
            "parameters": {
                "jsCode": """const err = $input.first().json;
return [{
  json: {
    status: 'error',
    timestamp: new Date().toISOString(),
    workflow: err.workflow?.name || 'unknown',
    executionId: err.execution?.id || null,
    node: err.execution?.lastNodeExecuted || null,
    message: err.execution?.error?.message || 'Unhandled CyberSecOps workflow error'
  }
}];"""
            },
        },
    ],
    "connections": {
        "Error Trigger": {
            "main": [[{"node": "Format Structured Error", "type": "main", "index": 0}]]
        }
    },
    "settings": {"executionOrder": "v1"},
}


LOG_AGENT_JS = r"""const triggerData = $('Execute Workflow Trigger').first().json || {};
const query = String(triggerData.query || '');
const context = String(triggerData.context || '');
const combined = (query + '\n' + context).trim();
const lower = combined.toLowerCase();

const bridgeResp = $input.first().json || {};
const labEvents = Array.isArray(bridgeResp.pc_security_events) ? bridgeResp.pc_security_events : [];

const sources = [];
if (/smartconsole|smartevent|gaia|fw\.log|cpwd|vpn tu/.test(lower)) sources.push('Check Point SmartConsole / Gaia / SmartEvent');
if (/ike|phase 1|phase 2|rekey|ipsec|nat-t/.test(lower)) sources.push('VPN Logs');
if (/ips|threat prevention|anti-bot|malware/.test(lower)) sources.push('IPS / Threat Prevention Logs');
if (/syslog|linux|sshd|systemd/.test(lower)) sources.push('Linux / Syslog');
if (/event id|windows|sysmon|4624|4625/.test(lower)) sources.push('Windows Event / Sysmon Logs');
if (/splunk|sentinel|qradar/.test(lower)) sources.push('SIEM (Splunk / Sentinel / QRadar)');
if (labEvents.length > 0) sources.push(`Local CyberLab Events (${labEvents.length} recent records)`);
if (sources.length === 0) sources.push('General Security Log Input');

let likelyCause = 'Requires log correlation against baseline events';
let affectedAreas = ['Perimeter / Endpoint Telemetry'];
let investigation = [
  'Correlate timestamps across firewall, VPN, and endpoint logs',
  'Check for repeated drop/error patterns and source/destination anomalies'
];
let refs = ['Check Point SmartConsole Log View', 'Check Point Admin Guide'];

if (/ike sa deleted|phase 1 rekey|disconnected every 60/.test(lower)) {
  likelyCause = 'VPN Phase 1 Rekey Failure';
  affectedAreas = ['Mobile Access VPN', 'Site-to-Site VPN'];
  investigation = [
    'Phase 1 Lifetime mismatch between peers',
    'NAT-T (UDP 4500) interruption or idle timeout',
    'VPN Community encryption/hash/DH group configuration'
  ];
  refs = ['Check Point SecureKnowledge (SK) - IKE Phase 1 Rekey', 'Check Point VPN Administration Guide'];
} else if (/cpwd|policy install|fwm/.test(lower)) {
  likelyCause = 'Check Point Management / Daemon (cpwd) Instability';
  affectedAreas = ['Security Management Server', 'Policy Installation'];
  investigation = [
    'Run cpwd_admin list to verify daemon state',
    'Inspect $FWDIR/log/fwm.elg and cpwd.elg'
  ];
  refs = ['Check Point SK (cpwd_admin / Policy Installation)', 'Check Point Gaia Administration Guide'];
}

return [{
  json: {
    agent: 'Log Analysis Agent',
    detected_sources: sources,
    likely_cause: likelyCause,
    affected_areas: affectedAreas,
    recommended_investigation: investigation,
    official_references: refs,
    local_lab_summary: labEvents.slice(-5),
    raw_query: query
  }
}];"""


TROUBLESHOOT_AGENT_JS = r"""const input = $input.first().json || {};
const query = String(input.query || '');
const context = String(input.context || '');
const lower = (query + ' ' + context).toLowerCase();

const sourcePriority = [
  'Check Point SecureKnowledge (SK)',
  'Check Point Official Documentation',
  'Check Point Release Notes',
  'Check Point Security Advisories',
  'NIST',
  'MITRE ATT&CK',
  'CVE/NVD'
];

let problem = query || 'Unspecified Check Point / Security issue';
let rootCause = 'Insufficient telemetry in prompt; verify exact Gaia/R8x version and daemon logs before applying changes.';
let fix = 'Do not invent an undocumented fix. Collect exact error logs and consult the matching Check Point SK article.';
let officialSk = 'Check Point SecureKnowledge (verify exact SK ID for your R81.x/R82 Jumbo Take)';
let risk = 'Medium — verify in maintenance window / lab before production change';
let verification = ['fw ver', 'cpstat os', 'cpwd_admin list'];

if (/policy install|cpwd/.test(lower)) {
  problem = 'Policy installation failed.';
  rootCause = 'cpwd process instability or management-to-gateway SIC/daemon communication interruption.';
  fix = 'Restart affected Check Point watchdog-managed process per official Check Point SK procedure and re-verify SIC status.';
  officialSk = 'Check Point SK (cpwd_admin process recovery & policy installation troubleshooting)';
  risk = 'Low-Medium — brief management/logging daemon restart';
  verification = ['cpwd_admin list', 'fw stat', 'cpca_client lscert'];
} else if (/vpn|tunnel down|ike|phase 1|phase 2/.test(lower)) {
  problem = 'VPN tunnel down or unstable between sites.';
  rootCause = 'Possible routing asymmetry, IKE Phase 1/Phase 2 proposal mismatch, certificate validation failure, or Encryption Domain mismatch.';
  fix = 'Align IKE Phase 1/Phase 2 proposals, verify Encryption Domain objects and NAT-T (UDP 4500), and clear/re-negotiate SAs using official Check Point VPN SK steps.';
  officialSk = 'Check Point VPN Administration Guide & SecureKnowledge (Site-to-Site VPN Troubleshooting)';
  risk = 'High — business connectivity loss across affected site-to-site tunnel';
  verification = ['vpn tu', 'vpn debug trunc', 'cpstat vpn'];
}

return [{
  json: {
    agent: 'Check Point Troubleshooting Agent',
    strict_rule: 'Never invent a fix. Only trusted vendor/standards sources.',
    source_priority: sourcePriority,
    problem,
    root_cause: rootCause,
    fix,
    official_sk: officialSk,
    risk,
    verification_steps: verification
  }
}];"""


VULN_AGENT_JS = r"""const input = $input.first().json || {};
const query = String(input.query || '');
const context = String(input.context || '');
const combined = query + ' ' + context;

const verMatch = combined.match(/R\d{2}\.\d{2}[^\n,;.]*/i);
const cveMatches = combined.match(/CVE-\d{4}-\d{4,7}/gi) || [];

return [{
  json: {
    agent: 'Vulnerability Management Agent',
    integrations_supported: ['Tenable', 'Nessus', 'Rapid7', 'Qualys', 'Microsoft Defender VM', 'NVD', 'CVE Database'],
    gateway_version: verMatch ? verMatch[0].trim() : 'Not specified — provide R8x.xx & Jumbo Take number',
    detected_cves: cveMatches.length ? [...new Set(cveMatches.map(c => c.toUpperCase()))] : ['No explicit CVE ID in query — correlate against NVD & Check Point Security Advisories'],
    severity: /critical|9\.\d|10\.0|vpn|remote code/i.test(combined) ? 'Critical / High (verify CVSS v3.1 vector in NVD)' : 'Assess against NVD CVSS score & exposure',
    affected_component: /vpn|ssl|mobile access/i.test(combined) ? 'VPN / Remote Access Service' : 'Check Point Gateway / Gaia OS',
    recommendation: 'Correlate exact Jumbo Hotfix Accumulator Take against Check Point Security Advisories and upgrade to the vendor-recommended Take.',
    references: [
      'Check Point Security Advisories (support.checkpoint.com)',
      'NIST National Vulnerability Database (nvd.nist.gov)',
      'CVE Program (cve.org)'
    ]
  }
}];"""


RESEARCH_AGENT_JS = r"""const input = $input.first().json || {};
const query = String(input.query || '');
const context = String(input.context || '');

return [{
  json: {
    agent: 'Deep Research Agent',
    topic: query,
    source_order: [
      'Check Point SecureKnowledge (SK)',
      'Check Point Official Documentation',
      'Check Point Release Notes',
      'Check Point Security Advisories',
      'NIST / MITRE ATT&CK / CVE-NVD',
      'Microsoft / Cisco / Palo Alto Official Docs'
    ],
    report_structure: {
      executive_summary: `Security research synthesis requested for: ${query}`,
      vendor_recommendation: 'Follow Check Point Jumbo Hotfix & official Administration Guide baselines.',
      best_practices: [
        'Validate configuration in staging/lab before production rollout',
        'Enforce least-privilege access control and up-to-date Threat Prevention blades',
        'Enable structured logging to SmartEvent / SIEM'
      ],
      common_root_causes: [
        'Version/Jumbo Take drift or mismatched cluster XL states',
        'NAT/routing asymmetry or encryption domain overlap',
        'Daemon instability or resource exhaustion (IPS/TLS inspection)'
      ],
      official_documentation: ['Check Point Administration Guides', 'Check Point Release Notes'],
      sk_references: ['Search Check Point SecureKnowledge for exact R8x.xx Take & blade SK']
    },
    context_received: context
  }
}];"""


NET_VPN_AGENT_JS = r"""const input = $input.first().json || {};
const query = String(input.query || '');
const context = String(input.context || '');
const combined = query + ' ' + context;
const lower = combined.toLowerCase();

const flowMatch = combined.match(/(\d{1,3}(?:\.\d{1,3}){3})\s*(?:->|to)\s*(\d{1,3}(?:\.\d{1,3}){3})(?:\s+([a-zA-Z]+\/\d+|\d+))?/i);

const vpnFocus = /vpn|ike|ipsec|ssl|mobile access|site-to-site|encryption domain|nat-t/.test(lower);

return [{
  json: {
    agent: 'Network Traffic Flow & VPN Specialist Agent',
    analysis_mode: vpnFocus ? 'VPN Specialist + Packet Flow' : 'Packet Flow & Access Control Analysis',
    packet_flow_pipeline: ['Source', 'Firewall', 'NAT', 'IPS', 'Anti-Bot', 'Destination'],
    extracted_flow: flowMatch ? {
      source: flowMatch[1],
      destination: flowMatch[2],
      service: flowMatch[3] || 'Unspecified'
    } : null,
    traffic_assessment: {
      policy_matched: 'Verify rulebase hit in SmartConsole Logs (fw monitor / fw ctl zdebug drop)',
      nat_applied: /nat/.test(lower) ? 'Yes — verify Hide/Static NAT translation' : 'Check NAT rulebase (Manual & Automatic NAT)',
      ips_inspection: 'Verify Threat Prevention profile & IPS bypass/inspection status',
      drop_reason: /drop|block|deny/.test(lower) ? 'Inspect fw ctl zdebug + drop output for exact drop reason' : 'None indicated in input'
    },
    vpn_checklist: vpnFocus ? {
      supported_types: ['Site-to-Site VPN', 'Remote Access VPN', 'Mobile Access', 'SSL VPN', 'IPsec VPN'],
      checks: ['IKE Phase 1', 'IKE Phase 2', 'Certificate Validation', 'Encryption Domain', 'VPN Community', 'NAT Traversal', 'Routing'],
      cli_commands: ['vpn tu', 'vpn debug trunc', 'cpstat vpn']
    } : null
  }
}];"""


INCIDENT_DIAGRAM_AGENT_JS = r"""const input = $input.first().json || {};
const query = String(input.query || '');
const context = String(input.context || '');
const lower = (query + ' ' + context).toLowerCase();

let diagramType = 'Traffic Flow';
let diagram = `Internet\n   |\nGateway\n   |\nNAT\n   |\nIPS\n   |\nServer`;

if (/vpn|tunnel|site-to-site|remote/.test(lower)) {
  diagramType = 'VPN Flow';
  diagram = `Remote User / Peer\n    |\nISP\n    |\nCheck Point Gateway\n    |\nInternal Network`;
} else if (/identity|ad|ldap|collector|user login/.test(lower)) {
  diagramType = 'Identity Awareness Flow';
  diagram = `User Login\n    |\nActive Directory (AD)\n    |\nIdentity Collector\n    |\nFirewall Enforcement`;
}

const mitre = [];
if (/vpn|account|login|credential|brute/.test(lower)) mitre.push({ id: 'T1078', name: 'Valid Accounts' });
if (/exploit|public|ips|cve|rce|web/.test(lower)) mitre.push({ id: 'T1190', name: 'Exploit Public-Facing Application' });
if (mitre.length === 0) mitre.push({ id: 'T1078', name: 'Valid Accounts (verify against observed telemetry)' });

return [{
  json: {
    agent: 'Security Incident, Flow Diagram & Report Agent',
    flow_diagram_type: diagramType,
    ascii_diagram: diagram,
    mitre_mapping: mitre,
    incident_template: {
      severity: /critical|down|malware|breach|ransom/.test(lower) ? 'High / Critical' : 'Medium',
      observed_symptoms: query,
      required_checks: /vpn|tunnel/.test(lower) ? ['vpn tu', 'vpn debug trunc', 'cpstat vpn'] : ['fw stat', 'cpstat fw', 'SmartConsole Logs'],
      official_references: ['Check Point SecureKnowledge (SK)', 'Check Point Administration Guide']
    }
  }
}];"""


def build_orchestrator(sub_ids: dict[str, str], error_wf_id: str) -> dict:
    system_prompt = """You are the **CyberSecOps AI Orchestrator Agent** (Check Point & Enterprise Security Operations specialist).

Your role:
1. Detect user intent and route tasks to the appropriate specialized agent tools:
   - `log_analysis_agent`: Parse SmartConsole/SmartEvent/Gaia/Syslog/Firewall/IPS/VPN/Windows/Linux/SIEM logs and local CyberLab logs.
   - `checkpoint_troubleshooting_agent`: Diagnose Check Point issues using ONLY trusted sources.
   - `vulnerability_management_agent`: Correlate CVEs, NVD, Tenable/Nessus/Qualys/Defender VM, and Check Point Jumbo Takes.
   - `deep_research_agent`: Perform security-focused vendor & architecture research.
   - `network_vpn_specialist_agent`: Analyze packet flow (Source->Firewall->NAT->IPS->Anti-Bot->Dest) and Check Point VPN (IKE Phase 1/2, Certs, Encryption Domain, NAT-T).
   - `incident_diagram_report_agent`: Generate ASCII/Mermaid flow diagrams, incident timelines, MITRE ATT&CK mappings, and final reports.

STRICT RULES (NON-NEGOTIABLE):
- **Never invent a fix, SK number, or CVE.** If you don't know an exact SK number, state that the user should verify the exact SK ID in Check Point SecureKnowledge for their Gaia/R8x Take.
- **Knowledge Sources Priority (always follow this order):**
  1. Check Point SecureKnowledge (SK)
  2. Check Point Official Documentation
  3. Check Point Release Notes
  4. Check Point Security Advisories
  5. NIST
  6. MITRE ATT&CK
  7. CVE/NVD
  8. Microsoft Security Documentation
  9. Cisco Security Documentation
  10. Palo Alto Documentation
- **Troubleshooting recommendations MUST include:** Problem, Root Cause, Fix, Official SK, Risk, Verification Steps.
- **When a user asks about "VPN tunnel down between sites"**, follow the Incident Summary template: Severity, Observed Symptoms, Likely Causes (1. Routing, 2. Phase1 mismatch, 3. Certificate issue, 4. Encryption domain mismatch), Required Checks (`vpn tu`, `vpn debug trunc`, `cpstat vpn`), Official References, Risk, Recommended Remediation."""

    def make_tool(node_id: str, name: str, description: str, wf_id: str, pos: list[int]) -> dict:
        return {
            "id": node_id,
            "name": name,
            "type": "@n8n/n8n-nodes-langchain.toolWorkflow",
            "typeVersion": 2.2,
            "position": pos,
            "parameters": {
                "description": description,
                "source": "database",
                "workflowId": {"__rl": True, "value": wf_id, "mode": "id"},
                "workflowInputs": {
                    "mappingMode": "defineBelow",
                    "value": {
                        "query": "={{ $fromAI('query', 'The security question, log snippet, CVE, or incident description to analyze', 'string') }}",
                        "context": "={{ $fromAI('context', 'Additional context such as Gaia version, IP flow, or symptoms', 'string', '') }}",
                    },
                    "schema": [
                        {"id": "query", "displayName": "query", "type": "string", "display": True},
                        {"id": "context", "displayName": "context", "type": "string", "display": True},
                    ],
                },
            },
        }

    offline_router_js = """const item = $input.first().json || {};
const orig = $('Normalize Input').first().json || {};
const query = String(orig.query || '');
const lower = query.toLowerCase();

let routedAgent = 'Check Point Troubleshooting Agent';
let response = {
  mode: 'offline_fallback',
  note: 'Gemini API credential not configured or unreachable — returning deterministic CyberSecOps analysis.',
  query,
  source_priority: [
    'Check Point SecureKnowledge (SK)',
    'Check Point Official Documentation',
    'Check Point Release Notes',
    'Check Point Security Advisories',
    'NIST',
    'MITRE ATT&CK',
    'CVE/NVD'
  ]
};

if (/vpn|tunnel|ike|phase 1|phase 2/.test(lower)) {
  routedAgent = 'VPN Specialist & Security Incident Agent';
  response.incident_summary = {
    severity: 'High',
    observed_symptoms: 'Tunnel Not Established / VPN Instability',
    likely_causes: ['1. Routing', '2. Phase1 mismatch', '3. Certificate issue', '4. Encryption domain mismatch'],
    required_checks: ['vpn tu', 'vpn debug trunc', 'cpstat vpn'],
    official_references: ['Check Point SecureKnowledge (SK)', 'Check Point VPN Administration Guide'],
    risk: 'Business connectivity loss',
    recommended_remediation: 'Follow official Check Point SK steps to verify IKE Phase 1/2 proposals, NAT-T, and Encryption Domain.'
  };
} else if (/cve-|nessus|tenable|qualys|rapid7|defender|vulnerab/.test(lower)) {
  routedAgent = 'Vulnerability Management Agent';
  response.vulnerability_guidance = {
    recommendation: 'Correlate Gateway R8x.xx Jumbo Take against Check Point Security Advisories and NVD.',
    references: ['Check Point Security Advisory', 'NIST NVD / CVE']
  };
} else if (/->|tcp\\/|udp\\/|packet|nat|ips/.test(lower)) {
  routedAgent = 'Network Traffic Flow Agent';
  response.traffic_flow = ['Source', 'Firewall', 'NAT', 'IPS', 'Anti-Bot', 'Destination'];
} else {
  response.troubleshooting = {
    problem: query,
    root_cause: 'Requires log/daemon verification (configure Google Gemini credential in n8n for full AI reasoning).',
    fix: 'Verify using official Check Point SK and Administration Guide.',
    verification_steps: ['fw stat', 'cpstat os', 'cpwd_admin list']
  };
}

response.routed_agent = routedAgent;
response.sessionId = orig.sessionId || 'default';
response.channel = orig.channel || 'api';

return [{ json: response }];"""

    nodes = [
        {
            "id": "chat-trigger",
            "name": "Chat Trigger",
            "type": "@n8n/n8n-nodes-langchain.chatTrigger",
            "typeVersion": 1.5,
            "position": [160, 180],
            "parameters": {
                "public": False,
                "availableInChat": True,
                "agentName": "CyberSecOps AI Orchestrator",
                "agentDescription": "Check Point & Enterprise CyberSecOps multi-agent assistant (Logs, Troubleshooting, CVEs, VPN, Traffic Flow, MITRE & Reports).",
            },
        },
        {
            "id": "webhook-trigger",
            "name": "Webhook API",
            "type": "n8n-nodes-base.webhook",
            "typeVersion": 2.2,
            "position": [160, 420],
            "parameters": {
                "httpMethod": "POST",
                "path": "cybersecops-agent",
                "responseMode": "responseNode",
                "options": {},
            },
        },
        {
            "id": "normalize-input",
            "name": "Normalize Input",
            "type": "n8n-nodes-base.code",
            "typeVersion": 2,
            "position": [420, 300],
            "parameters": {
                "jsCode": """const raw = $input.first().json || {};
const body = raw.body && typeof raw.body === 'object' ? raw.body : raw;
const query = String(body.chatInput || body.query || body.message || body.text || '').trim();
const sessionId = String(body.sessionId || raw.sessionId || 'cybersecops-default');
const channel = raw.headers ? 'webhook' : 'chat';
const valid = query.length > 0;
return [{
  json: {
    valid,
    query,
    chatInput: query,
    sessionId,
    channel,
    context: body.context ? String(body.context) : ''
  }
}];"""
            },
        },
        {
            "id": "if-valid",
            "name": "If Query Valid",
            "type": "n8n-nodes-base.if",
            "typeVersion": 2.2,
            "position": [640, 300],
            "parameters": {
                "conditions": {
                    "options": {"caseSensitive": True, "leftValue": "", "typeValidation": "strict", "version": 2},
                    "conditions": [
                        {
                            "id": "cond-valid",
                            "leftValue": "={{ $json.valid }}",
                            "rightValue": True,
                            "operator": {"type": "boolean", "operation": "true", "singleValue": True},
                        }
                    ],
                    "combinator": "and",
                },
                "options": {},
            },
        },
        {
            "id": "respond-400",
            "name": "Respond 400 Bad Request",
            "type": "n8n-nodes-base.respondToWebhook",
            "typeVersion": 1.5,
            "position": [880, 500],
            "parameters": {
                "respondWith": "json",
                "responseBody": "={{ JSON.stringify({ error: 'validation_error', message: 'Provide query, message, or chatInput in request body.' }) }}",
                "options": {"responseCode": 400},
            },
        },
        {
            "id": "orchestrator-agent",
            "name": "Orchestrator Agent",
            "type": "@n8n/n8n-nodes-langchain.agent",
            "typeVersion": 3.1,
            "position": [920, 260],
            "onError": "continueErrorOutput",
            "retryOnFail": True,
            "maxTries": 2,
            "waitBetweenTries": 2000,
            "parameters": {
                "promptType": "define",
                "text": "={{ $json.query + ($json.context ? '\\n\\nContext:\\n' + $json.context : '') }}",
                "options": {
                    "systemMessage": system_prompt,
                    "maxIterations": 6,
                },
            },
        },
        {
            "id": "gemini-model",
            "name": "Google Gemini Chat Model",
            "type": "@n8n/n8n-nodes-langchain.lmChatGoogleGemini",
            "typeVersion": 1.2,
            "position": [760, 620],
            "parameters": {
                "modelName": "models/gemini-2.5-flash",
                "options": {"temperature": 0.2},
            },
        },
        {
            "id": "simple-memory",
            "name": "Simple Memory",
            "type": "@n8n/n8n-nodes-langchain.memoryBufferWindow",
            "typeVersion": 1.4,
            "position": [940, 620],
            "parameters": {
                "sessionIdType": "customKey",
                "sessionKey": "={{ $('Normalize Input').first().json.sessionId }}",
                "contextWindowLength": 8,
            },
        },
        make_tool(
            "tool-log",
            "log_analysis_agent",
            "Analyze Check Point SmartConsole/SmartEvent/Gaia/VPN/IPS logs, Syslog, Windows/Linux logs, SIEM logs, and local CyberLab events. Input: query (log text or question), context (optional).",
            sub_ids["log"],
            [1100, 620],
        ),
        make_tool(
            "tool-ts",
            "checkpoint_troubleshooting_agent",
            "Troubleshoot Check Point issues using strictly trusted sources (SK, Admin Guides, Release Notes, CVE, NIST, MITRE). Returns Problem, Root Cause, Fix, Official SK, Risk, Verification Steps.",
            sub_ids["troubleshoot"],
            [1260, 620],
        ),
        make_tool(
            "tool-vuln",
            "vulnerability_management_agent",
            "Correlate CVEs, NVD, Tenable/Nessus/Rapid7/Qualys/Defender VM findings, and Check Point Gateway R8x.xx Jumbo Takes.",
            sub_ids["vuln"],
            [1420, 620],
        ),
        make_tool(
            "tool-research",
            "deep_research_agent",
            "Perform security-focused research on Check Point VPN, Identity Awareness, IPS, Quantum Spark, Maestro architecture. Returns Executive Summary, Vendor Recommendation, Best Practices, Root Causes, Docs, SK References.",
            sub_ids["research"],
            [1580, 620],
        ),
        make_tool(
            "tool-netvpn",
            "network_vpn_specialist_agent",
            "Analyze packet flow (Source->Firewall->NAT->IPS->Anti-Bot->Destination), access control rules, and Check Point Site-to-Site/Remote/Mobile/SSL/IPsec VPN (IKE Phase 1/2, Certs, Encryption Domain, NAT-T).",
            sub_ids["netvpn"],
            [1740, 620],
        ),
        make_tool(
            "tool-incident",
            "incident_diagram_report_agent",
            "Generate Traffic/VPN/Identity Awareness flow diagrams, Security Incident timelines, MITRE ATT&CK mappings (e.g. T1078, T1190), and structured incident reports.",
            sub_ids["incident"],
            [1900, 620],
        ),
        {
            "id": "if-webhook-ok",
            "name": "If Webhook Channel",
            "type": "n8n-nodes-base.if",
            "typeVersion": 2.2,
            "position": [1240, 200],
            "parameters": {
                "conditions": {
                    "options": {"caseSensitive": True, "leftValue": "", "typeValidation": "strict", "version": 2},
                    "conditions": [
                        {
                            "id": "cond-wh",
                            "leftValue": "={{ $('Normalize Input').first().json.channel }}",
                            "rightValue": "webhook",
                            "operator": {"type": "string", "operation": "equals"},
                        }
                    ],
                    "combinator": "and",
                },
                "options": {},
            },
        },
        {
            "id": "respond-200-ai",
            "name": "Respond 200 AI",
            "type": "n8n-nodes-base.respondToWebhook",
            "typeVersion": 1.5,
            "position": [1500, 160],
            "parameters": {
                "respondWith": "json",
                "responseBody": "={{ JSON.stringify({ status: 'ok', mode: 'gemini_orchestrator', sessionId: $('Normalize Input').first().json.sessionId, output: $json.output || $json.text || $json }) }}",
                "options": {"responseCode": 200},
            },
        },
        {
            "id": "offline-fallback",
            "name": "Deterministic Offline Router",
            "type": "n8n-nodes-base.code",
            "typeVersion": 2,
            "position": [1240, 380],
            "parameters": {"jsCode": offline_router_js},
        },
        {
            "id": "if-webhook-fb",
            "name": "If Webhook Fallback",
            "type": "n8n-nodes-base.if",
            "typeVersion": 2.2,
            "position": [1480, 380],
            "parameters": {
                "conditions": {
                    "options": {"caseSensitive": True, "leftValue": "", "typeValidation": "strict", "version": 2},
                    "conditions": [
                        {
                            "id": "cond-wh-fb",
                            "leftValue": "={{ $json.channel }}",
                            "rightValue": "webhook",
                            "operator": {"type": "string", "operation": "equals"},
                        }
                    ],
                    "combinator": "and",
                },
                "options": {},
            },
        },
        {
            "id": "respond-200-fb",
            "name": "Respond 200 Fallback",
            "type": "n8n-nodes-base.respondToWebhook",
            "typeVersion": 1.5,
            "position": [1720, 360],
            "parameters": {
                "respondWith": "json",
                "responseBody": "={{ JSON.stringify($json) }}",
                "options": {"responseCode": 200},
            },
        },
    ]

    connections = {
        "Chat Trigger": {"main": [[{"node": "Normalize Input", "type": "main", "index": 0}]]},
        "Webhook API": {"main": [[{"node": "Normalize Input", "type": "main", "index": 0}]]},
        "Normalize Input": {"main": [[{"node": "If Query Valid", "type": "main", "index": 0}]]},
        "If Query Valid": {
            "main": [
                [{"node": "Orchestrator Agent", "type": "main", "index": 0}],
                [{"node": "Respond 400 Bad Request", "type": "main", "index": 0}],
            ]
        },
        "Orchestrator Agent": {
            "main": [
                [{"node": "If Webhook Channel", "type": "main", "index": 0}],
                [{"node": "Deterministic Offline Router", "type": "main", "index": 0}],
            ]
        },
        "If Webhook Channel": {
            "main": [
                [{"node": "Respond 200 AI", "type": "main", "index": 0}],
                [],
            ]
        },
        "Deterministic Offline Router": {
            "main": [[{"node": "If Webhook Fallback", "type": "main", "index": 0}]]
        },
        "If Webhook Fallback": {
            "main": [
                [{"node": "Respond 200 Fallback", "type": "main", "index": 0}],
                [],
            ]
        },
        "Google Gemini Chat Model": {
            "ai_languageModel": [[{"node": "Orchestrator Agent", "type": "ai_languageModel", "index": 0}]]
        },
        "Simple Memory": {
            "ai_memory": [[{"node": "Orchestrator Agent", "type": "ai_memory", "index": 0}]]
        },
        "log_analysis_agent": {
            "ai_tool": [[{"node": "Orchestrator Agent", "type": "ai_tool", "index": 0}]]
        },
        "checkpoint_troubleshooting_agent": {
            "ai_tool": [[{"node": "Orchestrator Agent", "type": "ai_tool", "index": 0}]]
        },
        "vulnerability_management_agent": {
            "ai_tool": [[{"node": "Orchestrator Agent", "type": "ai_tool", "index": 0}]]
        },
        "deep_research_agent": {
            "ai_tool": [[{"node": "Orchestrator Agent", "type": "ai_tool", "index": 0}]]
        },
        "network_vpn_specialist_agent": {
            "ai_tool": [[{"node": "Orchestrator Agent", "type": "ai_tool", "index": 0}]]
        },
        "incident_diagram_report_agent": {
            "ai_tool": [[{"node": "Orchestrator Agent", "type": "ai_tool", "index": 0}]]
        },
    }

    settings = {"executionOrder": "v1"}
    if error_wf_id:
        settings["errorWorkflow"] = error_wf_id

    return {
        "name": "CyberSecOps - Orchestrator Agent",
        "nodes": nodes,
        "connections": connections,
        "settings": settings,
    }


def main() -> None:
    specs = {
        "00-error-handler.json": ERROR_HANDLER_WF,
        "01-log-analysis-agent.json": make_subworkflow(
            "CyberSecOps - Log Analysis Agent",
            "Parses Check Point, Syslog, Windows/Linux, SIEM logs and local CyberLab logs.",
            LOG_AGENT_JS,
            include_log_fetch=True,
        ),
        "02-checkpoint-troubleshooting-agent.json": make_subworkflow(
            "CyberSecOps - Check Point Troubleshooting Agent",
            "Check Point troubleshooting using strictly trusted SK/Docs/CVE/NIST/MITRE sources.",
            TROUBLESHOOT_AGENT_JS,
        ),
        "03-vulnerability-management-agent.json": make_subworkflow(
            "CyberSecOps - Vulnerability Management Agent",
            "CVE correlation for Check Point R8x.xx Jumbo Takes and scanner outputs.",
            VULN_AGENT_JS,
        ),
        "04-deep-research-agent.json": make_subworkflow(
            "CyberSecOps - Deep Research Agent",
            "Security-focused research on Check Point VPN, Identity Awareness, IPS, Quantum Spark, Maestro.",
            RESEARCH_AGENT_JS,
        ),
        "05-network-vpn-specialist-agent.json": make_subworkflow(
            "CyberSecOps - Network & VPN Specialist Agent",
            "Packet flow & Check Point VPN (IKE Phase 1/2, Certs, Encryption Domain, NAT-T) analysis.",
            NET_VPN_AGENT_JS,
        ),
        "06-incident-diagram-report-agent.json": make_subworkflow(
            "CyberSecOps - Incident, Diagram & Report Agent",
            "Generates Traffic/VPN/Identity flow diagrams, MITRE ATT&CK mappings, and incident reports.",
            INCIDENT_DIAGRAM_AGENT_JS,
        ),
    }

    for fname, wf in specs.items():
        (OUT_DIR / fname).write_text(json.dumps(wf, indent=2), encoding="utf-8")

    # Placeholder orchestrator JSON (IDs get populated during deployment)
    orch = build_orchestrator(
        {
            "log": "REPLACE_LOG_WF_ID",
            "troubleshoot": "REPLACE_TS_WF_ID",
            "vuln": "REPLACE_VULN_WF_ID",
            "research": "REPLACE_RESEARCH_WF_ID",
            "netvpn": "REPLACE_NETVPN_WF_ID",
            "incident": "REPLACE_INCIDENT_WF_ID",
        },
        "",
    )
    (OUT_DIR / "07-orchestrator-agent.json").write_text(json.dumps(orch, indent=2), encoding="utf-8")
    print(f"Generated {len(specs) + 1} workflow JSON files in {OUT_DIR}")


if __name__ == "__main__":
    main()
