"""MITRE ATT&CK (Enterprise) techniques relevant to Azure / Entra ID / Microsoft 365 / Windows.

A focused subset, so the coverage map shows the gaps that matter for a Microsoft
cloud estate. Each technique is listed under its primary tactic.
"""

TACTICS = [
    ("initial_access", "Initial Access"),
    ("execution", "Execution"),
    ("persistence", "Persistence"),
    ("privilege_escalation", "Privilege Escalation"),
    ("defense_evasion", "Defense Evasion"),
    ("credential_access", "Credential Access"),
    ("discovery", "Discovery"),
    ("lateral_movement", "Lateral Movement"),
    ("collection", "Collection"),
    ("exfiltration", "Exfiltration"),
    ("impact", "Impact"),
]

TECHNIQUES: dict[str, tuple[str, str]] = {
    # id: (name, primary tactic)
    "T1078.004": ("Valid Accounts: Cloud Accounts", "initial_access"),
    "T1566": ("Phishing", "initial_access"),
    "T1199": ("Trusted Relationship", "initial_access"),
    "T1059.001": ("PowerShell", "execution"),
    "T1059.009": ("Cloud API", "execution"),
    "T1651": ("Cloud Administration Command", "execution"),
    "T1098.001": ("Additional Cloud Credentials", "persistence"),
    "T1098": ("Account Manipulation", "persistence"),
    "T1136.003": ("Create Account: Cloud Account", "persistence"),
    "T1098.003": ("Additional Cloud Roles", "privilege_escalation"),
    "T1484.002": ("Trust Modification", "privilege_escalation"),
    "T1562.008": ("Disable or Modify Cloud Logs", "defense_evasion"),
    "T1562.007": ("Disable or Modify Cloud Firewall", "defense_evasion"),
    "T1556.009": ("Conditional Access Policies", "defense_evasion"),
    "T1550.001": ("Application Access Token", "defense_evasion"),
    "T1070": ("Indicator Removal", "defense_evasion"),
    "T1110.003": ("Password Spraying", "credential_access"),
    "T1621": ("Multi-Factor Authentication Request Generation", "credential_access"),
    "T1003.001": ("LSASS Memory", "credential_access"),
    "T1552": ("Unsecured Credentials", "credential_access"),
    "T1528": ("Steal Application Access Token", "credential_access"),
    "T1606.002": ("SAML Tokens", "credential_access"),
    "T1087.004": ("Account Discovery: Cloud Account", "discovery"),
    "T1580": ("Cloud Infrastructure Discovery", "discovery"),
    "T1526": ("Cloud Service Discovery", "discovery"),
    "T1021.001": ("Remote Desktop Protocol", "lateral_movement"),
    "T1114.003": ("Email Forwarding Rule", "collection"),
    "T1530": ("Data from Cloud Storage", "collection"),
    "T1537": ("Transfer Data to Cloud Account", "exfiltration"),
    "T1567": ("Exfiltration Over Web Service", "exfiltration"),
    "T1485": ("Data Destruction", "impact"),
    "T1490": ("Inhibit System Recovery", "impact"),
    "T1496": ("Resource Hijacking", "impact"),
}
