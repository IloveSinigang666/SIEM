// Package attack provides the MITRE ATT&CK technique catalog and coverage
// computation used by the matrix view.
package attack

// Technique is one entry of the built-in catalog (a curated baseline of the
// most common enterprise techniques; rules may reference others, which are
// reported separately as unmapped).
type Technique struct {
	ID     string
	Name   string
	Tactic string // canonical tactic key
}

// TacticKeys is the display order of enterprise tactics.
var TacticKeys = []string{
	"initial-access", "execution", "persistence", "privilege-escalation",
	"defense-evasion", "credential-access", "discovery", "lateral-movement",
	"collection", "command-and-control", "exfiltration", "impact",
}

var TacticNames = map[string]string{
	"initial-access": "Initial Access", "execution": "Execution",
	"persistence": "Persistence", "privilege-escalation": "Privilege Escalation",
	"defense-evasion": "Defense Evasion", "credential-access": "Credential Access",
	"discovery": "Discovery", "lateral-movement": "Lateral Movement",
	"collection": "Collection", "command-and-control": "Command and Control",
	"exfiltration": "Exfiltration", "impact": "Impact",
}

// Catalog is the technique baseline rendered in the matrix.
var Catalog = []Technique{
	// Initial Access
	{ID: "T1078", Name: "Valid Accounts", Tactic: "initial-access"},
	{ID: "T1190", Name: "Exploit Public-Facing Application", Tactic: "initial-access"},
	{ID: "T1566", Name: "Phishing", Tactic: "initial-access"},
	{ID: "T1133", Name: "External Remote Services", Tactic: "initial-access"},
	{ID: "T1195", Name: "Supply Chain Compromise", Tactic: "initial-access"},
	{ID: "T1199", Name: "Trusted Relationship", Tactic: "initial-access"},
	// Execution
	{ID: "T1059.001", Name: "PowerShell", Tactic: "execution"},
	{ID: "T1204", Name: "User Execution", Tactic: "execution"},
	{ID: "T1053", Name: "Scheduled Task/Job", Tactic: "execution"},
	{ID: "T1106", Name: "Native API", Tactic: "execution"},
	// Persistence
	{ID: "T1543.003", Name: "Windows Service", Tactic: "persistence"},
	{ID: "T1136", Name: "Create Account", Tactic: "persistence"},
	{ID: "T1505.003", Name: "Web Shell", Tactic: "persistence"},
	{ID: "T1547.001", Name: "Registry Run Keys / Startup Folder", Tactic: "persistence"},
	{ID: "T1574", Name: "Hijack Execution Flow", Tactic: "persistence"},
	// Privilege Escalation
	{ID: "T1055", Name: "Process Injection", Tactic: "privilege-escalation"},
	{ID: "T1548", Name: "Abuse Elevation Control Mechanism", Tactic: "privilege-escalation"},
	{ID: "T1068", Name: "Exploitation for Privilege Escalation", Tactic: "privilege-escalation"},
	{ID: "T1134", Name: "Access Token Manipulation", Tactic: "privilege-escalation"},
	// Defense Evasion
	{ID: "T1070", Name: "Indicator Removal", Tactic: "defense-evasion"},
	{ID: "T1027", Name: "Obfuscated Files or Information", Tactic: "defense-evasion"},
	{ID: "T1036", Name: "Masquerading", Tactic: "defense-evasion"},
	{ID: "T1562", Name: "Impair Defenses", Tactic: "defense-evasion"},
	{ID: "T1218", Name: "System Binary Proxy Execution", Tactic: "defense-evasion"},
	// Credential Access
	{ID: "T1110", Name: "Brute Force", Tactic: "credential-access"},
	{ID: "T1110.001", Name: "Password Guessing", Tactic: "credential-access"},
	{ID: "T1003.001", Name: "LSASS Memory", Tactic: "credential-access"},
	{ID: "T1550.002", Name: "Pass the Hash", Tactic: "credential-access"},
	{ID: "T1555", Name: "Credentials from Password Stores", Tactic: "credential-access"},
	{ID: "T1539", Name: "Steal Web Session Cookie", Tactic: "credential-access"},
	// Discovery
	{ID: "T1046", Name: "Network Service Discovery", Tactic: "discovery"},
	{ID: "T1087", Name: "Account Discovery", Tactic: "discovery"},
	{ID: "T1082", Name: "System Information Discovery", Tactic: "discovery"},
	{ID: "T1018", Name: "Remote System Discovery", Tactic: "discovery"},
	{ID: "T1069", Name: "Permission Groups Discovery", Tactic: "discovery"},
	// Lateral Movement
	{ID: "T1021.001", Name: "Remote Desktop Protocol", Tactic: "lateral-movement"},
	{ID: "T1021.002", Name: "SMB / Admin Shares", Tactic: "lateral-movement"},
	{ID: "T1550", Name: "Use Alternate Authentication Material", Tactic: "lateral-movement"},
	{ID: "T1570", Name: "Lateral Tool Transfer", Tactic: "lateral-movement"},
	// Collection
	{ID: "T1005", Name: "Data from Local System", Tactic: "collection"},
	{ID: "T1560", Name: "Archive Collected Data", Tactic: "collection"},
	{ID: "T1114", Name: "Email Collection", Tactic: "collection"},
	{ID: "T1074", Name: "Data Staged", Tactic: "collection"},
	// Command and Control
	{ID: "T1071.001", Name: "Web Protocols", Tactic: "command-and-control"},
	{ID: "T1572", Name: "DNS Tunneling", Tactic: "command-and-control"},
	{ID: "T1571", Name: "Non-Standard Port", Tactic: "command-and-control"},
	{ID: "T1105", Name: "Ingress Tool Transfer", Tactic: "command-and-control"},
	{ID: "T1219", Name: "Remote Access Software", Tactic: "command-and-control"},
	// Exfiltration
	{ID: "T1041", Name: "Exfiltration Over C2 Channel", Tactic: "exfiltration"},
	{ID: "T1048", Name: "Exfiltration Over Alternative Protocol", Tactic: "exfiltration"},
	{ID: "T1567.002", Name: "Exfiltration to Cloud Storage", Tactic: "exfiltration"},
	{ID: "T1029", Name: "Scheduled Transfer", Tactic: "exfiltration"},
	// Impact
	{ID: "T1486", Name: "Data Encrypted for Impact", Tactic: "impact"},
	{ID: "T1489", Name: "Service Stop", Tactic: "impact"},
	{ID: "T1485", Name: "Data Destruction", Tactic: "impact"},
	{ID: "T1499", Name: "Endpoint Denial of Service", Tactic: "impact"},
	{ID: "T1531", Name: "Account Access Removal", Tactic: "impact"},
}
