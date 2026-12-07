"""
Windows & System Log Threat Detection Engine for AI SOC Assistant.

Supports:
  - Windows Event Log binary files (.evtx)
  - Windows Event CSV exports (.csv)
  - Windows Event JSON / Winlogbeat / Sysmon logs (.json, .jsonl)
  - Windows Event XML exports (.xml)
  - Windows text logs, Event Viewer text exports, and Syslog (.log, .txt)

Capabilities:
  - 45+ MITRE ATT&CK aligned threat detection rules (T1110, T1059, T1003, T1070, T1543, T1053, T1021, etc.)
  - Command-line and LOLBin behavioral inspection (certutil, bitsadmin, mshta, powershell, vssadmin, etc.)
  - Credential Dumping & LSASS inspection (Mimikatz, procdump, comsvcs.dll)
  - Brute Force & Password Spraying stateful correlation
  - Defense Evasion & Anti-Forensics detection (Event IDs 1102, 104, 1100, 4719, 7036)
  - Correlated Multi-Stage Attack Chains (e.g. Brute Force -> Admin Login -> Process Creation -> Service Install -> Log Wiped)
  - Quantitative Threat Scoring (0-100) & Actionable SOC Analyst Recommendations
"""

import csv
import io
import json
import os
import re
import tempfile
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union


# =============================================================================
# DATA STRUCTURES
# =============================================================================

@dataclass
class NormalizedEvent:
    record_id: int = 0
    event_id: str = "Unknown"
    timestamp: str = ""
    channel: str = ""
    provider: str = ""
    level: str = "Information"
    computer: str = ""
    user: str = ""
    target_user: str = ""
    process_name: str = ""
    command_line: str = ""
    parent_process: str = ""
    ip_address: str = ""
    workstation: str = ""
    logon_type: str = ""
    status_code: str = ""
    service_name: str = ""
    message: str = ""
    raw_text: str = ""
    extra: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ThreatFinding:
    rule_id: str
    title: str
    severity: str  # Critical, High, Medium, Low, Informational
    mitre_technique: str
    mitre_name: str
    description: str
    record_id: int
    event_id: str
    timestamp: str
    computer: str
    user: str
    evidence: str
    recommendation: str


# =============================================================================
# DETECTION RULES & CONSTANTS
# =============================================================================

# Known suspicious LOLBins and command-line execution patterns
LOLBIN_RULES = [
    {
        "pattern": r"(powershell|pwsh)(\.exe)?\s+.*(-enc|-encodedcommand|-e\s+)[A-Za-z0-9+/=]{10,}",
        "name": "Encoded PowerShell Command Execution",
        "severity": "High",
        "mitre_id": "T1059.001",
        "mitre_name": "Command and Scripting Interpreter: PowerShell",
        "desc": "PowerShell executed with Base64 encoded payload, commonly used to evade string-based detection.",
        "rec": "Decode and analyze the Base64 script payload. Check parent process and network connections.",
    },
    {
        "pattern": r"(powershell|pwsh)(\.exe)?\s+.*(-w(indowstyle)?\s+h(idden)?|-nop(rofile)?|-exec(utionpolicy)?\s+bypass)",
        "name": "Stealthy PowerShell Execution Flags",
        "severity": "Medium",
        "mitre_id": "T1059.001",
        "mitre_name": "Command and Scripting Interpreter: PowerShell",
        "desc": "PowerShell launched with hidden window, execution policy bypass, or no-profile switches.",
        "rec": "Review script block logs (Event ID 4104) to inspect executed cmdlets and arguments.",
    },
    {
        "pattern": (
            r"(downloadstring|downloadfile|invoke-webrequest|iwr|bitstransfer|"
            r"(?:curl|wget)(?:\.exe)?\s+.*(?:https?://|ftp://).*(?:-[a-zA-Z]*[oO]\b|--output\b|>\s*|\|\s*(?:powershell|pwsh|cmd|iex|sh|bash)|\.(?:exe|dll|ps1|bat|vbs|hta|scr|bin|sh|py))|"
            r"(?:curl|wget)(?:\.exe)?\s+.*(?:-[a-zA-Z]*[oO]\b|--output\b)\s+\S+\s+.*(?:https?://|ftp://)|"
            r"(?:curl|wget)(?:\.exe)?\s+.*(?:https?://|ftp://).*\|\s*(?:powershell|pwsh|cmd|iex|sh|bash))"
        ),
        "name": "Download Cradle / Ingress Tool Transfer",
        "severity": "High",
        "mitre_id": "T1105",
        "mitre_name": "Ingress Tool Transfer",
        "desc": "Remote file download or ingress transfer attempted via WebRequest, DownloadString, BITS, or staging tool (curl/wget).",
        "rec": "Isolate the endpoint. Check egress firewall logs for downloaded domains/IPs.",
    },
    {
        "pattern": r"(iex\s+|invoke-expression|frombase64string|\[system\.reflection\.assembly\]::load)",
        "name": "In-Memory Script Execution / Injection",
        "severity": "High",
        "mitre_id": "T1059.001",
        "mitre_name": "Command and Scripting Interpreter: PowerShell",
        "desc": "In-memory dynamic code execution or assembly reflection, typical of fileless malware.",
        "rec": "Capture memory dump of the PowerShell process and inspect loaded modules.",
    },
    {
        "pattern": r"(amsiutils|amsiinitfailed|\[ref\]\.assembly\.gettype\(.*amsi)",
        "name": "AMSI Security Bypass Attempt",
        "severity": "Critical",
        "mitre_id": "T1562.001",
        "mitre_name": "Impair Defenses: Disable or Modify Tools",
        "desc": "Attempt to disable Antimalware Scan Interface (AMSI) in PowerShell memory.",
        "rec": "Immediately isolate host; attacker is actively preparing to execute secondary payloads.",
    },
    {
        "pattern": r"(vssadmin(\.exe)?\s+delete\s+shadows|wmic(\.exe)?\s+shadowcopy\s+delete|wbadmin(\.exe)?\s+delete\s+catalog)",
        "name": "Volume Shadow Copy Deletion (Ransomware Activity)",
        "severity": "Critical",
        "mitre_id": "T1490",
        "mitre_name": "Inhibit System Recovery",
        "desc": "Shadow copies or system recovery catalogs deleted. High-probability precursor to ransomware encryption.",
        "rec": "CRITICAL: Immediately isolate host from network! Check for active encryption and ransom notes.",
    },
    {
        "pattern": r"bcdedit(\.exe)?\s+.*(bootstatuspolicy\s+ignoreallfailures|recoveryenabled\s+no)",
        "name": "Windows Recovery Mode Disabled",
        "severity": "High",
        "mitre_id": "T1490",
        "mitre_name": "Inhibit System Recovery",
        "desc": "Boot recovery disabled to prevent recovery after system tampering or ransomware execution.",
        "rec": "Inspect parent process tree and audit recent disk modifications.",
    },
    {
        "pattern": r"certutil(\.exe)?\s+.*(-urlcache|-split|-f\s+http)",
        "name": "Certutil LOLBin Download / Ingress Transfer",
        "severity": "High",
        "mitre_id": "T1105",
        "mitre_name": "Ingress Tool Transfer / LOLBins",
        "desc": "Certutil utility abused to download arbitrary files from an external HTTP/HTTPS server.",
        "rec": "Block the remote URL on proxy/firewall and analyze the downloaded file.",
    },
    {
        "pattern": r"bitsadmin(\.exe)?\s+.*(/transfer|/create|/addfile)",
        "name": "BITSAdmin Tool Transfer / Persistence",
        "severity": "Medium",
        "mitre_id": "T1197",
        "mitre_name": "BITS Jobs",
        "desc": "BITSAdmin utility used to stage or download remote files in the background.",
        "rec": "Inspect BITS queue using 'Get-BitsTransfer' and remove unauthorized jobs.",
    },
    {
        "pattern": r"mshta(\.exe)?\s+.*(javascript:|vbscript:|http[s]?://)",
        "name": "Mshta Suspicious Script / Remote Execution",
        "severity": "High",
        "mitre_id": "T1218.005",
        "mitre_name": "System Binary Proxy Execution: Mshta",
        "desc": "Mshta proxy execution using inline script or remote .hta payload to bypass application whitelisting.",
        "rec": "Terminate process tree, block referenced URLs, and review browser/office download history.",
    },
    {
        "pattern": r"regsvr32(\.exe)?\s+.*(/s\s+)?(/u\s+)?/i:http[s]?://.*scrobj\.dll",
        "name": "Regsvr32 Squiblydoo Remote Scriptlet",
        "severity": "Critical",
        "mitre_id": "T1218.010",
        "mitre_name": "System Binary Proxy Execution: Regsvr32",
        "desc": "Regsvr32 executing a remote SCT scriptlet (Squiblydoo attack) to execute arbitrary code.",
        "rec": "Block the C2 domain, inspect process memory, and audit user logon sessions.",
    },
    {
        "pattern": r"(rundll32(\.exe)?\s+.*(comsvcs\.dll\s*,\s*(#24|minidump)|minidump)|procdump(\.exe)?\s+.*lsass)",
        "name": "LSASS Memory Dump / Credential Theft",
        "severity": "Critical",
        "mitre_id": "T1003.001",
        "mitre_name": "OS Credential Dumping: LSASS Memory",
        "desc": "Direct attempt to dump LSASS process memory to extract plaintext passwords or NTLM hashes.",
        "rec": "CRITICAL: Assume host credentials compromised. Reset all domain credentials used on this host.",
    },
    {
        "pattern": r"(mimikatz|sekurlsa|kerberos::|lsadump::|privilege::debug)",
        "name": "Mimikatz / Credential Harvester Execution",
        "severity": "Critical",
        "mitre_id": "T1003",
        "mitre_name": "OS Credential Dumping",
        "desc": "Mimikatz tool strings detected in process execution or command line.",
        "rec": "Isolate system, reset domain passwords, revoke active Kerberos tickets (krbtgt reset if DC).",
    },
    {
        "pattern": r"(whoami\s+/priv|whoami\s+/all|nltest\s+/dclist|net\s+group\s+\"domain admins\"|net\s+localgroup\s+administrators)",
        "name": "Reconnaissance / Privilege Discovery",
        "severity": "Medium",
        "mitre_id": "T1087",
        "mitre_name": "Account Discovery",
        "desc": "Attacker reconnaissance commands querying privileged groups or user token privileges.",
        "rec": "Review subsequent commands executed by the same parent process or user.",
    },
    {
        "pattern": r"reg(\.exe)?\s+add\s+.*\\(currentversion\\run|currentversion\\runonce)",
        "name": "Registry Run Key Persistence Added",
        "severity": "High",
        "mitre_id": "T1547.001",
        "mitre_name": "Boot or Logon Autostart Execution: Registry Run Keys",
        "desc": "Registry Run/RunOnce key modification detected, enabling persistence across system reboots.",
        "rec": "Inspect the specified registry value, remove malicious keys, and analyze binary path.",
    },
    {
        "pattern": r"(psexec(\.exe)?|psexesvc)",
        "name": "PsExec Lateral Movement Activity",
        "severity": "High",
        "mitre_id": "T1021.002",
        "mitre_name": "Remote Services: SMB/Windows Admin Shares",
        "desc": "PsExec execution or PSEXESVC service creation indicates remote command execution / lateral movement.",
        "rec": "Determine the source IP and credentials used to authenticate via SMB.",
    },
    {
        "pattern": r"(ntdsutil(\.exe)?\s+.*\"ac\s+i\s+ntds\"|esentutl(\.exe)?\s+/y\s+.*ntds\.dit)",
        "name": "Active Directory NTDS.dit Extraction Attempt",
        "severity": "Critical",
        "mitre_id": "T1003.003",
        "mitre_name": "OS Credential Dumping: NTDS",
        "desc": "Attempt to copy or snapshot the Active Directory database (NTDS.dit) containing all domain hashes.",
        "rec": "CRITICAL: Domain Controller breach. Initiate emergency incident response protocol.",
    },
]

# Windows Event ID Rule Mappings
EVENT_ID_RULES: Dict[str, Dict[str, Any]] = {
    # Defense Evasion & Anti-Forensics
    "1102": {
        "title": "Security Audit Log Cleared",
        "severity": "Critical",
        "mitre_id": "T1070.001",
        "mitre_name": "Indicator Removal on Host: Clear Windows Event Logs",
        "desc": "The Security audit log was manually wiped. Attackers clear logs to conceal malicious activity.",
        "rec": "Determine who issued the clear command via SubjectUserName. Check SIEM/forwarded log backups.",
    },
    "104": {
        "title": "System Log Cleared",
        "severity": "High",
        "mitre_id": "T1070.001",
        "mitre_name": "Indicator Removal on Host: Clear Windows Event Logs",
        "desc": "The System log was cleared by an administrator or malicious actor.",
        "rec": "Identify the user and process responsible. Correlate with other event logs.",
    },
    "1100": {
        "title": "Windows Event Log Service Shutdown",
        "severity": "Medium",
        "mitre_id": "T1562.002",
        "mitre_name": "Impair Defenses: Disable Windows Event Logging",
        "desc": "The event logging service was stopped, preventing further security events from being recorded.",
        "rec": "Investigate if this was part of an authorized maintenance reboot or an intentional shutdown.",
    },
    "4719": {
        "title": "System Audit Policy Changed",
        "severity": "High",
        "mitre_id": "T1562.002",
        "mitre_name": "Impair Defenses: Disable Windows Event Logging",
        "desc": "Audit policies were altered. Attackers frequently disable auditing to avoid detection.",
        "rec": "Inspect audit policy changes. Re-enable standard domain baseline audit policies immediately.",
    },

    # Authentication & Credential Attacks
    "4625": {
        "title": "Failed Logon Attempt",
        "severity": "Low",  # Escalates to High/Critical if burst detected
        "mitre_id": "T1110",
        "mitre_name": "Brute Force",
        "desc": "An account failed to authenticate. Bursts indicate brute-force or password spraying.",
        "rec": "Check source IP, targeted username, and failure sub-status code.",
    },
    "4648": {
        "title": "Logon Attempted Using Explicit Credentials",
        "severity": "Medium",
        "mitre_id": "T1078",
        "mitre_name": "Valid Accounts",
        "desc": "A process attempted logon using explicit credentials (runas, alternate credentials, or privilege escalation).",
        "rec": "Verify if the calling process and target user match authorized administrative workflows.",
    },
    "4672": {
        "title": "Special Privileges Assigned to New Logon",
        "severity": "Informational",
        "mitre_id": "T1078.002",
        "mitre_name": "Valid Accounts: Domain Accounts",
        "desc": "Administrator / superuser privileges (e.g. SeDebugPrivilege) assigned upon logon.",
        "rec": "Verify if the user is an authorized admin and whether the logon source was expected.",
    },
    "4771": {
        "title": "Kerberos Pre-Authentication Failed",
        "severity": "Medium",
        "mitre_id": "T1110.003",
        "mitre_name": "Brute Force: Password Spraying / AS-REP Roasting",
        "desc": "Kerberos pre-authentication failed. Multiple occurrences indicate password guessing or AS-REP roast testing.",
        "rec": "Review failure code (0x18 = pre-auth failed, bad password; 0x6 = client not found).",
    },
    "4769": {
        "title": "Kerberos Service Ticket Requested (Potential Kerberoasting)",
        "severity": "Low",  # Scanned for RC4 encryption
        "mitre_id": "T1558.003",
        "mitre_name": "Steal or Forge Kerberos Tickets: Kerberoasting",
        "desc": "Kerberos service ticket requested. Requesting RC4 (0x17) tickets for SPNs suggests Kerberoasting.",
        "rec": "Check ServiceName and TicketEncryptionType. Ensure service accounts use strong 25+ char passwords.",
    },
    "4776": {
        "title": "Domain Controller Credential Validation Failed (NTLM)",
        "severity": "Low",
        "mitre_id": "T1110",
        "mitre_name": "Brute Force: NTLM",
        "desc": "The domain controller failed to validate credentials submitted via NTLM.",
        "rec": "Track source workstation and targeted account for repeated failures.",
    },

    # Account & Group Manipulation
    "4720": {
        "title": "User Account Created",
        "severity": "Medium",
        "mitre_id": "T1136.001",
        "mitre_name": "Create Account: Local Account",
        "desc": "A new user account was created. Rogue account creation is a classic attacker persistence technique.",
        "rec": "Confirm the account creation was authorized through standard IT change management.",
    },
    "4722": {
        "title": "User Account Enabled",
        "severity": "Medium",
        "mitre_id": "T1098",
        "mitre_name": "Account Manipulation",
        "desc": "A previously disabled account was enabled.",
        "rec": "Ensure dormant or departed employee accounts are not being reactivated.",
    },
    "4724": {
        "title": "Attempt Made to Reset Account Password",
        "severity": "Medium",
        "mitre_id": "T1098",
        "mitre_name": "Account Manipulation",
        "desc": "An account password reset was requested or executed.",
        "rec": "Verify password reset request with the legitimate account owner.",
    },
    "4726": {
        "title": "User Account Deleted",
        "severity": "Low",
        "mitre_id": "T1531",
        "mitre_name": "Account Access Removal",
        "desc": "A user account was removed from the system.",
        "rec": "Verify change control ticket for authorized user offboarding.",
    },
    "4728": {
        "title": "Member Added to Security-Enabled Global Group",
        "severity": "High",
        "mitre_id": "T1098",
        "mitre_name": "Account Manipulation: Privileged Group Addition",
        "desc": "A user was added to a global security group (e.g., Domain Admins).",
        "rec": "Confirm membership justification. If unauthorized, immediately revoke membership.",
    },
    "4732": {
        "title": "Member Added to Security-Enabled Local Group",
        "severity": "High",
        "mitre_id": "T1098",
        "mitre_name": "Account Manipulation: Local Admin Group Addition",
        "desc": "A user was added to a local security group (e.g., Administrators).",
        "rec": "Audit who made the change (SubjectUserName) and the added user (TargetUserName).",
    },
    "4756": {
        "title": "Member Added to Security-Enabled Universal Group",
        "severity": "High",
        "mitre_id": "T1098",
        "mitre_name": "Account Manipulation: Universal Group Addition",
        "desc": "A user was added to an enterprise-wide privileged group (e.g., Enterprise Admins).",
        "rec": "Investigate immediately; Enterprise Admins have forest-wide control.",
    },

    # Persistence & Services
    "7045": {
        "title": "New System Service Installed",
        "severity": "High",
        "mitre_id": "T1543.003",
        "mitre_name": "Create or Modify System Process: Windows Service",
        "desc": "A new service was registered in the System log. Often used for persistence or lateral movement.",
        "rec": "Inspect ImagePath / ServiceFileName for unknown binaries, Temp/AppData paths, or PsExec.",
    },
    "4697": {
        "title": "Service Was Installed in the System",
        "severity": "High",
        "mitre_id": "T1543.003",
        "mitre_name": "Create or Modify System Process: Windows Service",
        "desc": "A service installation event recorded in the Security audit log.",
        "rec": "Verify service binary path, signing status, and executing user account.",
    },
    "7036": {
        "title": "Service State Changed",
        "severity": "Informational",
        "mitre_id": "T1562.001",
        "mitre_name": "Impair Defenses",
        "desc": "A service entered the running or stopped state.",
        "rec": "Check if critical security services (Defender, Symantec, CrowdStrike) were stopped.",
    },
    "4698": {
        "title": "Scheduled Task Created",
        "severity": "High",
        "mitre_id": "T1053.005",
        "mitre_name": "Scheduled Task/Job: Scheduled Task",
        "desc": "A scheduled task was created. Attackers use scheduled tasks for persistent execution.",
        "rec": "Inspect task XML definition, action executable, and schedule trigger.",
    },
    "4699": {
        "title": "Scheduled Task Deleted",
        "severity": "Low",
        "mitre_id": "T1053.005",
        "mitre_name": "Scheduled Task/Job: Scheduled Task",
        "desc": "A scheduled task was removed.",
        "rec": "Review if an attacker deleted their staging task to eliminate forensic traces.",
    },

    # PowerShell & Script Block Logging
    "4104": {
        "title": "PowerShell Script Block Logging",
        "severity": "Medium",  # Scanned for malicious content
        "mitre_id": "T1059.001",
        "mitre_name": "Command and Scripting Interpreter: PowerShell",
        "desc": "PowerShell script block executed. Contains full script body or command executed.",
        "rec": "Examine script block text for obfuscation, network connections, or memory injection.",
    },

    # Process Creation
    "4688": {
        "title": "New Process Created",
        "severity": "Informational",
        "mitre_id": "T1059",
        "mitre_name": "Command and Scripting Interpreter",
        "desc": "A process was spawned. Inspected for suspicious command-line parameters and LOLBins.",
        "rec": "Correlate parent process, executable hash, and user account.",
    },

    # Sysmon Events
    "1": {
        "title": "Sysmon: Process Creation",
        "severity": "Informational",
        "mitre_id": "T1059",
        "mitre_name": "Command and Scripting Interpreter",
        "desc": "Sysmon Event 1 captures detailed process creation with hashes and parent process.",
        "rec": "Analyze command line and parent process relationship.",
    },
    "3": {
        "title": "Sysmon: Network Connection Detected",
        "severity": "Informational",
        "mitre_id": "T1071",
        "mitre_name": "Application Layer Protocol",
        "desc": "Process initiated an outbound or inbound TCP/UDP connection.",
        "rec": "Correlate destination IP with threat intelligence feeds.",
    },
    "8": {
        "title": "Sysmon: CreateRemoteThread Detected (Process Injection)",
        "severity": "Critical",
        "mitre_id": "T1055",
        "mitre_name": "Process Injection",
        "desc": "A process created a thread inside another process. High-confidence code injection technique.",
        "rec": "CRITICAL: Capture process memory and terminate malicious injecting process.",
    },
    "10": {
        "title": "Sysmon: ProcessAccess (Potential Memory Dumping)",
        "severity": "High",
        "mitre_id": "T1003.001",
        "mitre_name": "OS Credential Dumping: LSASS",
        "desc": "A process opened another process with suspicious access rights (e.g., LSASS opened for reading).",
        "rec": "Investigate SourceImage and GrantedAccess rights.",
    },
    "11": {
        "title": "Sysmon: FileCreate",
        "severity": "Informational",
        "mitre_id": "T1105",
        "mitre_name": "Ingress Tool Transfer",
        "desc": "File created on disk by a monitored process.",
        "rec": "Inspect file path, especially in Temp, AppData, or Startup folders.",
    },
    "12": {
        "title": "Sysmon: Registry Object Added or Deleted",
        "severity": "Medium",
        "mitre_id": "T1547.001",
        "mitre_name": "Boot or Logon Autostart Execution",
        "desc": "Registry key created or removed.",
        "rec": "Check TargetObject path for Run keys or service registration.",
    },

    # System Health & Crash Anomaly
    "41": {
        "title": "Kernel-Power: System Rebooted Without Clean Shutdown",
        "severity": "Medium",
        "mitre_id": "T1499",
        "mitre_name": "Endpoint Denial of Service: OS Crash",
        "desc": "System rebooted unexpectedly (BSOD, power loss, or kernel crash following exploitation).",
        "rec": "Review minidump file at C:\\Windows\\Minidump to rule out kernel exploit attempts.",
    },
    "1000": {
        "title": "Application Error / Crash",
        "severity": "Low",
        "mitre_id": "T1055",
        "mitre_name": "Process Exploitation / Crash",
        "desc": "Application crashed due to unhandled exception or memory violation.",
        "rec": "Check faulting module. Repeated crashes in security software may indicate exploitation.",
    },
    "7000": {
        "title": "System Service Failed to Start",
        "severity": "Low",
        "mitre_id": "T1543.003",
        "mitre_name": "System Services",
        "desc": "A service failed to launch, indicating misconfiguration, missing payload, or crash.",
        "rec": "Review service configuration and dependencies.",
    },
}

# Sub-status codes for Event ID 4625 (Logon Failures)
LOGON_FAILURE_REASONS = {
    "0xc000006a": "Bad password supplied",
    "0xc0000064": "Username does not exist (User Enumeration)",
    "0xc0000234": "User account currently locked out",
    "0xc0000072": "User account currently disabled",
    "0xc0000193": "User account has expired",
    "0xc000006d": "Logon failure (general bad credentials)",
    "0xc0000022": "Access denied (privilege check failed)",
    "0xc0000133": "Time skew between client and domain controller",
}


# =============================================================================
# LOG PARSERS
# =============================================================================

def parse_evtx_stream(file_bytes: bytes) -> List[NormalizedEvent]:
    """Parse Windows binary EVTX format using python-evtx."""
    try:
        from Evtx.Evtx import Evtx
    except ImportError:
        raise ValueError("EVTX parser missing. Please install python-evtx: pip install python-evtx")

    fd, temp_path = tempfile.mkstemp(suffix=".evtx")
    os.close(fd)

    events: List[NormalizedEvent] = []
    try:
        with open(temp_path, "wb") as f:
            f.write(file_bytes)

        with Evtx(temp_path) as log:
            for idx, record in enumerate(log.records(), start=1):
                xml_text = record.xml()
                event = _parse_event_xml_string(xml_text, record_id=idx)
                events.append(event)
    finally:
        try:
            os.remove(temp_path)
        except OSError:
            pass

    return events


def _parse_event_xml_string(xml_text: str, record_id: int = 1) -> NormalizedEvent:
    """Parse an individual Windows Event XML element into NormalizedEvent."""
    event = NormalizedEvent(record_id=record_id, raw_text=xml_text[:1500])

    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        event.message = xml_text[:400]
        return event

    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

    # Extract System headers
    sys_node = root.find("e:System", ns)
    if sys_node is not None:
        event.event_id = (sys_node.findtext("e:EventID", default="Unknown", namespaces=ns) or "Unknown").strip()
        event.channel = sys_node.findtext("e:Channel", default="", namespaces=ns) or ""
        event.computer = sys_node.findtext("e:Computer", default="", namespaces=ns) or ""
        event.level = sys_node.findtext("e:Level", default="Information", namespaces=ns) or "Information"

        prov_node = sys_node.find("e:Provider", ns)
        if prov_node is not None:
            event.provider = prov_node.attrib.get("Name", "")

        time_node = sys_node.find("e:TimeCreated", ns)
        if time_node is not None:
            event.timestamp = time_node.attrib.get("SystemTime", "")

    # Extract EventData key-value pairs
    data_dict = {}
    for node in root.findall(".//e:EventData/e:Data", ns):
        name = node.attrib.get("Name")
        val = node.text or ""
        if name:
            data_dict[name] = val
        elif val:
            data_dict[f"field_{len(data_dict)}"] = val

    event.extra = data_dict

    # Map well-known Windows EventData fields
    event.user = (
        data_dict.get("TargetUserName") or
        data_dict.get("SubjectUserName") or
        data_dict.get("User") or
        data_dict.get("UserName") or ""
    )
    event.target_user = data_dict.get("TargetUserName", "")
    event.ip_address = (
        data_dict.get("IpAddress") or
        data_dict.get("SourceAddress") or
        data_dict.get("ClientAddress") or ""
    )
    event.workstation = (
        data_dict.get("WorkstationName") or
        data_dict.get("Workstation") or ""
    )
    event.logon_type = data_dict.get("LogonType", "")
    event.status_code = (
        data_dict.get("SubStatus") or
        data_dict.get("Status") or
        data_dict.get("FailureReason") or ""
    )
    event.process_name = (
        data_dict.get("NewProcessName") or
        data_dict.get("ProcessName") or
        data_dict.get("Image") or ""
    )
    event.command_line = (
        data_dict.get("CommandLine") or
        data_dict.get("ScriptBlockText") or ""
    )
    event.parent_process = (
        data_dict.get("ParentProcessName") or
        data_dict.get("ParentImage") or ""
    )
    event.service_name = (
        data_dict.get("ServiceName") or
        data_dict.get("Service") or ""
    )

    # Build descriptive message
    msg_parts = []
    if event.user:
        msg_parts.append(f"User: {event.user}")
    if event.ip_address and event.ip_address != "-":
        msg_parts.append(f"Source IP: {event.ip_address}")
    if event.process_name:
        msg_parts.append(f"Process: {event.process_name}")
    if event.command_line:
        msg_parts.append(f"Command: {event.command_line[:200]}")
    if event.service_name:
        msg_parts.append(f"Service: {event.service_name}")

    if not msg_parts and data_dict:
        msg_parts = [f"{k}={v[:80]}" for k, v in list(data_dict.items())[:5]]

    event.message = " | ".join(msg_parts) if msg_parts else xml_text[:300]
    return event


def parse_csv_stream(file_bytes: bytes) -> List[NormalizedEvent]:
    """Parse Windows Event CSV exports into NormalizedEvent list."""
    text = file_bytes.decode("utf-8", errors="replace")
    reader = csv.DictReader(io.StringIO(text))

    events: List[NormalizedEvent] = []
    for idx, row in enumerate(reader, start=1):
        if not row:
            continue

        # Case-insensitive column lookup
        row_lower = {str(k).lower().strip().replace(" ", "_"): (v or "").strip() for k, v in row.items() if k}

        event = NormalizedEvent(record_id=idx)

        # Event ID
        event.event_id = str(
            row_lower.get("eventid") or
            row_lower.get("event_id") or
            row_lower.get("id") or
            row_lower.get("event_code") or
            _extract_event_id_from_text(row_lower.get("message", "") or "")
        ).strip()

        # Timestamp
        event.timestamp = (
            row_lower.get("timecreated") or
            row_lower.get("time_created") or
            row_lower.get("timestamp") or
            row_lower.get("date_and_time") or
            row_lower.get("date") or ""
        )

        # Level / Severity
        event.level = (
            row_lower.get("leveldisplayname") or
            row_lower.get("level") or
            row_lower.get("severity") or "Information"
        )

        # Provider / Channel
        event.provider = (
            row_lower.get("providername") or
            row_lower.get("source") or
            row_lower.get("provider") or ""
        )
        event.channel = (
            row_lower.get("logname") or
            row_lower.get("channel") or ""
        )
        event.computer = (
            row_lower.get("machinename") or
            row_lower.get("computer") or
            row_lower.get("computername") or
            row_lower.get("host") or ""
        )

        # Users
        event.user = (
            row_lower.get("user") or
            row_lower.get("username") or
            row_lower.get("account_name") or
            row_lower.get("subjectusername") or
            row_lower.get("targetusername") or ""
        )
        event.target_user = row_lower.get("targetusername", "")

        # Process / Command
        event.process_name = (
            row_lower.get("process_name") or
            row_lower.get("processname") or
            row_lower.get("newprocessname") or
            row_lower.get("image") or ""
        )
        event.command_line = (
            row_lower.get("commandline") or
            row_lower.get("command_line") or
            row_lower.get("scriptblocktext") or ""
        )
        event.parent_process = (
            row_lower.get("parentprocessname") or
            row_lower.get("parent_process") or
            row_lower.get("parentimage") or ""
        )

        # Network / IP
        event.ip_address = (
            row_lower.get("ipaddress") or
            row_lower.get("ip_address") or
            row_lower.get("sourceaddress") or
            row_lower.get("clientaddress") or ""
        )

        # Status / Service
        event.status_code = row_lower.get("substatus") or row_lower.get("status") or ""
        event.service_name = row_lower.get("servicename") or row_lower.get("service") or ""

        # Raw / Message
        msg = (
            row_lower.get("message") or
            row_lower.get("description") or
            row_lower.get("taskcategory") or
            row_lower.get("log_message") or ""
        )
        event.message = msg[:500]
        event.raw_text = str(row)[:1000]

        # If user/process wasn't found in distinct column, extract from message text
        if not event.user:
            user_match = re.search(r"Account Name:\s*([^\s\r\n]+)", msg, re.I)
            if user_match:
                event.user = user_match.group(1)

        if not event.command_line:
            cmd_match = re.search(r"Process Command Line:\s*([^\r\n]+)", msg, re.I)
            if cmd_match:
                event.command_line = cmd_match.group(1).strip()

        if not event.ip_address:
            ip_match = re.search(r"Source Network Address:\s*([0-9a-fA-F\.:]+)", msg, re.I)
            if ip_match and ip_match.group(1) != "-":
                event.ip_address = ip_match.group(1)

        events.append(event)

    return events


def parse_json_stream(file_bytes: bytes) -> List[NormalizedEvent]:
    """Parse JSON or JSONL Windows/Sysmon log files."""
    text = file_bytes.decode("utf-8", errors="replace")
    events: List[NormalizedEvent] = []

    # Attempt parsing as single JSON document (list or object)
    try:
        data = json.loads(text)
        items = data if isinstance(data, list) else [data]
    except Exception:
        # Fall back to JSON lines (JSONL)
        items = []
        for line in text.splitlines():
            line = line.strip()
            if line:
                try:
                    items.append(json.loads(line))
                except Exception:
                    continue

    for idx, item in enumerate(items, start=1):
        if not isinstance(item, dict):
            continue

        event = NormalizedEvent(record_id=idx)
        # Check Winlogbeat structure (winlog.*)
        winlog = item.get("winlog") if isinstance(item.get("winlog"), dict) else {}

        event.event_id = str(
            winlog.get("event_id") or
            item.get("EventID") or
            item.get("event_id") or
            item.get("Id") or
            _extract_event_id_from_text(str(item))
        ).strip()

        event.timestamp = str(
            item.get("@timestamp") or
            item.get("TimeCreated") or
            item.get("timestamp") or
            winlog.get("time_created") or ""
        )

        event.channel = str(winlog.get("channel") or item.get("Channel") or item.get("channel") or "")
        event.provider = str(winlog.get("provider_name") or item.get("ProviderName") or "")
        # Safe nested getters
        host_dict = item.get("host") if isinstance(item.get("host"), dict) else {}
        user_dict = item.get("user") if isinstance(item.get("user"), dict) else {}
        proc_dict = item.get("process") if isinstance(item.get("process"), dict) else {}
        src_dict = item.get("source") if isinstance(item.get("source"), dict) else {}

        event.computer = str(
            host_dict.get("name") or
            item.get("Computer") or
            item.get("computer") or ""
        )

        # EventData
        event_data = (
            winlog.get("event_data") if isinstance(winlog.get("event_data"), dict) else
            item.get("EventData") if isinstance(item.get("EventData"), dict) else
            item
        )

        event.user = str(
            event_data.get("TargetUserName") or
            event_data.get("SubjectUserName") or
            event_data.get("User") or
            event_data.get("user") or
            event_data.get("UserName") or
            user_dict.get("name") or
            item.get("User") or
            item.get("user") or ""
        )

        event.process_name = str(
            event_data.get("NewProcessName") or
            event_data.get("Image") or
            event_data.get("ProcessName") or
            proc_dict.get("name") or
            item.get("ProcessName") or
            item.get("process_name") or ""
        )

        event.command_line = str(
            event_data.get("CommandLine") or
            event_data.get("ScriptBlockText") or
            proc_dict.get("command_line") or
            item.get("CommandLine") or
            item.get("command_line") or ""
        )

        event.ip_address = str(
            event_data.get("IpAddress") or
            event_data.get("SourceAddress") or
            event_data.get("ClientAddress") or
            src_dict.get("ip") or
            item.get("IpAddress") or
            item.get("ip_address") or ""
        )

        event.service_name = str(
            event_data.get("ServiceName") or
            event_data.get("Service") or
            item.get("ServiceName") or
            item.get("service_name") or ""
        )

        event.status_code = str(
            event_data.get("SubStatus") or
            event_data.get("Status") or
            item.get("SubStatus") or
            item.get("status_code") or ""
        )

        msg = str(item.get("message") or item.get("Message") or json.dumps(item)[:300])
        event.message = msg[:400]
        event.raw_text = json.dumps(item)[:1000]

        events.append(event)

    return events


def parse_xml_stream(file_bytes: bytes) -> List[NormalizedEvent]:
    """Parse Windows Event Viewer XML export containing one or multiple <Event> elements."""
    text = file_bytes.decode("utf-8", errors="replace")
    events: List[NormalizedEvent] = []

    # Match all <Event>...</Event> blocks
    event_blocks = re.findall(r"(<Event\b[^>]*>.*?</Event>)", text, re.DOTALL | re.IGNORECASE)
    if not event_blocks:
        # Try parsing root directly
        return [_parse_event_xml_string(text, record_id=1)]

    for idx, block in enumerate(event_blocks, start=1):
        ev = _parse_event_xml_string(block, record_id=idx)
        events.append(ev)

    return events


def parse_text_stream(file_bytes: bytes) -> List[NormalizedEvent]:
    """
    Parse text logs:
      - Windows Event Viewer text copy/paste or wevtutil exports
      - Syslog lines or line-by-line Windows logs
    """
    text = file_bytes.decode("utf-8", errors="replace")
    events: List[NormalizedEvent] = []

    # Check if text is separated into Event Viewer blocks (e.g. "Event[0]:" or "Log Name:")
    if re.search(r"(Event\[\d+\]:|Log Name:\s|Event ID:\s*\d+)", text, re.I):
        # Split on blocks
        raw_blocks = re.split(r"(?=(?:Event\[\d+\]:|Log Name:\s|(?:\r?\n){2,}Event ID:\s*\d+))", text, flags=re.I)
        for idx, block in enumerate(raw_blocks, start=1):
            block = block.strip()
            if not block:
                continue

            event = NormalizedEvent(record_id=idx, raw_text=block[:1000])
            event.event_id = _extract_event_id_from_text(block)

            # Extract fields
            date_match = re.search(r"Date:\s*([^\r\n]+)", block, re.I)
            if date_match:
                event.timestamp = date_match.group(1).strip()

            source_match = re.search(r"Source:\s*([^\r\n]+)", block, re.I)
            if source_match:
                event.provider = source_match.group(1).strip()

            computer_match = re.search(r"Computer:\s*([^\r\n]+)", block, re.I)
            if computer_match:
                event.computer = computer_match.group(1).strip()

            user_match = re.search(r"User:\s*([^\r\n]+)", block, re.I)
            if user_match:
                event.user = user_match.group(1).strip()

            event.message = block[:400]
            _enrich_event_from_text(event, block)
            events.append(event)
    else:
        # Line-by-line log
        for idx, line in enumerate(text.splitlines(), start=1):
            line = line.strip()
            if not line:
                continue

            event = NormalizedEvent(record_id=idx, raw_text=line[:1000], message=line[:400])
            event.event_id = _extract_event_id_from_text(line)

            # Try extracting timestamp from start of line
            ts_match = re.match(r"^(\d{4}[-/]\d{2}[-/]\d{2}[T\s]\d{2}:\d{2}:\d{2}|\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})", line)
            if ts_match:
                event.timestamp = ts_match.group(1)

            _enrich_event_from_text(event, line)
            events.append(event)

    return events


def _extract_event_id_from_text(text: str) -> str:
    """Extract Windows Event ID from freeform text."""
    match = re.search(r"(?:event\s*(?:id|code)?[:=\s#]+)(\d{1,5})\b", text, re.I)
    if match:
        return match.group(1)
    # Check common 4-digit Windows event numbers
    known_ids = ["4625", "4624", "4688", "7045", "1102", "4720", "4728", "4732", "4698", "4104", "104", "4719"]
    for eid in known_ids:
        if re.search(rf"\b{eid}\b", text):
            return eid
    return "Unknown"


def _enrich_event_from_text(event: NormalizedEvent, text: str) -> None:
    """Enrich an event with extracted process, user, or IP from text."""
    if not event.user:
        u_match = re.search(r"(?:account name|username|user)[:=\s]+([^\s,;]+)", text, re.I)
        if u_match:
            event.user = u_match.group(1)

    if not event.process_name:
        p_match = re.search(r"(?:process name|image|process)[:=\s]+([^\s,;]+)", text, re.I)
        if p_match:
            event.process_name = p_match.group(1)

    if not event.command_line:
        c_match = re.search(r"(?:command line|cmdline)[:=\s]+([^\r\n]+)", text, re.I)
        if c_match:
            event.command_line = c_match.group(1).strip()

    if not event.ip_address:
        ip_match = re.search(r"\b((?:[0-9]{1,3}\.){3}[0-9]{1,3})\b", text)
        if ip_match and not ip_match.group(1).startswith("127."):
            event.ip_address = ip_match.group(1)


# =============================================================================
# THREAT DETECTOR ENGINE
# =============================================================================

class WindowsLogThreatDetector:
    """Enterprise SOC threat detection engine for Windows & System Logs."""

    def __init__(self):
        self.lolbin_rules = LOLBIN_RULES
        self.event_rules = EVENT_ID_RULES

    def detect(self, events: List[NormalizedEvent], filename: str) -> Dict[str, Any]:
        """Run all threat detection layers across parsed normalized events."""
        findings: List[ThreatFinding] = []
        flagged_events: List[Dict[str, Any]] = []

        failed_logons_by_user = defaultdict(int)
        failed_logons_by_ip = defaultdict(int)
        targeted_users_by_ip = defaultdict(set)
        event_counts = Counter()
        severity_counts = Counter({"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0})
        mitre_detected = Counter()

        # Step 1: Single Event Rule & LOLBin Inspection
        for ev in events:
            event_counts[ev.event_id] += 1
            combined_text = f"{ev.process_name} {ev.command_line} {ev.service_name} {ev.message} {ev.raw_text}".lower()

            # Track 4625 brute-force telemetry
            if ev.event_id == "4625":
                u = ev.user or "Unknown_User"
                ip = ev.ip_address or "Unknown_IP"
                failed_logons_by_user[u] += 1
                failed_logons_by_ip[ip] += 1
                if u and u not in {"Unknown_User", "-", ""}:
                    targeted_users_by_ip[ip].add(u)

            # Check Event ID Rule
            rule_info = self.event_rules.get(ev.event_id)
            if rule_info:
                rule_sev = rule_info["severity"]
                if rule_sev in {"Critical", "High"} or (rule_sev == "Medium" and ev.event_id in {"4720", "4722", "4724"}):
                    finding = ThreatFinding(
                        rule_id=f"WIN-EID-{ev.event_id}",
                        title=rule_info["title"],
                        severity=rule_sev,
                        mitre_technique=rule_info["mitre_id"],
                        mitre_name=rule_info["mitre_name"],
                        description=rule_info["desc"],
                        record_id=ev.record_id,
                        event_id=ev.event_id,
                        timestamp=ev.timestamp,
                        computer=ev.computer,
                        user=ev.user,
                        evidence=ev.message[:250],
                        recommendation=rule_info["rec"],
                    )
                    findings.append(finding)
                    severity_counts[rule_sev] += 1
                    mitre_detected[f"{rule_info['mitre_id']}: {rule_info['mitre_name']}"] += 1

            # Check Kerberoasting on 4769 (RC4 Ticket 0x17)
            if ev.event_id == "4769":
                if "0x17" in combined_text or "ticket encryption type: 0x17" in combined_text:
                    finding = ThreatFinding(
                        rule_id="WIN-KERB-001",
                        title="Potential Kerberoasting (RC4-HMAC Ticket Requested)",
                        severity="High",
                        mitre_technique="T1558.003",
                        mitre_name="Steal or Forge Kerberos Tickets: Kerberoasting",
                        description="Kerberos service ticket requested with vulnerable RC4 encryption (0x17).",
                        record_id=ev.record_id,
                        event_id="4769",
                        timestamp=ev.timestamp,
                        computer=ev.computer,
                        user=ev.user,
                        evidence=ev.message[:250],
                        recommendation="Enforce AES256 for Kerberos SPNs. Reset password for requested service account.",
                    )
                    findings.append(finding)
                    severity_counts["High"] += 1
                    mitre_detected["T1558.003: Kerberoasting"] += 1

            # Check LOLBins & Malicious Command Lines (across all events with cmdline, msg, or process)
            for lol_rule in self.lolbin_rules:
                if re.search(lol_rule["pattern"], combined_text, re.I):
                    finding = ThreatFinding(
                        rule_id=f"WIN-CMD-{lol_rule['mitre_id']}",
                        title=lol_rule["name"],
                        severity=lol_rule["severity"],
                        mitre_technique=lol_rule["mitre_id"],
                        mitre_name=lol_rule["mitre_name"],
                        description=lol_rule["desc"],
                        record_id=ev.record_id,
                        event_id=ev.event_id,
                        timestamp=ev.timestamp,
                        computer=ev.computer,
                        user=ev.user,
                        evidence=(ev.command_line or ev.message or ev.raw_text)[:280],
                        recommendation=lol_rule["rec"],
                    )
                    findings.append(finding)
                    severity_counts[lol_rule["severity"]] += 1
                    mitre_detected[f"{lol_rule['mitre_id']}: {lol_rule['mitre_name']}"] += 1

            # Check specific 4625 Sub-status codes
            if ev.event_id == "4625" and ev.status_code:
                sub_code = ev.status_code.lower()
                reason = LOGON_FAILURE_REASONS.get(sub_code)
                if reason and sub_code in {"0xc0000064", "0xc0000234"}:
                    finding = ThreatFinding(
                        rule_id=f"WIN-AUTH-{sub_code}",
                        title=f"Suspicious Logon Failure ({reason})",
                        severity="Medium",
                        mitre_technique="T1110",
                        mitre_name="Brute Force",
                        description=f"Logon failure sub-status {sub_code} indicating {reason}.",
                        record_id=ev.record_id,
                        event_id="4625",
                        timestamp=ev.timestamp,
                        computer=ev.computer,
                        user=ev.user,
                        evidence=f"User: {ev.user} | IP: {ev.ip_address} | Reason: {reason}",
                        recommendation="Check if multiple accounts triggered this same status code within a short window.",
                    )
                    findings.append(finding)
                    severity_counts["Medium"] += 1
                    mitre_detected["T1110: Brute Force"] += 1

        # Step 2: Stateful & Correlation Detections (Brute Force / Password Spray)
        total_failed_logons = sum(failed_logons_by_user.values())
        brute_force_alerts = []

        for user, count in failed_logons_by_user.items():
            if count >= 5:
                severity = "Critical" if count >= 20 else "High"
                finding = ThreatFinding(
                    rule_id="WIN-CORR-BRUTE-USER",
                    title=f"Authentication Brute-Force Detected against User: '{user}'",
                    severity=severity,
                    mitre_technique="T1110.001",
                    mitre_name="Brute Force: Password Guessing",
                    description=f"{count} failed logon attempts detected targeting account '{user}'.",
                    record_id=0,
                    event_id="4625",
                    timestamp="Aggregate window",
                    computer="Multiple / Host",
                    user=user,
                    evidence=f"Total Failed Logons: {count} attempts targeting {user}",
                    recommendation="Temporarily lock or reset target account. Block offending source IPs at edge firewall.",
                )
                findings.append(finding)
                severity_counts[severity] += 1
                mitre_detected["T1110.001: Password Guessing"] += 1
                brute_force_alerts.append(f"{user} ({count} failures)")

        for ip, count in failed_logons_by_ip.items():
            if ip and ip not in {"-", "127.0.0.1", "::1", "Unknown_IP"} and count >= 5:
                severity = "Critical" if count >= 20 else "High"
                users_targeted = targeted_users_by_ip.get(ip, set())

                if len(users_targeted) >= 2:
                    # Multiple distinct accounts targeted from the same source -> Password Spraying (T1110.003)
                    sample_users = ", ".join(sorted(users_targeted)[:5])
                    more = f" and {len(users_targeted) - 5} more" if len(users_targeted) > 5 else ""
                    finding = ThreatFinding(
                        rule_id="WIN-CORR-BRUTE-SPRAY",
                        title=f"Password Spraying Detected from Source IP: {ip}",
                        severity=severity,
                        mitre_technique="T1110.003",
                        mitre_name="Brute Force: Password Spraying",
                        description=f"Source IP {ip} initiated {count} failed authentication requests across {len(users_targeted)} distinct accounts ({sample_users}{more}).",
                        record_id=0,
                        event_id="4625",
                        timestamp="Aggregate window",
                        computer="Network",
                        user=f"Multiple ({len(users_targeted)} accounts)",
                        evidence=f"Failed attempts count: {count} across {len(users_targeted)} accounts ({sample_users}{more}) from {ip}",
                        recommendation=f"Blacklist IP address {ip} on ingress perimeter firewall and VPN gateway. Audit targeted accounts.",
                    )
                    findings.append(finding)
                    severity_counts[severity] += 1
                    mitre_detected["T1110.003: Password Spraying"] += 1
                elif len(users_targeted) == 1:
                    # Only a single account targeted from this source -> Password Guessing (T1110.001)
                    target_user = next(iter(users_targeted))
                    finding = ThreatFinding(
                        rule_id="WIN-CORR-BRUTE-IP",
                        title=f"High Volume Logon Failures from Source IP: {ip}",
                        severity=severity,
                        mitre_technique="T1110.001",
                        mitre_name="Brute Force: Password Guessing",
                        description=f"Source IP {ip} initiated {count} failed authentication requests targeting account '{target_user}'.",
                        record_id=0,
                        event_id="4625",
                        timestamp="Aggregate window",
                        computer="Network",
                        user=target_user,
                        evidence=f"Failed attempts count: {count} targeting {target_user} from {ip}",
                        recommendation=f"Blacklist IP address {ip} on ingress perimeter firewall and VPN gateway.",
                    )
                    findings.append(finding)
                    severity_counts[severity] += 1
                    mitre_detected["T1110.001: Password Guessing"] += 1
                else:
                    # Insufficient evidence to determine target accounts -> Generic Brute Force (T1110)
                    finding = ThreatFinding(
                        rule_id="WIN-CORR-BRUTE-IP",
                        title=f"High Volume Logon Failures from Source IP: {ip}",
                        severity=severity,
                        mitre_technique="T1110",
                        mitre_name="Brute Force",
                        description=f"Source IP {ip} initiated {count} failed authentication requests with unspecified target account evidence.",
                        record_id=0,
                        event_id="4625",
                        timestamp="Aggregate window",
                        computer="Network",
                        user="Unspecified",
                        evidence=f"Failed attempts count: {count} from {ip} (no distinct account names in telemetry)",
                        recommendation=f"Blacklist IP address {ip} on ingress perimeter firewall and VPN gateway.",
                    )
                    findings.append(finding)
                    severity_counts[severity] += 1
                    mitre_detected["T1110: Brute Force"] += 1

        # Step 3: Attack Chain Correlation
        attack_chains = self._correlate_attack_chains(events, findings)

        # Step 4: Calculate Threat Score (0 - 100)
        threat_score = min(
            100,
            severity_counts["Critical"] * 30 +
            severity_counts["High"] * 15 +
            severity_counts["Medium"] * 5 +
            severity_counts["Low"] * 1 +
            (15 if attack_chains else 0)
        )

        if threat_score >= 70:
            risk_level = "CRITICAL"
            status_text = "Critical Threats Detected"
        elif threat_score >= 40:
            risk_level = "HIGH"
            status_text = "High Risk / Active Investigation Required"
        elif threat_score >= 20:
            risk_level = "MEDIUM"
            status_text = "Suspicious Activities Detected"
        elif threat_score > 0:
            risk_level = "LOW"
            status_text = "Low Risk / Informational Anomalies"
        else:
            risk_level = "CLEAN"
            status_text = "No Configured Suspicious Indicators Detected"

        # Step 5: Format Record Preview (for UI table)
        preview_rows = []
        for ev in events[:150]:
            # Determine per-record alert badge
            rec_findings = [f for f in findings if f.record_id == ev.record_id]
            if rec_findings:
                top_sev = sorted(rec_findings, key=lambda x: {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}.get(x.severity, 0), reverse=True)[0]
                badge = f"[{top_sev.severity.upper()}] {top_sev.title}"
            else:
                badge = f"[OK] Event {ev.event_id}"

            details = f"EID: {ev.event_id} | Time: {ev.timestamp or 'N/A'} | User: {ev.user or 'N/A'} | Computer: {ev.computer or 'N/A'} | {ev.message[:180]}"
            preview_rows.append((ev.record_id, badge, details))

        # Actionable Analyst Recommendations
        recommendations = self._generate_soc_recommendations(findings, attack_chains)

        # Format findings for presentation
        formatted_findings = [
            {
                "rule_id": f.rule_id,
                "title": f.title,
                "severity": f.severity,
                "mitre": f"{f.mitre_technique} - {f.mitre_name}",
                "description": f.description,
                "record_id": f.record_id,
                "event_id": f.event_id,
                "timestamp": f.timestamp,
                "computer": f.computer,
                "user": f.user,
                "evidence": f.evidence,
                "recommendation": f.recommendation,
            }
            for f in findings
        ]

        return {
            "filename": filename,
            "filetype": Path(filename).suffix.lower(),
            "records": len(events),
            "threat_score": threat_score,
            "risk_level": risk_level,
            "status": status_text,
            "severity_counts": dict(severity_counts),
            "kpis": {
                "total_events": len(events),
                "suspicious_events": len(findings),
                "critical_alerts": severity_counts["Critical"],
                "high_alerts": severity_counts["High"],
                "medium_alerts": severity_counts["Medium"],
                "brute_force_attempts": total_failed_logons,
                "unique_event_ids": len(event_counts),
            },
            "mitre_matrix": [
                {"technique": k, "count": v} for k, v in mitre_detected.most_common()
            ],
            "top_event_ids": dict(event_counts.most_common(12)),
            "attack_chains": attack_chains,
            "findings": formatted_findings,
            "preview": preview_rows,
            "recommendations": recommendations,
        }

    def _correlate_attack_chains(self, events: List[NormalizedEvent], findings: List[ThreatFinding]) -> List[Dict[str, Any]]:
        """Correlate multi-stage cyber attack progressions."""
        chains = []
        rule_ids = {f.rule_id for f in findings}

        # Chain 1: Credential Brute Force -> Privilege Escalation / Execution
        has_brute = any("BRUTE" in r or "WIN-EID-4625" in r for r in rule_ids)
        has_exec = any("WIN-CMD" in r or "WIN-EID-4688" in r or "WIN-EID-4104" in r for r in rule_ids)
        has_persistence = any("WIN-EID-7045" in r or "WIN-EID-4698" in r or "WIN-EID-4720" in r for r in rule_ids)
        has_antiforensics = any("WIN-EID-1102" in r or "WIN-EID-104" in r or "WIN-CMD-T1490" in r for r in rule_ids)

        stages = []
        if has_brute:
            stages.append("Stage 1: Credential Access / Brute Force (T1110)")
        if has_exec:
            stages.append("Stage 2: Execution / LOLBin Payload (T1059)")
        if has_persistence:
            stages.append("Stage 3: Persistence Established via Service or Task (T1543/T1053)")
        if has_antiforensics:
            stages.append("Stage 4: Anti-Forensics / Log Wiping / Shadow Copy Deletion (T1070/T1490)")

        if len(stages) >= 2:
            chains.append({
                "chain_name": "Multi-Stage Intrusion & Lateral Movement Lifecycle",
                "severity": "CRITICAL",
                "stages": stages,
                "summary": "Correlated evidence shows an active multi-stage attack starting from initial access/credential attacks through execution, persistence, or log wiping.",
            })

        return chains

    def _generate_soc_recommendations(self, findings: List[ThreatFinding], attack_chains: List[Dict[str, Any]]) -> List[str]:
        """Generate high-priority actionable recommendations for SOC analysts."""
        recs = []
        if attack_chains:
            recs.append("PRIORITY 1: Initiate incident response protocol. Correlated multi-stage intrusion lifecycle detected.")

        severities = {f.severity for f in findings}
        titles = {f.title for f in findings}

        if any("Volume Shadow Copy Deletion" in t for t in titles):
            recs.append("Isolate affected hosts immediately to prevent ransomware encryption across network shares.")

        if any("LSASS Memory Dump" in t or "Mimikatz" in t for t in titles):
            recs.append("Rotate domain credentials and local administrator passwords immediately; credential harvesting confirmed.")

        if any("Security Audit Log Cleared" in t for t in titles):
            recs.append("Investigate user accounts active around the log wipe event (Event ID 1102). Retrieve secondary logs from SIEM or backup forwarders.")

        if any("Brute-Force" in t for t in titles):
            recs.append("Block attacking source IPs on firewall/WAF and enforce Account Lockout policies.")

        if any("PowerShell" in t or "Download Cradle" in t for t in titles):
            recs.append("Inspect PowerShell transcription logs and memory dumps of suspicious PowerShell processes.")

        if not recs:
            recs.append("Maintain continuous monitoring. Ensure PowerShell script block logging (Event ID 4104) and process creation with command lines (Event ID 4688) remain enabled.")

        return recs


# =============================================================================
# MAIN ENTRYPOINT FOR LOG DETECTION
# =============================================================================

def detect_suspicious_windows_logs(data: Union[bytes, str], filename: str, filetype: Optional[str] = None) -> Dict[str, Any]:
    """
    Main detection function that accepts any uploaded Windows/System log.
    Automatically detects format (.evtx, .csv, .json, .xml, .txt, .log) and runs the threat detector.
    """
    if isinstance(data, str):
        data_bytes = data.encode("utf-8")
    else:
        data_bytes = data

    ext = (filetype or Path(filename).suffix).lower()
    detector = WindowsLogThreatDetector()

    # Route based on file extension and content
    if ext == ".evtx":
        events = parse_evtx_stream(data_bytes)
    elif ext == ".csv":
        events = parse_csv_stream(data_bytes)
    elif ext in {".json", ".jsonl"}:
        events = parse_json_stream(data_bytes)
    elif ext == ".xml":
        events = parse_xml_stream(data_bytes)
    else:
        # Check if content looks like XML or CSV or JSON before defaulting to text
        preview_sample = data_bytes[:2048].decode("utf-8", errors="replace").strip()
        if preview_sample.startswith("<"):
            events = parse_xml_stream(data_bytes)
        elif preview_sample.startswith("{") or preview_sample.startswith("["):
            events = parse_json_stream(data_bytes)
        elif "," in preview_sample.splitlines()[0] if preview_sample.splitlines() else False:
            events = parse_csv_stream(data_bytes)
        else:
            events = parse_text_stream(data_bytes)

    return detector.detect(events, filename)
