"""Which FortiGuard application control signatures belong to which otgen protocol and operation category.

Signatures are matched by *name*, never by ID: the IDs are resolved from the FortiGate's own application database
when a configuration is planned, so the mapping keeps working across FortiGuard database versions.

The patterns are checked in order and the first match wins. Two rules apply to every protocol before the
protocol's own rules: invalid frames are "malformed", and responses, errors and exceptions are never classified
(they are the device answering; e.g. "BACnet_Error.Write.Property" contains "Write" but is not a write). Signatures
that match nothing (session set-up, keep-alives, generic protocol detection) are never blocked by category rules.
"""

from __future__ import annotations

import re
from typing import Any

# otgen protocol -> FortiGuard application name prefixes
PROTOCOL_PREFIXES: dict[str, tuple[str, ...]] = {
    "s7": ("S7_",),
    "modbus": ("Modbus_", "Modbus.Unity_", "Modbus.RTU_"),
    "dnp3": ("DNP3_",),
    "iec104": ("IEC.60870.5.104_",),
    "opcua": ("OPC.UA_",),
    "enip": ("CIP_", "EtherNet.IP_"),
    "bacnet": ("BACnet_",),
    "snmp": ("SNMP_",),
    "mms": ("ISO9506.MMS_", "IEC.61850_"),
    "fins": ("Omron.FINS_",),
    "melsec": ("MELSEC_",),
    "knx": ("KNXnet.IP_",),
    "hartip": ("HART.IP_",),
    "srtp": ("GE.SRTP_",),
}

_MALFORMED = re.compile(r"Exception\.Invalid|Invalid\.(Code|Packet|Protocol)|Function\.(Invalid|Reserved)")
_NEVER = re.compile(r"Error|Response|Exception|Reject|Abort|ACK|Confirm$|Unconfirmed|Validation$")

_RULES: dict[str, list[tuple[str, str]]] = {
    "s7": [
        (r"PLC\.(Stop|Control)|Programmer\.Command\.Forces", "control"),
        (r"Download|Upload|Block\.Function|Programmer\.Command|Security\.PLC\.Password", "engineering"),
        (r"Write\.Variable|Set\.Clock", "write"),
        (r"Read\.SZL", "discovery"),
        (r"Read\.Clock|Diagnostic|ALARM|NOTIFY|Message\.Service", "diagnostic"),
        (r"Read\.Variable|Cyclic\.Data", "read"),
    ],
    "modbus": [
        (r"Restart|Force\.Listen|Start\.PLC|Stop\.PLC|Clear\.Counters|Reservation", "control"),
        (r"Download|Upload|Init\.Comm|Initialize|SD\.Backup", "engineering"),
        (r"Device\.(ID|Info)|Read\.ID|Slave\.ID|Check\.PLC", "discovery"),
        (r"Write", "write"),
        (r"Diagnostics|Comm\.Event|Monitor\.PLC", "diagnostic"),
        (r"Read", "read"),
    ],
    "dnp3": [
        (r"Operat|Select|Restart|Freeze|Initialize|(Start|Stop)\.Application|Unsol\.(Enable|Disable)|"
         r"(En|Dis)able\.Spontaneous|Activate\.Config|Assign\.Class|Record\.Current\.Time", "control"),
        (r"File", "file_transfer"),
        (r"Save\.Configuration|Key\.Change", "engineering"),
        (r"Write", "write"),
        (r"Delay\.Measurement|Line\.Check", "diagnostic"),
        (r"Read|Class\.Dump", "read"),
    ],
    "iec104": [
        (r"C\.(SC|DC|RC|RP|BO)\.|Process\.Control|STOPDT", "control"),
        (r"C\.SE\.", "write"),
        (r"C\.(CS|TS|CD)\.|TESTFR", "diagnostic"),
        (r"F\.[A-Z]{2}\.|File\.Transfer", "file_transfer"),
        (r"C\.(IC|CI|RD)\.|M\.[A-Z]{2}\.", "read"),
    ],
    "opcua": [
        (r"Call", "control"),
        (r"(Add|Delete)\.(Nodes|References)|Register\.Server", "engineering"),
        (r"Write|History\.Update", "write"),
        (r"Subscription|Monitored|Publish|Set\.(Monitoring|Publishing|Triggering)", "subscribe"),
        (r"Browse|Get\.Endpoints|Find\.Servers|Translate|Query|Register\.Nodes", "discovery"),
        (r"Read", "read"),
    ],
    "enip": [
        (r"Change\.Controller|Reset|I\.O\.Force|Program\.Mode", "control"),
        (r"File\.|Non\.Volatile", "file_transfer"),
        (r"Apply\.Attributes|^CIP_(Create|Delete)$|(Insert|Remove)\.Member", "engineering"),
        (r"Write|Set\.(Attribute|Member)", "write"),
        (r"Identity|Get\.Attributes\.All|Find\.Next", "discovery"),
        (r"Read|Get\.(Attribute|Member)", "read"),
    ],
    "bacnet": [
        (r"Reinitialize|Device\.Communication\.Control|Life\.Safety|Time\.Synchronization", "control"),
        (r"Atomic\.(Read|Write)File", "file_transfer"),
        (r"(Create|Delete)\.Object", "engineering"),
        (r"Write|(Add|Remove)\.List\.Element", "write"),
        (r"Who\.(Is|Has)|I\.(Am|Have)", "discovery"),
        (r"COV", "subscribe"),
        (r"Read", "read"),
    ],
    "snmp": [
        (r"SetRequest", "write"),
        (r"Get(Next|Bulk)Request", "discovery"),
        (r"GetRequest", "read"),
    ],
    # IEC 61850 names its services by the data they touch; plain MMS names the MMS service
    "mms": [
        (r"Set(BRCB|URCB)Values|_Report$|InformationReport|EventNotification", "subscribe"),
        (r"(Select|Confirm)EditSG|SetSGValues|SelectActivateSG|Set(LCB|GoCB|GsCB)Values|(Create|Delete)DataSet|"
         r"Download|Upload|(Load|Store)DomainContent|(Create|Delete)(ProgramInvocation|Journal)|DeleteDomain|"
         r"Define|Delete(Named|VariableAccess|Event|Semaphore)|InitializeJournal", "engineering"),
        (r"Operate|Select|Cancel|_(Start|Stop|Resume|Reset|Kill)\.|TakeControl|RelinquishControl|TriggerEvent",
         "control"),
        (r"File", "file_transfer"),
        (r"Write|Set(Data|DataSet)Values", "write"),
        (r"GetNameList|Identify|GetCapabilityList|Attributes|GetServerDirectory|Get(LogicalDevice|LogicalNode|Data|"
         r"DataSet)Directory|_Status", "discovery"),
        (r"Read|Values|QueryLog", "read"),
    ],
    "fins": [
        (r"_(Run|Stop|Reset)$|Forced\.Set|Message\.Clear|Access\.Right", "control"),
        (r"Program\.Area|Parameter\.Area|Memory\.Card\.Format|Name\.(Set|Delete)|Data\.Link\.Table\.Write",
         "engineering"),
        (r"File|Volume\.Label", "file_transfer"),
        (r"Write|Fill|Memory\.Area\.Transfer", "write"),
        (r"Controller\.Data\.Read|Name\.Read|Connection\.Data\.Read", "discovery"),
        (r"Status\.Read|Cycle\.Time|Loop\.Back|Broadcast\.Test|Clock\.Read|Message\.Read|Msg\.FAL", "diagnostic"),
        (r"Read", "read"),
    ],
    "melsec": [
        (r"Remote\.(Run|Stop|Pause|Reset|Latch\.Clear)|(Lock|Unlock)\.Remote\.Password", "control"),
        (r"File|Directory", "file_transfer"),
        (r"Write", "write"),
        (r"Read\.CPU\.Model", "discovery"),
        (r"Loopback", "diagnostic"),
        (r"Read|Monitor", "read"),
    ],
    # group reads and writes travel in the same tunnelling request: application control cannot tell them apart
    "knx": [
        (r"Device\.Configuration", "engineering"),
        (r"Search|Description", "discovery"),
        (r"ConnectionState", "diagnostic"),
    ],
    "hartip": [
        (r"Fixed\.Current|Reset\.Conf|Write\.Protected", "control"),
        (r"Write\.Polling\.Address", "engineering"),
        (r"Write", "write"),
        (r"Read\.(Unique|Tag|Long\.Tag|Final\.Assembly)", "discovery"),
        (r"Keep\.Alive", "diagnostic"),
        (r"Read", "read"),
    ],
    "srtp": [
        (r"Set\.PLC$|Clear\.Fault|Toggle\.Force", "control"),
        (r"Program\.(Load|Store)|Programmer\.Logon|Privilege|Set\.Control\.ID|Control\.Program|Program\.Memory|"
         r"Program\.Block", "engineering"),
        (r"Write|Set\.PLC\.Time", "write"),
        (r"Controller\.Information", "discovery"),
        (r"Short\.Status|Fault\.Table|Get\.PLC\.Time", "diagnostic"),
        (r"Read", "read"),
    ],
}
_COMPILED = {p: [(re.compile(rx), cat) for rx, cat in rules] for p, rules in _RULES.items()}


def protocol_of(app_name: str) -> str | None:
    for protocol, prefixes in PROTOCOL_PREFIXES.items():
        if app_name.startswith(prefixes):
            return protocol
    return None


def classify(app_name: str) -> tuple[str, str] | None:
    """(otgen protocol, operation category) of a FortiGuard application signature, or None (never block)."""
    protocol = protocol_of(app_name)
    if protocol is None:
        return None
    if _MALFORMED.search(app_name):
        return protocol, "malformed"
    if _NEVER.search(app_name):
        return None
    for rx, category in _COMPILED.get(protocol, []):
        if rx.search(app_name):
            return protocol, category
    return None


def signatures_for(apps: list[dict[str, Any]], protocol: str, categories: set[str]) -> list[dict[str, Any]]:
    """Application signatures (from the FortiGate's database) that implement the given categories of a protocol."""
    out = []
    for app in apps:
        hit = classify(str(app.get("name", "")))
        if hit and hit[0] == protocol and hit[1] in categories:
            out.append(app)
    return sorted(out, key=lambda a: str(a.get("name")))


# Allow lists ("only the expected protocols"): every signature the firewall may report for a protocol, including
# the generic ones without an operation (e.g. "Modbus", "DNP.DNP3", "OPC.Foundation.OPC.UA", "IEC.Devices").
# Names as FortiGuard reports them for the otgen protocols (checked against FortiOS 8.0 logs).
_ALLOW = {
    "modbus": r"^Modbus($|[._])",
    "s7": r"^(S7($|[._])|Siemens\.S7)",
    "dnp3": r"^(DNP3($|_)|DNP\.DNP3$)",
    "iec104": r"^(IEC\.60870\.5\.104($|_)|IEC\.Devices$)",
    "opcua": r"^(OPC\.UA($|_)|OPC\.Foundation\.OPC\.UA$)",
    "enip": r"^(CIP|EtherNet\.IP|ENIP)($|[._])",
    "bacnet": r"^BACnet($|[._])",
    "snmp": r"^SNMP($|[._])",
    "mms": r"^(ISO9506\.MMS|IEC\.61850)($|_)",
    "fins": r"^Omron\.FINS($|_)",
    "melsec": r"^MELSEC($|_)",
    "knx": r"^KNXnet\.IP($|_)",
    "fox": r"^Niagara\.Fox\.Protocol$",
    "hartip": r"^HART\.IP($|_)",
    "srtp": r"^GE\.SRTP($|_)",
    "mqtt": r"^MQTT($|[._])",
    "http": r"^HTTP\.(BROWSER|Header)",
    "icmp": r"^Ping$",
}
_ALLOW_RX = {p: re.compile(rx) for p, rx in _ALLOW.items()}


def identifiable(protocol: str) -> bool:
    """Whether application control can recognise this protocol (and so allow only it on its port)."""
    return protocol in _ALLOW_RX


def allowed_signatures(apps: list[dict[str, Any]], protocol: str) -> list[dict[str, Any]]:
    """All application signatures that are this protocol (for an allow list)."""
    rx = _ALLOW_RX.get(protocol)
    if rx is None:
        return []
    return sorted((a for a in apps if rx.search(str(a.get("name", "")))), key=lambda a: str(a.get("name")))


def enforceable(protocol: str) -> bool:
    """Whether category rules of this protocol can be enforced by application control at all."""
    return protocol in _RULES
