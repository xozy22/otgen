"""FortiGuard application names of the newer OT protocols (as listed by FortiOS 8.0) map to the right categories."""

from __future__ import annotations

import pytest

from otgen.integrations.fortigate_apps import allowed_signatures, classify, identifiable

CASES = [
    ("IEC.61850_Operate", ("mms", "control")),
    ("IEC.61850_SelectWithValue", ("mms", "control")),
    ("IEC.61850_SetDataValues", ("mms", "write")),
    ("IEC.61850_GetDataValues", ("mms", "read")),
    ("IEC.61850_GetServerDirectory.LogicalDevice.Class", ("mms", "discovery")),
    ("IEC.61850_SetURCBValues", ("mms", "subscribe")),
    ("IEC.61850_SelectEditSG", ("mms", "engineering")),
    ("IEC.61850_GetFile", ("mms", "file_transfer")),
    ("ISO9506.MMS_Read.Request", ("mms", "read")),
    ("ISO9506.MMS_Write.Request", ("mms", "write")),
    ("ISO9506.MMS_Identify.Request", ("mms", "discovery")),
    ("ISO9506.MMS_FileDirectory.Request", ("mms", "file_transfer")),
    ("ISO9506.MMS_Stop.Request", ("mms", "control")),
    ("ISO9506.MMS_DownloadSegment.Request", ("mms", "engineering")),
    ("Omron.FINS_Memory.Area.Read", ("fins", "read")),
    ("Omron.FINS_Memory.Area.Write", ("fins", "write")),
    ("Omron.FINS_Stop", ("fins", "control")),
    ("Omron.FINS_Run", ("fins", "control")),
    ("Omron.FINS_Program.Area.Read", ("fins", "engineering")),
    ("Omron.FINS_Controller.Data.Read", ("fins", "discovery")),
    ("Omron.FINS_Controller.Status.Read", ("fins", "diagnostic")),
    ("Omron.FINS_Clock.Write", ("fins", "write")),
    ("Omron.FINS_File.Name.Read", ("fins", "file_transfer")),
    ("MELSEC_Binary.Frame.Batch.Read.In.Word.Units", ("melsec", "read")),
    ("MELSEC_Binary.Frame.Batch.Write.In.Word.Units", ("melsec", "write")),
    ("MELSEC_Binary.Frame.Remote.Stop", ("melsec", "control")),
    ("MELSEC_Binary.Frame.Read.CPU.Model.Name", ("melsec", "discovery")),
    ("MELSEC_Binary.Frame.Read.Directory.File.Information", ("melsec", "file_transfer")),
    ("KNXnet.IP_Search.Request", ("knx", "discovery")),
    ("KNXnet.IP_ConnectionState.Request", ("knx", "diagnostic")),
    ("KNXnet.IP_Device.Configuration.Request", ("knx", "engineering")),
    ("HART.IP_Pass.Through.Request.Read.Primary.Var", ("hartip", "read")),
    ("HART.IP_Pass.Through.Request.Read.Unique.Identifier", ("hartip", "discovery")),
    ("HART.IP_Pass.Through.Request.Write.Message", ("hartip", "write")),
    ("HART.IP_Pass.Through.Request.Enter.Exit.Fixed.Current.Mode", ("hartip", "control")),
    ("HART.IP_Pass.Through.Request.Write.Polling.Address", ("hartip", "engineering")),
    ("HART.IP_Keep.Alive.Request", ("hartip", "diagnostic")),
    ("GE.SRTP_Read.System.Memory", ("srtp", "read")),
    ("GE.SRTP_Write.System.Memory", ("srtp", "write")),
    ("GE.SRTP_Set.PLC", ("srtp", "control")),
    ("GE.SRTP_Set.PLC.Time", ("srtp", "write")),
    ("GE.SRTP_Program.Store", ("srtp", "engineering")),
    ("GE.SRTP_Get.Controller.Information", ("srtp", "discovery")),
    ("GE.SRTP_PLC.Short.Status.Request", ("srtp", "diagnostic")),
]


@pytest.mark.parametrize(("name", "expected"), CASES)
def test_signature_categories(name: str, expected: tuple[str, str]) -> None:
    assert classify(name) == expected


@pytest.mark.parametrize("name", ["KNXnet.IP_Tunnelling.Request", "HART.IP_Response", "KNXnet.IP_Connect.Response",
                                  "HART.IP_Session.Initiate.Request", "Omron.FINS_Error.Log.Read"])
def test_mixed_or_answer_signatures_are_never_blocked_by_category(name: str) -> None:
    assert classify(name) is None


def test_allow_lists_take_the_protocol_and_nothing_else() -> None:
    apps = [{"name": n} for n in ("Niagara.Fox.Protocol", "FOX.Television.Shows", "Firefox.Update", "IEC.61850",
                                  "ISO9506.MMS", "S7", "GE.SRTP", "HART.IP", "LucidChart")]
    assert [a["name"] for a in allowed_signatures(apps, "fox")] == ["Niagara.Fox.Protocol"]
    assert [a["name"] for a in allowed_signatures(apps, "mms")] == ["IEC.61850", "ISO9506.MMS"]
    assert [a["name"] for a in allowed_signatures(apps, "hartip")] == ["HART.IP"]
    assert identifiable("srtp") and not identifiable("pcworx")
