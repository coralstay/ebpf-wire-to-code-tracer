# ---
# title: kray.proto.dissectors_l7_storage
# description: 스토리지·파일·원격관리·캐시·IPC 프로토콜 디섹터(SSH, NTP, AF_UNIX, NFS, SMB2/3, FTP, iSCSI, Memcached)
# authors: [antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 kray_proto_dissector.py에서 스토리지/원격관리 프로토콜 디섹터를 계층별 응집
#   모듈로 분리하고, NTP hex 슬라이스 잘림(EC-06) 및 축약 식별자(pver/sver/rm_len/mtype/
#   nb_len/dlen/itt/cmdsn/dtype/cmd/desc/arg)를 읽기 쉬운 코드(Ch.2·3)·Code Complete 2(Ch.11)에
#   따라 명확한 이름으로 개명한다.
#   참고 표준: RFC 4253(SSH-2.0), RFC 5905(NTP v4), Linux unix(7), RFC 1813/7530(NFSv3/v4 SunRPC),
#   MS-SMB2(SMB2/3), RFC 959(FTP), RFC 7143(iSCSI BHS), Memcached Binary Protocol.
# [동작] 입력: L4/L5/L7 원시 바이트열 → 처리: RFC 4253/5905/1813/7530/959/7143·MS-SMB2·unix(7)
#   고정 헤더·매직 시그니처 파싱 → 출력: DissectedFrame.
# [확인] test_property_and_regression.py(PBT-02) 및 kray_proto_dissector.py test(22/22) 통과.
# [한계] SMB2/3 서명 검증 및 NFS XDR 가변 본문 파싱은 헤더 수준에 한정한다.

"""Pure storage, file-sharing, cache, remote-admin, and local IPC protocol dissectors."""

from __future__ import annotations

import re
import struct

from kray.proto.models import REDACTED_VALUE, DissectedFrame, escape_control_chars


def dissect_ssh(data: bytes) -> DissectedFrame:
    """Dissect RFC 4253 SSH-2.0 version banner or binary packet header."""
    frame = DissectedFrame("ssh", "SSH-2.0", "L7 (Application)", "SSH Protocol")
    frame.raw_data = data
    text = data.decode("latin1", errors="replace")
    if text.startswith("SSH-"):
        banner = text.split("\r\n")[0].split("\n")[0]
        frame.summary = f"SSH Banner: {banner}"
        parts = banner.split("-", 2)
        ssh_protocol_version = f"SSH-{parts[1]}" if len(parts) > 1 else "SSH-2.0"
        ssh_software_version = (
            parts[2] if len(parts) > 2 else (parts[1] if len(parts) > 1 else banner)
        )
        frame.add_field("Protocol Version", ssh_protocol_version, ssh_protocol_version.encode().hex())
        frame.add_field("Software Version", ssh_software_version, ssh_software_version.encode().hex())
        frame.add_field("Full Banner", banner, data[: len(banner)].hex())
    elif len(data) >= 5:
        packet_len = struct.unpack("!I", data[:4])[0]
        padding_len = data[4]
        msg_type = data[5] if len(data) > 5 else 0
        msg_types = {20: "SSH_MSG_KEXINIT", 21: "SSH_MSG_NEWKEYS", 50: "SSH_MSG_USERAUTH_REQUEST"}
        msg_name = msg_types.get(msg_type, f"Type({msg_type})")
        frame.summary = f"SSH Binary Packet: {msg_name} (Len: {packet_len})"
        frame.add_field("Packet Length", f"{packet_len} bytes", data[:4].hex())
        frame.add_field("Padding Length", f"{padding_len} bytes", data[4:5].hex())
        frame.add_field(
            "Message Type", f"{msg_name} ({msg_type})", data[5:6].hex() if len(data) > 5 else ""
        )
    return frame


def dissect_ntp(data: bytes) -> DissectedFrame:
    """Dissect RFC 5905 48-byte NTP v4 packet with full-byte hex representation (EC-06)."""  # ---- 1
    frame = DissectedFrame("ntp", "NTP (Network Time Protocol)", "L7 (Application)", "NTP Packet")
    frame.raw_data = data
    if len(data) < 48:
        return frame

    first_header_byte = data[0]
    leap_indicator = (first_header_byte >> 6) & 3
    version_number = (first_header_byte >> 3) & 7
    mode_code = first_header_byte & 7
    stratum = data[1]
    poll_interval = data[2]
    precision = struct.unpack("!b", data[3:4])[0]
    modes = {1: "Symmetric Active", 2: "Symmetric Passive", 3: "Client", 4: "Server", 5: "Broadcast"}
    mode_name = modes.get(mode_code, f"Mode({mode_code})")

    frame.summary = f"NTP {mode_name}: Stratum {stratum} (v{version_number})"
    frame.add_field("Leap Indicator (LI)", leap_indicator, f"0x{first_header_byte:02x}")
    frame.add_field("Version Number (VN)", version_number)
    frame.add_field("Mode", f"{mode_name} ({mode_code})")
    frame.add_field("Stratum", stratum, data[1:2].hex())
    frame.add_field("Poll Interval", f"{poll_interval} (2^{poll_interval}s)", data[2:3].hex())
    frame.add_field("Precision", f"{precision} (2^{precision}s)", data[3:4].hex())
    ref_id = data[12:16].decode("latin1", errors="replace")
    frame.add_field("Reference ID", ref_id, data[12:16].hex())
    return frame


def dissect_unix(data: bytes) -> DissectedFrame:
    """Dissect Linux AF_UNIX local IPC frame with SCM_CREDENTIALS-style header."""
    frame = DissectedFrame(
        "unix", "AF_UNIX (Local IPC Socket)", "L4/L5 (Local IPC)", "UNIX Domain Socket Message"
    )
    frame.raw_data = data
    if len(data) >= 16:
        magic, sender_pid, sender_uid, sender_gid = struct.unpack("!IIII", data[:16])
        frame.summary = f"AF_UNIX IPC Message (Sender PID: {sender_pid}, UID: {sender_uid})"
        frame.add_field("IPC Magic Header", f"0x{magic:08x}", data[:4].hex())
        frame.add_field("Sender PID", sender_pid, data[4:8].hex())
        frame.add_field("Sender UID", sender_uid, data[8:12].hex())
        frame.add_field("Sender GID", sender_gid, data[12:16].hex())
        payload = data[16:]
        if payload:
            frame.add_field(
                "IPC Payload",
                payload.decode("latin1", errors="replace")[:64],
                description=f"{len(payload)} bytes",
            )
    else:
        text = data.decode("latin1", errors="replace").strip()
        frame.summary = f"AF_UNIX IPC: {text[:60]}"
        frame.add_field("Payload Buffer", text)
        frame.add_field(
            "Payload Length", len(data), hex_repr=f"0x{len(data):x}", description=f"{len(data)} bytes"
        )
    return frame


def dissect_nfs(data: bytes) -> DissectedFrame:
    """Dissect RFC 1813/7530 NFSv3/v4 over SunRPC / XDR framing."""
    frame = DissectedFrame(
        "nfs", "NFS (Network File System v3/v4)", "L7 (File Sharing / Storage)", "NFS RPC Call"
    )
    frame.raw_data = data
    offset = 0
    if len(data) >= 4 and (data[0] & 0x80):
        record_mark_length = struct.unpack("!I", data[:4])[0] & 0x7FFFFFFF
        if record_mark_length + 4 == len(data):
            offset = 4
    if len(data) < offset + 24:
        return frame

    xid, rpc_msg_type, rpc_ver, prog_num, prog_ver, procedure_number = struct.unpack(
        "!IIIIII", data[offset : offset + 24]
    )
    rpc_msg_name = "CALL" if rpc_msg_type == 0 else "REPLY"
    prog_name = "NFS" if prog_num == 100003 else f"PROG({prog_num})"
    nfs_procedures = {
        0: "NULL",
        1: "GETATTR",
        2: "SETATTR",
        3: "LOOKUP",
        4: "ACCESS",
        6: "READ",
        7: "WRITE",
        8: "CREATE",
    }
    procedure_name = nfs_procedures.get(procedure_number, f"PROC({procedure_number})")

    frame.summary = f"NFSv{prog_ver} {rpc_msg_name}: {procedure_name} (XID: 0x{xid:08x})"
    frame.add_field("Transaction ID (XID)", f"0x{xid:08x}", data[offset : offset + 4].hex())
    frame.add_field(
        "RPC Message Type", f"{rpc_msg_name} ({rpc_msg_type})", data[offset + 4 : offset + 8].hex()
    )
    frame.add_field("RPC Version", rpc_ver, data[offset + 8 : offset + 12].hex())
    frame.add_field(
        "Program Number", f"{prog_name} ({prog_num})", data[offset + 12 : offset + 16].hex()
    )
    frame.add_field("Program Version", f"v{prog_ver}", data[offset + 16 : offset + 20].hex())
    frame.add_field(
        "NFS Procedure",
        f"{procedure_name} ({procedure_number})",
        data[offset + 20 : offset + 24].hex(),
    )
    return frame


def dissect_smb(data: bytes) -> DissectedFrame:
    """Dissect MS-SMB2 / SMB3 header (with optional 4-byte Direct TCP transport framing)."""
    frame = DissectedFrame(
        "smb", "SMB2 / SMB3 (Server Message Block)", "L7 (File Sharing / Storage)", "SMB2 Packet"
    )
    frame.raw_data = data
    offset = 0
    if len(data) >= 4 and data[0] == 0:
        netbios_payload_length = (data[1] << 16) | (data[2] << 8) | data[3]
        if netbios_payload_length + 4 == len(data):
            offset = 4
    if len(data) < offset + 64 or data[offset : offset + 4] != b"\xfeSMB":
        return frame

    signature_bytes = data[offset : offset + 4]
    struct_size = struct.unpack("<H", data[offset + 4 : offset + 6])[0]
    nt_status = struct.unpack("<I", data[offset + 8 : offset + 12])[0]
    command_code = struct.unpack("<H", data[offset + 12 : offset + 14])[0]
    message_id = struct.unpack("<Q", data[offset + 24 : offset + 32])[0]
    session_id = struct.unpack("<Q", data[offset + 40 : offset + 48])[0]
    smb_commands = {
        0x0000: "NEGOTIATE",
        0x0001: "SESSION_SETUP",
        0x0002: "LOGOFF",
        0x0003: "TREE_CONNECT",
        0x0004: "TREE_DISCONNECT",
        0x0005: "CREATE",
        0x0006: "CLOSE",
        0x0008: "READ",
        0x0009: "WRITE",
        0x000E: "IOCTL",
    }
    command_name = smb_commands.get(command_code, f"CMD(0x{command_code:04x})")

    frame.summary = f"SMB2 {command_name}: MsgID={message_id} (Status: 0x{nt_status:08x})"
    frame.add_field("Protocol Signature", "0xFE 'SMB'", signature_bytes.hex())
    frame.add_field(
        "Structure Size", f"{struct_size} bytes (Header)", data[offset + 4 : offset + 6].hex()
    )
    frame.add_field("NT Status Code", f"0x{nt_status:08x}", data[offset + 8 : offset + 12].hex())
    frame.add_field(
        "Command Code",
        f"{command_name} (0x{command_code:04x})",
        data[offset + 12 : offset + 14].hex(),
    )
    frame.add_field("Message ID", message_id, data[offset + 24 : offset + 32].hex())
    frame.add_field("Session ID", f"0x{session_id:016x}", data[offset + 40 : offset + 48].hex())
    return frame


def _extract_first_ftp_line(text: str) -> tuple[str, bool]:
    nl = text.find("\n")
    if nl == -1:
        return text, "\r" in text
    if nl > 0 and text[nl - 1] == "\r":
        line = text[: nl - 1]
        return line, "\r" in line
    return text[:nl], True


def dissect_ftp(data: bytes) -> DissectedFrame:
    """Dissect RFC 959 FTP control command/response with PASS redaction and line-ending audit."""
    frame = DissectedFrame(
        "ftp", "FTP (File Transfer Protocol)", "L7 (File Transfer)", "FTP Command/Response"
    )
    frame.raw_data = data
    raw_text = data.decode("latin1", errors="replace")
    first_line, has_bare_eol = _extract_first_ftp_line(raw_text)
    if has_bare_eol:
        frame.add_field(
            "Line-Ending Discrepancy",
            "BARE_LF_OR_CR_DETECTED",
            description="RFC 959 requires CRLF command/reply delimiters",
        )
    first_line = first_line.strip()

    if re.match(r"^\d{3}\b", first_line):
        code = first_line[:3]
        raw_desc = first_line[4:]
        safe_desc = escape_control_chars(raw_desc)
        frame.summary = f"FTP Response: {code} {safe_desc}"
        frame.add_field("Response Code", code, code.encode("latin1").hex())
        frame.add_field(
            "Response Description",
            safe_desc,
            raw_desc[:32].encode("latin1").hex(),
        )
    else:
        parts = first_line.split(" ", 1)
        ftp_command = escape_control_chars(parts[0].upper())
        raw_arguments = parts[1] if len(parts) > 1 else ""
        if ftp_command == "PASS" and raw_arguments:
            frame.redact_secret_bytes(raw_arguments.encode("latin1", errors="ignore"))
            frame.summary = f"FTP Command: PASS {REDACTED_VALUE}"
            frame.add_field("FTP Command", ftp_command, parts[0].encode("latin1", errors="replace").hex())
            frame.add_field("Arguments", REDACTED_VALUE, "", "Redacted FTP PASS credential")
            return frame
        safe_arguments = escape_control_chars(raw_arguments)
        frame.summary = f"FTP Command: {ftp_command} {safe_arguments}"
        frame.add_field("FTP Command", ftp_command, parts[0].encode("latin1", errors="replace").hex())
        if raw_arguments:
            frame.add_field("Arguments", safe_arguments, raw_arguments[:32].encode("latin1").hex())
        else:
            frame.add_field("Arguments", "<none>")
    return frame


def dissect_iscsi(data: bytes) -> DissectedFrame:
    """Dissect RFC 7143 48-byte iSCSI Basic Header Segment (BHS)."""
    frame = DissectedFrame(
        "iscsi",
        "iSCSI (IP SAN Block Storage)",
        "L5/L7 (Storage Area Network)",
        "iSCSI BHS Segment",
    )
    frame.raw_data = data
    if len(data) < 48:
        return frame

    first_header_byte = data[0]
    opcode = first_header_byte & 0x3F
    immediate_bit = (first_header_byte >> 6) & 1
    op_names = {
        0x00: "NOP-Out",
        0x01: "SCSI Command",
        0x02: "SCSI Task Mgmt",
        0x03: "Login Request",
        0x04: "Text Request",
        0x05: "SCSI Data-Out",
        0x06: "Logout Request",
        0x20: "NOP-In",
        0x21: "SCSI Response",
        0x23: "Login Response",
        0x25: "SCSI Data-In",
    }
    op_label = op_names.get(opcode, f"Opcode(0x{opcode:02x})")
    data_segment_length = (data[5] << 16) | (data[6] << 8) | data[7]
    lun = struct.unpack("!Q", data[8:16])[0]
    initiator_task_tag = struct.unpack("!I", data[16:20])[0]
    command_seq_num = struct.unpack("!I", data[24:28])[0]

    frame.summary = f"iSCSI BHS: {op_label} (LUN: {lun}, Task: 0x{initiator_task_tag:08x})"
    frame.add_field(
        "Opcode", f"{op_label} (0x{opcode:02x})", data[:1].hex(), "Immediate" if immediate_bit else ""
    )
    frame.add_field("Data Segment Length", f"{data_segment_length} bytes", data[5:8].hex())
    frame.add_field("Logical Unit Number (LUN)", lun, data[8:16].hex())
    frame.add_field(
        "Initiator Task Tag (ITT)", f"0x{initiator_task_tag:08x}", data[16:20].hex()
    )
    frame.add_field("Command Sequence (CmdSN)", command_seq_num, data[24:28].hex())
    return frame


def dissect_memcached(data: bytes) -> DissectedFrame:
    """Dissect Memcached 24-byte binary protocol request or response header."""
    frame = DissectedFrame(
        "memcached",
        "Memcached Binary Protocol",
        "L7 (Application Cache)",
        "Memcached Binary Packet",
    )
    frame.raw_data = data
    if len(data) < 24:
        return frame

    magic, opcode, key_len, ext_len, memcached_data_type, _vbucket, body_len, opaque, cas = (
        struct.unpack("!BBHBBHIIQ", data[:24])
    )
    magic_str = (
        "Request (0x80)"
        if magic == 0x80
        else ("Response (0x81)" if magic == 0x81 else f"0x{magic:02x}")
    )
    op_map = {0x00: "GET", 0x01: "SET", 0x02: "ADD", 0x03: "REPLACE", 0x04: "DELETE"}
    op_str = op_map.get(opcode, f"0x{opcode:02x}")
    key_bytes = data[24 + ext_len : 24 + ext_len + key_len]
    key_str = key_bytes.decode("utf-8", errors="replace")

    frame.summary = f"Memcached Binary {op_str}: Key='{key_str}' (Magic=0x{magic:02x}, CAS=0x{cas:x})"
    frame.add_field("Magic Byte", magic_str, data[0:1].hex())
    frame.add_field("Opcode", f"{op_str} (0x{opcode:02x})", data[1:2].hex())
    frame.add_field("Key Length", f"{key_len} bytes", data[2:4].hex())
    frame.add_field("Extras Length", f"{ext_len} bytes", data[4:5].hex())
    frame.add_field("Data Type", f"0x{memcached_data_type:02x}", data[5:6].hex())
    frame.add_field("Total Body Length", f"{body_len} bytes", data[8:12].hex())
    frame.add_field("Opaque Token", f"0x{opaque:08x}", data[12:16].hex())
    frame.add_field("CAS Version", f"0x{cas:016x}", data[16:24].hex())
    if key_str:
        frame.add_field("Cache Key", key_str, key_bytes.hex())
    return frame


# ======== 노트 ========
# 1 NTP 첫 바이트 전체 hex 표시
#   설명: 기존 f"0x{b0:02x}"[:3] 1니블 절단 결함(EC-06)을 제거해 전체 1바이트 hex를 출력한다.
#   관련: kray/proto/catalog.py, kray/proto/sample_factories.py, test_property_and_regression.py
#   개념: RFC 5905, RFC 4253, RFC 1813/7530, MS-SMB2, RFC 959, RFC 7143, Linux unix(7), 읽기 쉬운 코드
