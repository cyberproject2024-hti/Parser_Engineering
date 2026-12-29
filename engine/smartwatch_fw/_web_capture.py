"""Pure-Python PCAP, PCAPNG, and BTSnoop packet reader for the browser build.

Provides an in-process replacement for the subset of ``tshark -T fields`` queries
used by ``smartwatch_fw.ingest`` (``capture_analyzer``, ``bluetooth.ingest``,
``network.ingest``, and ``_extract_capture_payloads``). Unsupported link layers
or encrypted application payloads are reported honestly rather than guessed.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
from pathlib import Path
import struct
from typing import Iterable

BTSNOOP_EPOCH_OFFSET_US = 0x00DCDDB30F2F8000

LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LINUX_SLL = 113
LINKTYPE_BLUETOOTH_HCI_H4 = 187
LINKTYPE_BLUETOOTH_HCI_H4_WITH_PHDR = 201


@dataclass
class PacketRecord:
    """Normalized representation of one captured packet."""

    number: int
    epoch: float
    length: int
    link_type: int
    raw: bytes
    fields: dict[str, str] = field(default_factory=dict)


def _iter_pcap(data: bytes) -> Iterable[tuple[float, int, int, bytes]]:
    if len(data) < 24:
        raise ValueError("Truncated PCAP global header")
    magic = data[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian, ns_res = "<", False
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian, ns_res = ">", False
    elif magic == b"\x4d\x3c\xb2\xa1":
        endian, ns_res = "<", True
    elif magic == b"\xa1\xb2\x3c\x4d":
        endian, ns_res = ">", True
    else:
        raise ValueError("Unsupported PCAP magic header")

    _ver_maj, _ver_min, _thiszone, _sigfigs, _snaplen, network = struct.unpack(
        f"{endian}HHIIII", data[4:24]
    )
    offset = 24
    total = len(data)
    while offset + 16 <= total:
        ts_sec, ts_sub, incl_len, orig_len = struct.unpack(
            f"{endian}IIII", data[offset : offset + 16]
        )
        offset += 16
        if offset + incl_len > total:
            break
        epoch = ts_sec + (ts_sub / 1e9 if ns_res else ts_sub / 1e6)
        yield epoch, orig_len or incl_len, network, data[offset : offset + incl_len]
        offset += incl_len


def _parse_idb_tsresol(options_bytes: bytes, endian: str) -> float:
    idx = 0
    while idx + 4 <= len(options_bytes):
        opt_code, opt_len = struct.unpack(f"{endian}HH", options_bytes[idx : idx + 4])
        idx += 4
        if opt_code == 0:
            break
        val = options_bytes[idx : idx + opt_len]
        idx += (opt_len + 3) & ~3
        if opt_code == 9 and len(val) >= 1:
            raw_res = val[0]
            if raw_res & 0x80:
                return float(2 ** -(raw_res & 0x7F))
            return float(10 ** -(raw_res & 0x7F))
    return 1e-6


def _iter_pcapng(data: bytes) -> Iterable[tuple[float, int, int, bytes]]:
    offset = 0
    total = len(data)
    endian = "<"
    interfaces: list[tuple[int, float]] = []

    while offset + 12 <= total:
        block_type = struct.unpack("<I", data[offset : offset + 4])[0]
        if block_type == 0x0A0D0D0A:
            if offset + 12 > total:
                break
            bom = data[offset + 8 : offset + 12]
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            block_len = struct.unpack(f"{endian}I", data[offset + 4 : offset + 8])[0]
            interfaces = []
        else:
            block_type = struct.unpack(f"{endian}I", data[offset : offset + 4])[0]
            block_len = struct.unpack(f"{endian}I", data[offset + 4 : offset + 8])[0]

        if block_len < 12 or offset + block_len > total:
            break
        body = data[offset + 8 : offset + block_len - 4]
        offset += block_len

        if block_type == 0x00000001 and len(body) >= 8:  # IDB
            link_type, _reserved, _snaplen = struct.unpack(f"{endian}HHI", body[:8])
            tsresol = _parse_idb_tsresol(body[8:], endian)
            interfaces.append((link_type, tsresol))
        elif block_type == 0x00000006 and len(body) >= 20:  # EPB
            iface_id, ts_hi, ts_lo, cap_len, orig_len = struct.unpack(
                f"{endian}IIIII", body[:20]
            )
            link_type, tsresol = (
                interfaces[iface_id]
                if iface_id < len(interfaces)
                else (LINKTYPE_ETHERNET, 1e-6)
            )
            ticks = (ts_hi << 32) | ts_lo
            epoch = ticks * tsresol
            pkt = body[20 : 20 + cap_len]
            yield epoch, orig_len or cap_len, link_type, pkt
        elif block_type == 0x00000003 and len(body) >= 4:  # SPB
            orig_len = struct.unpack(f"{endian}I", body[:4])[0]
            link_type, _ = interfaces[0] if interfaces else (LINKTYPE_ETHERNET, 1e-6)
            pkt = body[4:]
            yield 0.0, orig_len or len(pkt), link_type, pkt


def _iter_btsnoop(data: bytes) -> Iterable[tuple[float, int, int, bytes]]:
    if len(data) < 16 or not data.startswith(b"btsnoop\x00"):
        raise ValueError("Not a valid BTSnoop capture")
    version, datalink = struct.unpack(">II", data[8:16])
    if version != 1:
        raise ValueError(f"Unsupported BTSnoop version: {version}")
    link_type = LINKTYPE_BLUETOOTH_HCI_H4 if datalink in (1001, 1002) else datalink
    offset = 16
    total = len(data)
    while offset + 24 <= total:
        orig_len, incl_len, _flags, _drops, ts_us = struct.unpack(
            ">IIIIQ", data[offset : offset + 24]
        )
        offset += 24
        if offset + incl_len > total:
            break
        epoch = (ts_us - BTSNOOP_EPOCH_OFFSET_US) / 1e6
        yield epoch, orig_len or incl_len, link_type, data[offset : offset + incl_len]
        offset += incl_len


def _read_dns_name(payload: bytes, offset: int, depth: int = 0) -> tuple[str, int]:
    if depth > 10 or offset >= len(payload):
        return "", offset
    labels: list[str] = []
    pos = offset
    jumped = False
    end_pos = offset
    while pos < len(payload):
        length = payload[pos]
        if length == 0:
            if not jumped:
                end_pos = pos + 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= len(payload):
                break
            ptr = ((length & 0x3F) << 8) | payload[pos + 1]
            if not jumped:
                end_pos = pos + 2
            jumped = True
            sub_name, _ = _read_dns_name(payload, ptr, depth + 1)
            if sub_name:
                labels.append(sub_name)
            break
        pos += 1
        if pos + length > len(payload):
            break
        labels.append(payload[pos : pos + length].decode("utf-8", errors="replace"))
        pos += length
        if not jumped:
            end_pos = pos
    return ".".join(part for part in labels if part), end_pos


def _parse_dns(payload: bytes, fields: dict[str, str], protos: list[str]) -> bool:
    if len(payload) < 12:
        return False
    _txid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack(">HHHHHH", payload[:12])
    if qdcount == 0 or qdcount > 32 or ancount > 64:
        return False
    is_response = bool(flags & 0x8000)
    pos = 12
    qry_names: list[str] = []
    for _ in range(qdcount):
        qname, pos = _read_dns_name(payload, pos)
        if pos + 4 > len(payload):
            return False
        pos += 4
        if qname:
            qry_names.append(qname)
    if not qry_names:
        return False

    a_addrs: list[str] = []
    aaaa_addrs: list[str] = []
    for _ in range(ancount):
        if pos >= len(payload):
            break
        _aname, pos = _read_dns_name(payload, pos)
        if pos + 10 > len(payload):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", payload[pos : pos + 10])
        pos += 10
        if pos + rdlen > len(payload):
            break
        rdata = payload[pos : pos + rdlen]
        pos += rdlen
        if rtype == 1 and rdlen == 4:
            a_addrs.append(str(ipaddress.IPv4Address(rdata)))
        elif rtype == 28 and rdlen == 16:
            aaaa_addrs.append(str(ipaddress.IPv6Address(rdata)))

    protos.append("dns")
    fields["dns.qry.name"] = qry_names[0]
    fields["dns.flags.response"] = "True" if is_response else "False"
    if a_addrs:
        fields["dns.a"] = a_addrs[0]
    if aaaa_addrs:
        fields["dns.aaaa"] = aaaa_addrs[0]
    return True


def _parse_tls(payload: bytes, fields: dict[str, str], protos: list[str]) -> bool:
    """Inspect TLS records for version, content type, cipher suite, and SNI."""
    if len(payload) < 5:
        return False
    pos = 0
    matched_any = False
    while pos + 5 <= len(payload):
        ctype = payload[pos]
        rec_ver = struct.unpack(">H", payload[pos + 1 : pos + 3])[0]
        rec_len = struct.unpack(">H", payload[pos + 3 : pos + 5])[0]
        if ctype not in (20, 21, 22, 23) or not (0x0300 <= rec_ver <= 0x0304):
            break
        if rec_len == 0 or rec_len > 18432:
            break
        if not matched_any:
            protos.append("tls")
            fields["tls.record.content_type"] = str(ctype)
            fields["tls.record.version"] = f"0x{rec_ver:04x}"
            matched_any = True
        rec_end = min(pos + 5 + rec_len, len(payload))
        rec_body = payload[pos + 5 : rec_end]
        if ctype == 22 and len(rec_body) >= 6:
            hs_type = rec_body[0]
            if hs_type in (1, 2):  # ClientHello / ServerHello
                hs_ver = struct.unpack(">H", rec_body[4:6])[0]
                if 0x0300 <= hs_ver <= 0x0304 and "tls.handshake.version" not in fields:
                    fields["tls.handshake.version"] = f"0x{hs_ver:04x}"
                if hs_type == 1 and len(rec_body) > 38:
                    # Skip random(32), session_id
                    p = 38
                    if p < len(rec_body):
                        sid_len = rec_body[p]
                        p += 1 + sid_len
                    if p + 2 <= len(rec_body):
                        cs_len = struct.unpack(">H", rec_body[p : p + 2])[0]
                        p += 2
                        if cs_len >= 2 and p + 2 <= len(rec_body) and "tls.handshake.ciphersuite" not in fields:
                            cs0 = struct.unpack(">H", rec_body[p : p + 2])[0]
                            fields["tls.handshake.ciphersuite"] = f"0x{cs0:04x}"
                        p += cs_len
                    if p < len(rec_body):
                        comp_len = rec_body[p]
                        p += 1 + comp_len
                    if p + 2 <= len(rec_body):
                        ext_total = struct.unpack(">H", rec_body[p : p + 2])[0]
                        p += 2
                        ext_end = min(p + ext_total, len(rec_body))
                        while p + 4 <= ext_end:
                            ext_type, ext_len = struct.unpack(">HH", rec_body[p : p + 4])
                            p += 4
                            if p + ext_len > ext_end:
                                break
                            if ext_type == 0 and ext_len >= 5:  # SNI
                                list_len = struct.unpack(">H", rec_body[p : p + 2])[0]
                                sp = p + 2
                                s_end = min(sp + list_len, p + ext_len)
                                while sp + 3 <= s_end:
                                    sni_type = rec_body[sp]
                                    sni_len = struct.unpack(">H", rec_body[sp + 1 : sp + 3])[0]
                                    sp += 3
                                    if sp + sni_len > s_end:
                                        break
                                    if sni_type == 0 and "tls.handshake.extensions_server_name" not in fields:
                                        fields["tls.handshake.extensions_server_name"] = (
                                            rec_body[sp : sp + sni_len].decode("ascii", errors="replace")
                                        )
                                        break
                                    sp += sni_len
                            p += ext_len
                elif hs_type == 2 and len(rec_body) > 38:
                    p = 38
                    if p < len(rec_body):
                        sid_len = rec_body[p]
                        p += 1 + sid_len
                    if p + 2 <= len(rec_body) and "tls.handshake.ciphersuite" not in fields:
                        cs0 = struct.unpack(">H", rec_body[p : p + 2])[0]
                        fields["tls.handshake.ciphersuite"] = f"0x{cs0:04x}"
        pos = pos + 5 + rec_len
    return matched_any


def _parse_ip_transport(proto_num: int, payload: bytes, fields: dict[str, str], protos: list[str]) -> None:
    if proto_num == 6 and len(payload) >= 20:  # TCP
        sport, dport = struct.unpack(">HH", payload[:4])
        data_offset = (payload[12] >> 4) * 4
        if data_offset < 20 or data_offset > len(payload):
            return
        protos.append("tcp")
        fields["tcp.srcport"] = str(sport)
        fields["tcp.dstport"] = str(dport)
        app = payload[data_offset:]
        if app:
            fields["tcp.payload"] = app.hex()
            if not _parse_tls(app, fields, protos) and (sport == 53 or dport == 53) and len(app) > 2:
                _parse_dns(app[2:], fields, protos)
    elif proto_num == 17 and len(payload) >= 8:  # UDP
        sport, dport, udp_len = struct.unpack(">HHH", payload[:6])
        protos.append("udp")
        fields["udp.srcport"] = str(sport)
        fields["udp.dstport"] = str(dport)
        end = min(len(payload), udp_len) if udp_len >= 8 else len(payload)
        app = payload[8:end]
        if app:
            fields["udp.payload"] = app.hex()
            if not _parse_dns(app, fields, protos):
                protos.append("data")
                fields["data.data"] = app.hex()
    elif proto_num == 1:
        protos.append("icmp")
    elif proto_num == 2:
        protos.append("igmp")
    elif proto_num == 58:
        protos.append("icmpv6")


def _parse_ipv4(payload: bytes, fields: dict[str, str], protos: list[str]) -> None:
    if len(payload) < 20:
        return
    ihl = (payload[0] & 0x0F) * 4
    total_len = struct.unpack(">H", payload[2:4])[0]
    if ihl < 20 or ihl > len(payload):
        return
    end = min(len(payload), total_len) if total_len >= ihl else len(payload)
    proto_num = payload[9]
    fields["ip.src"] = str(ipaddress.IPv4Address(payload[12:16]))
    fields["ip.dst"] = str(ipaddress.IPv4Address(payload[16:20]))
    protos.append("ip")
    _parse_ip_transport(proto_num, payload[ihl:end], fields, protos)


def _parse_ipv6(payload: bytes, fields: dict[str, str], protos: list[str]) -> None:
    if len(payload) < 40:
        return
    payload_len, next_hdr = struct.unpack(">HB", payload[4:7])
    fields["ipv6.src"] = str(ipaddress.IPv6Address(payload[8:24]))
    fields["ipv6.dst"] = str(ipaddress.IPv6Address(payload[24:40]))
    protos.append("ipv6")
    pos = 40
    end = min(len(payload), 40 + payload_len) if payload_len > 0 else len(payload)
    while next_hdr in (0, 43, 44, 60) and pos + 8 <= end:
        if next_hdr == 44:
            next_hdr = payload[pos]
            pos += 8
        else:
            ext_len = (payload[pos + 1] + 1) * 8
            next_hdr = payload[pos]
            pos += ext_len
    _parse_ip_transport(next_hdr, payload[pos:end], fields, protos)


def _parse_ethertype(ethertype: int, payload: bytes, fields: dict[str, str], protos: list[str]) -> None:
    while ethertype in (0x8100, 0x88A8) and len(payload) >= 4:
        protos.append("vlan")
        ethertype = struct.unpack(">H", payload[2:4])[0]
        payload = payload[4:]
    protos.append("ethertype")
    if ethertype == 0x0800:
        _parse_ipv4(payload, fields, protos)
    elif ethertype == 0x86DD:
        _parse_ipv6(payload, fields, protos)
    elif ethertype == 0x0806:
        protos.append("arp")


def _format_uuid128(le_bytes: bytes) -> str:
    b = le_bytes[::-1]
    return (
        f"{b[0:4].hex()}-{b[4:6].hex()}-{b[6:8].hex()}-"
        f"{b[8:10].hex()}-{b[10:16].hex()}"
    )


def _parse_att(payload: bytes, fields: dict[str, str], att_uuids: dict[int, tuple[str, str]]) -> None:
    if not payload:
        return
    opcode = payload[0]
    fields["btatt.opcode"] = f"0x{opcode:02x}"

    # Track handle -> UUID mappings from ATT discovery responses
    if opcode == 0x05 and len(payload) >= 4:  # ATT_FIND_INFORMATION_RSP
        fmt = payload[1]
        step = 4 if fmt == 1 else (18 if fmt == 2 else 0)
        if step:
            for pos in range(2, len(payload) - step + 1, step):
                handle = struct.unpack("<H", payload[pos : pos + 2])[0]
                if fmt == 1:
                    u16 = struct.unpack("<H", payload[pos + 2 : pos + 4])[0]
                    att_uuids[handle] = (f"0x{u16:04x}", "")
                else:
                    att_uuids[handle] = ("", _format_uuid128(payload[pos + 2 : pos + 18]))
    elif opcode in (0x09, 0x11) and len(payload) >= 4:  # READ_BY_TYPE / READ_BY_GROUP_TYPE RSP
        item_len = payload[1]
        if item_len >= 6:
            for pos in range(2, len(payload) - item_len + 1, item_len):
                handle = struct.unpack("<H", payload[pos : pos + 2])[0]
                val = payload[pos + 2 : pos + item_len]
                # Characteristic declaration (value >= 5 bytes: props 1B + val_handle 2B + uuid)
                if opcode == 0x09 and len(val) in (5, 19):
                    val_handle = struct.unpack("<H", val[1:3])[0]
                    if len(val) == 5:
                        u16 = struct.unpack("<H", val[3:5])[0]
                        att_uuids[val_handle] = (f"0x{u16:04x}", "")
                    else:
                        att_uuids[val_handle] = ("", _format_uuid128(val[3:19]))
                elif opcode == 0x09 and len(val) == 2:
                    u16 = struct.unpack("<H", val)[0]
                    att_uuids[handle] = (f"0x{u16:04x}", "")

    if opcode in (0x12, 0x52, 0x1B, 0x1D) and len(payload) >= 3:
        handle = struct.unpack("<H", payload[1:3])[0]
        value = payload[3:]
        fields["btatt.handle"] = f"0x{handle:04x}"
        if value:
            fields["btatt.value"] = value.hex()
        u16, u128 = att_uuids.get(handle, ("", ""))
        if u16:
            fields["btatt.uuid16"] = u16
        if u128:
            fields["btatt.uuid128"] = u128


def _parse_bluetooth_hci(raw: bytes, with_phdr: bool, fields: dict[str, str], protos: list[str], att_uuids: dict[int, tuple[str, str]]) -> None:
    protos.append("bluetooth")
    pos = 4 if with_phdr else 0
    if pos >= len(raw):
        return
    protos.append("hci_h4")
    pkt_type = raw[pos]
    body = raw[pos + 1 :]
    if pkt_type == 0x01:
        protos.append("bthci_cmd")
    elif pkt_type == 0x04:
        protos.append("bthci_evt")
    elif pkt_type == 0x03:
        protos.append("bthci_sco")
    elif pkt_type == 0x02:
        protos.append("bthci_acl")
        if len(body) >= 8:
            handle_flags, acl_len = struct.unpack("<HH", body[:4])
            pb_flag = (handle_flags >> 12) & 0x03
            acl_payload = body[4 : 4 + acl_len]
            if pb_flag in (0, 2) and len(acl_payload) >= 4:
                l2_len, cid = struct.unpack("<HH", acl_payload[:4])
                l2_payload = acl_payload[4 : 4 + l2_len]
                protos.append("btl2cap")
                if cid == 0x0004:
                    protos.append("btatt")
                    _parse_att(l2_payload, fields, att_uuids)


def parse_capture(path: Path, *, max_packets: int | None = None, should_cancel=None) -> list[PacketRecord]:
    """Decode packets from a PCAP, PCAPNG, or BTSnoop file."""
    data = path.read_bytes()
    if data.startswith(b"btsnoop\x00"):
        iterator = _iter_btsnoop(data)
    elif data[:4] == b"\x0a\x0d\x0d\x0a":
        iterator = _iter_pcapng(data)
    elif data[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
        iterator = _iter_pcap(data)
    else:
        raise ValueError("Unsupported or unrecognized capture file format")

    att_uuids: dict[int, tuple[str, str]] = {}
    records: list[PacketRecord] = []
    for index, (epoch, orig_len, link_type, raw) in enumerate(iterator, start=1):
        if should_cancel and should_cancel():
            raise InterruptedError("Cancelled during capture parsing")
        fields: dict[str, str] = {
            "frame.number": str(index),
            "frame.time_epoch": f"{epoch:.9f}",
            "frame.len": str(orig_len),
        }
        protos: list[str] = []
        if link_type == LINKTYPE_ETHERNET and len(raw) >= 14:
            protos.append("eth")
            ethertype = struct.unpack(">H", raw[12:14])[0]
            _parse_ethertype(ethertype, raw[14:], fields, protos)
        elif link_type == LINKTYPE_LINUX_SLL and len(raw) >= 16:
            protos.append("sll")
            ethertype = struct.unpack(">H", raw[14:16])[0]
            _parse_ethertype(ethertype, raw[16:], fields, protos)
        elif link_type == LINKTYPE_RAW and raw:
            version = raw[0] >> 4
            if version == 4:
                _parse_ipv4(raw, fields, protos)
            elif version == 6:
                _parse_ipv6(raw, fields, protos)
        elif link_type in (LINKTYPE_BLUETOOTH_HCI_H4, LINKTYPE_BLUETOOTH_HCI_H4_WITH_PHDR):
            _parse_bluetooth_hci(
                raw,
                link_type == LINKTYPE_BLUETOOTH_HCI_H4_WITH_PHDR,
                fields,
                protos,
                att_uuids,
            )

        fields["frame.protocols"] = ":".join(protos)
        records.append(PacketRecord(index, epoch, orig_len, link_type, raw, fields))
        if max_packets is not None and len(records) >= max_packets:
            break
    return records


def run_tshark_compat(args: list[str], should_cancel=None) -> str:
    """Emulate the ``tshark -r <file> -T fields ...`` invocations used by ``ingest.py``."""
    capture_path: Path | None = None
    max_count: int | None = None
    display_filter = ""
    fields: list[str] = []

    i = 0
    while i < len(args):
        tok = str(args[i])
        if tok == "-r" and i + 1 < len(args):
            capture_path = Path(args[i + 1])
            i += 2
        elif tok == "-c" and i + 1 < len(args):
            max_count = int(args[i + 1])
            i += 2
        elif tok == "-Y" and i + 1 < len(args):
            display_filter = str(args[i + 1])
            i += 2
        elif tok == "-e" and i + 1 < len(args):
            fields.append(str(args[i + 1]))
            i += 2
        elif tok in ("-T", "-E") and i + 1 < len(args):
            i += 2
        else:
            i += 1

    if capture_path is None or not capture_path.is_file():
        raise FileNotFoundError(f"Capture file does not exist: {capture_path}")

    only_payload_packets = "tcp.payload || udp.payload || data.data || btatt.value" in display_filter
    records = parse_capture(
        capture_path,
        max_packets=max_count,
        should_cancel=should_cancel,
    )

    lines: list[str] = []
    for rec in records:
        if only_payload_packets:
            if rec.length > 65535:
                continue
            if not any(rec.fields.get(k) for k in ("tcp.payload", "udp.payload", "data.data", "btatt.value")):
                continue
        lines.append("\t".join(rec.fields.get(col, "") for col in fields))
        if max_count is not None and len(lines) >= max_count:
            break
    return "\n".join(lines) + ("\n" if lines else "")
