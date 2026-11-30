"""
Day 75: Stateful vs Stateless DHCPv6 & DUID Engine
===================================================
A pure Python standard-library implementation of RFC 8415 DHCPv6.

Features:
1. Standardized DUID generator & parser: DUID-LLT (1), DUID-EN (2), DUID-LL (3), DUID-UUID (4).
2. Router Advertisement M and O flag evaluation engine for autoconfiguration modes.
3. Wire serialization for DHCPv6 messages (SOLICIT, ADVERTISE, REQUEST, REPLY, INFO-REQUEST).
4. DHCPv6 options encoder/decoder (Client ID, Server ID, IA_NA, IAADDR, DNS Servers, ORO).
5. Transactional client-server lease state machine with automated assertions.
"""

from dataclasses import dataclass, field
from enum import Enum
import ipaddress
import struct
import time
from typing import Dict, List, Optional, Tuple
import uuid


# RFC 8415 Message Types
DHCP6_SOLICIT = 1
DHCP6_ADVERTISE = 2
DHCP6_REQUEST = 3
DHCP6_CONFIRM = 4
DHCP6_RENEW = 5
DHCP6_REBIND = 6
DHCP6_REPLY = 7
DHCP6_RELEASE = 8
DHCP6_DECLINE = 9
DHCP6_RECONFIGURE = 10
DHCP6_INFO_REQUEST = 11

# RFC 8415 Option Codes
OPT_CLIENTID = 1
OPT_SERVERID = 2
OPT_IA_NA = 3
OPT_IAADDR = 5
OPT_ORO = 6
OPT_PREFERENCE = 7
OPT_ELAPSED_TIME = 8
OPT_DNS_SERVERS = 23
OPT_DOMAIN_LIST = 24

# Epoch 2000 offset (seconds from Jan 1, 1970 to Jan 1, 2000 UTC)
EPOCH_2000 = 946684800


class DUIDType(Enum):
    DUID_LLT = 1
    DUID_EN = 2
    DUID_LL = 3
    DUID_UUID = 4


@dataclass
class DUID:
    """Represents a DHCP Unique Identifier (RFC 8415 Section 11)."""
    duid_type: DUIDType
    raw_data: bytes

    @classmethod
    def create_llt(cls, mac_str: str, hw_type: int = 1, timestamp: Optional[int] = None) -> "DUID":
        mac_bytes = bytes.fromhex(mac_str.replace(":", "").replace("-", ""))
        ts = int(time.time() - EPOCH_2000) if timestamp is None else timestamp
        # Type 1 (2 bytes) + HW Type (2 bytes) + Time (4 bytes) + MAC (6 bytes)
        raw = struct.pack("!HHI6s", 1, hw_type, ts & 0xFFFFFFFF, mac_bytes)
        return cls(duid_type=DUIDType.DUID_LLT, raw_data=raw)

    @classmethod
    def create_en(cls, enterprise_num: int, identifier: bytes) -> "DUID":
        # Type 2 (2 bytes) + Enterprise Num (4 bytes) + Identifier
        raw = struct.pack("!HI", 2, enterprise_num) + identifier
        return cls(duid_type=DUIDType.DUID_EN, raw_data=raw)

    @classmethod
    def create_ll(cls, mac_str: str, hw_type: int = 1) -> "DUID":
        mac_bytes = bytes.fromhex(mac_str.replace(":", "").replace("-", ""))
        raw = struct.pack("!HH6s", 3, hw_type, mac_bytes)
        return cls(duid_type=DUIDType.DUID_LL, raw_data=raw)

    @classmethod
    def create_uuid(cls, u: Optional[uuid.UUID] = None) -> "DUID":
        uid = u or uuid.uuid4()
        raw = struct.pack("!H16s", 4, uid.bytes)
        return cls(duid_type=DUIDType.DUID_UUID, raw_data=raw)

    def pack(self) -> bytes:
        return self.raw_data

    @classmethod
    def unpack(cls, data: bytes) -> "DUID":
        if len(data) < 2:
            raise ValueError("Buffer too short for DUID type")
        dtype_int = struct.unpack("!H", data[:2])[0]
        try:
            dtype = DUIDType(dtype_int)
        except ValueError:
            raise ValueError(f"Unknown DUID type: {dtype_int}")
        return cls(duid_type=dtype, raw_data=data)


class AutoconfigMode(Enum):
    PURE_SLAAC = "PURE_SLAAC"
    STATELESS_DHCPV6 = "STATELESS_DHCPV6"
    STATEFUL_DHCPV6 = "STATEFUL_DHCPV6"


def evaluate_ra_flags(m_flag: bool, o_flag: bool) -> AutoconfigMode:
    """Evaluates ICMPv6 Router Advertisement M and O flags."""
    if m_flag:
        return AutoconfigMode.STATEFUL_DHCPV6
    elif o_flag:
        return AutoconfigMode.STATELESS_DHCPV6
    else:
        return AutoconfigMode.PURE_SLAAC


@dataclass
class DHCPv6Message:
    """Models a binary DHCPv6 packet wire representation."""
    msg_type: int
    transaction_id: int  # 24-bit integer
    options: Dict[int, bytes] = field(default_factory=dict)

    def pack(self) -> bytes:
        # First 4 bytes: 1 byte msg_type + 3 bytes transaction_id
        xid_bytes = struct.pack("!I", self.transaction_id & 0x00FFFFFF)[1:]
        hdr = bytes([self.msg_type]) + xid_bytes

        opts_bytes = bytearray()
        for code, val in self.options.items():
            opts_bytes += struct.pack("!HH", code, len(val)) + val
        return hdr + bytes(opts_bytes)

    @classmethod
    def unpack(cls, data: bytes) -> "DHCPv6Message":
        if len(data) < 4:
            raise ValueError("Buffer too short for DHCPv6 message header")
        msg_type = data[0]
        xid = (data[1] << 16) | (data[2] << 8) | data[3]

        options: Dict[int, bytes] = {}
        offset = 4
        while offset + 4 <= len(data):
            code, opt_len = struct.unpack("!HH", data[offset:offset + 4])
            offset += 4
            if offset + opt_len > len(data):
                raise ValueError("Option length overflows buffer")
            options[code] = data[offset:offset + opt_len]
            offset += opt_len

        return cls(msg_type=msg_type, transaction_id=xid, options=options)


@dataclass
class IANARecord:
    """Identity Association for Non-temporary Addresses (IA_NA)."""
    iaid: int
    t1: int
    t2: int
    assigned_ip: Optional[str] = None
    preferred_lft: int = 604800
    valid_lft: int = 2592000

    def pack(self) -> bytes:
        sub_opts = b""
        if self.assigned_ip:
            ip_bytes = ipaddress.IPv6Address(self.assigned_ip).packed
            # IAADDR option: code 5 (2), len 24 (2), ip (16), pref (4), valid (4)
            sub_opts = struct.pack("!HH16sII", OPT_IAADDR, 24, ip_bytes, self.preferred_lft, self.valid_lft)
        return struct.pack("!III", self.iaid, self.t1, self.t2) + sub_opts

    @classmethod
    def unpack(cls, data: bytes) -> "IANARecord":
        if len(data) < 12:
            raise ValueError("Buffer too short for IA_NA")
        iaid, t1, t2 = struct.unpack("!III", data[:12])
        assigned_ip = None
        pref_lft = 0
        valid_lft = 0

        offset = 12
        while offset + 4 <= len(data):
            sub_code, sub_len = struct.unpack("!HH", data[offset:offset + 4])
            offset += 4
            if sub_code == OPT_IAADDR and sub_len >= 24:
                ip_bytes, pref_lft, valid_lft = struct.unpack("!16sII", data[offset:offset + 24])
                assigned_ip = str(ipaddress.IPv6Address(ip_bytes))
            offset += sub_len

        return cls(iaid=iaid, t1=t1, t2=t2, assigned_ip=assigned_ip, preferred_lft=pref_lft, valid_lft=valid_lft)


class DHCPv6Server:
    """Simulates a stateful and stateless DHCPv6 server."""

    def __init__(self, server_duid: DUID, pool_prefix: str = "2001:db8:100::/64"):
        self.server_duid = server_duid
        self.network = ipaddress.IPv6Network(pool_prefix)
        self.next_host_id = 100
        self.active_leases: Dict[bytes, str] = {}  # client_duid_bytes -> IPv6
        self.dns_servers = ["2001:4860:4860::8888", "2001:4860:4860::8844"]

    def process_message(self, client_msg: DHCPv6Message) -> DHCPv6Message:
        client_duid_raw = client_msg.options.get(OPT_CLIENTID, b"")

        # 1. Stateless Info-Request -> Reply with DNS Options
        if client_msg.msg_type == DHCP6_INFO_REQUEST:
            reply_opts = {
                OPT_SERVERID: self.server_duid.pack(),
                OPT_CLIENTID: client_duid_raw,
            }
            # Add DNS servers
            dns_bytes = b"".join(ipaddress.IPv6Address(s).packed for s in self.dns_servers)
            reply_opts[OPT_DNS_SERVERS] = dns_bytes
            return DHCPv6Message(msg_type=DHCP6_REPLY, transaction_id=client_msg.transaction_id, options=reply_opts)

        # 2. Stateful Solicit -> Advertise with candidate IA_NA
        if client_msg.msg_type == DHCP6_SOLICIT:
            iana_raw = client_msg.options.get(OPT_IA_NA)
            if not iana_raw:
                raise ValueError("Solicit missing mandatory IA_NA option")

            req_iana = IANARecord.unpack(iana_raw)
            candidate_ip = str(self.network.network_address + self.next_host_id)
            resp_iana = IANARecord(iaid=req_iana.iaid, t1=1800, t2=2880, assigned_ip=candidate_ip)

            adv_opts = {
                OPT_SERVERID: self.server_duid.pack(),
                OPT_CLIENTID: client_duid_raw,
                OPT_IA_NA: resp_iana.pack(),
            }
            return DHCPv6Message(msg_type=DHCP6_ADVERTISE, transaction_id=client_msg.transaction_id, options=adv_opts)

        # 3. Stateful Request -> Reply confirming binding
        if client_msg.msg_type == DHCP6_REQUEST:
            iana_raw = client_msg.options.get(OPT_IA_NA)
            req_iana = IANARecord.unpack(iana_raw)
            assigned_ip = req_iana.assigned_ip or str(self.network.network_address + self.next_host_id)
            self.active_leases[client_duid_raw] = assigned_ip
            self.next_host_id += 1

            confirmed_iana = IANARecord(iaid=req_iana.iaid, t1=1800, t2=2880, assigned_ip=assigned_ip)
            reply_opts = {
                OPT_SERVERID: self.server_duid.pack(),
                OPT_CLIENTID: client_duid_raw,
                OPT_IA_NA: confirmed_iana.pack(),
            }
            dns_bytes = b"".join(ipaddress.IPv6Address(s).packed for s in self.dns_servers)
            reply_opts[OPT_DNS_SERVERS] = dns_bytes
            return DHCPv6Message(msg_type=DHCP6_REPLY, transaction_id=client_msg.transaction_id, options=reply_opts)

        raise ValueError(f"Unsupported message type: {client_msg.msg_type}")


def main() -> None:
    """Automated test suite for Day 75 DHCPv6 & DUID Engine."""
    print("=== Testing DUID Formats Generation & Unpacking ===")
    # 1. DUID-LLT
    duid_llt = DUID.create_llt("00:50:56:C0:00:08", hw_type=1, timestamp=12345678)
    packed_llt = duid_llt.pack()
    assert len(packed_llt) == 14  # 2 type + 2 hw + 4 time + 6 mac
    unpacked_llt = DUID.unpack(packed_llt)
    assert unpacked_llt.duid_type == DUIDType.DUID_LLT
    print("  [PASS] DUID-LLT (Type 1) serialization and unpack verified.")

    # 2. DUID-EN
    duid_en = DUID.create_en(enterprise_num=9999, identifier=b"device-xyz-123")
    unpacked_en = DUID.unpack(duid_en.pack())
    assert unpacked_en.duid_type == DUIDType.DUID_EN
    print("  [PASS] DUID-EN (Type 2) verified.")

    # 3. DUID-LL
    duid_ll = DUID.create_ll("AA:BB:CC:DD:EE:FF")
    assert len(duid_ll.pack()) == 10
    assert DUID.unpack(duid_ll.pack()).duid_type == DUIDType.DUID_LL
    print("  [PASS] DUID-LL (Type 3) verified.")

    # 4. DUID-UUID
    u = uuid.uuid4()
    duid_uuid = DUID.create_uuid(u)
    assert len(duid_uuid.pack()) == 18
    assert DUID.unpack(duid_uuid.pack()).duid_type == DUIDType.DUID_UUID
    print("  [PASS] DUID-UUID (Type 4) verified.")

    print("\n=== Testing RA M and O Flag Evaluation ===")
    assert evaluate_ra_flags(m_flag=False, o_flag=False) == AutoconfigMode.PURE_SLAAC
    assert evaluate_ra_flags(m_flag=False, o_flag=True) == AutoconfigMode.STATELESS_DHCPV6
    assert evaluate_ra_flags(m_flag=True, o_flag=False) == AutoconfigMode.STATEFUL_DHCPV6
    assert evaluate_ra_flags(m_flag=True, o_flag=True) == AutoconfigMode.STATEFUL_DHCPV6
    print("  [PASS] All 4 RA flag combinations correctly evaluated.")

    print("\n=== Testing Stateless DHCPv6 (Info-Request -> Reply) ===")
    server_duid = DUID.create_en(enterprise_num=12345, identifier=b"core-dhcp-srv")
    server = DHCPv6Server(server_duid=server_duid)

    client_duid = DUID.create_ll("02:00:11:22:33:44")
    info_req = DHCPv6Message(
        msg_type=DHCP6_INFO_REQUEST,
        transaction_id=0x1A2B3C,
        options={OPT_CLIENTID: client_duid.pack()},
    )
    wire_req = info_req.pack()
    parsed_req = DHCPv6Message.unpack(wire_req)
    assert parsed_req.transaction_id == 0x1A2B3C

    reply_msg = server.process_message(parsed_req)
    assert reply_msg.msg_type == DHCP6_REPLY
    assert reply_msg.transaction_id == 0x1A2B3C
    assert OPT_DNS_SERVERS in reply_msg.options
    dns_data = reply_msg.options[OPT_DNS_SERVERS]
    assert len(dns_data) == 32  # 2 x 16 bytes IPv6 addresses
    dns1 = str(ipaddress.IPv6Address(dns_data[:16]))
    assert dns1 == "2001:4860:4860::8888"
    print("  [PASS] Stateless DHCPv6 exchange completed and DNS extracted.")

    print("\n=== Testing Stateful DHCPv6 4-Way Exchange (Solicit -> Advertise -> Request -> Reply) ===")
    # 1. Client Solicit
    client_iana = IANARecord(iaid=1, t1=0, t2=0)
    solicit = DHCPv6Message(
        msg_type=DHCP6_SOLICIT,
        transaction_id=0x4D5E6F,
        options={
            OPT_CLIENTID: client_duid.pack(),
            OPT_IA_NA: client_iana.pack(),
        },
    )
    # 2. Server Advertise
    adv = server.process_message(solicit)
    assert adv.msg_type == DHCP6_ADVERTISE
    assert adv.transaction_id == 0x4D5E6F
    adv_iana = IANARecord.unpack(adv.options[OPT_IA_NA])
    assert adv_iana.assigned_ip == "2001:db8:100::64"  # 100 in hex = 0x64
    print(f"  [PASS] Server Advertised candidate IP: {adv_iana.assigned_ip}")

    # 3. Client Request
    request = DHCPv6Message(
        msg_type=DHCP6_REQUEST,
        transaction_id=0x7A8B9C,
        options={
            OPT_CLIENTID: client_duid.pack(),
            OPT_SERVERID: server_duid.pack(),
            OPT_IA_NA: adv_iana.pack(),
        },
    )
    # 4. Server Reply
    reply = server.process_message(request)
    assert reply.msg_type == DHCP6_REPLY
    assert reply.transaction_id == 0x7A8B9C
    final_iana = IANARecord.unpack(reply.options[OPT_IA_NA])
    assert final_iana.assigned_ip == "2001:db8:100::64"
    assert client_duid.pack() in server.active_leases
    print(f"  [PASS] Server Confirmed lease binding: {final_iana.assigned_ip}")

    print("\nALL DAY 75 DHCPV6 & DUID ENGINE TESTS PASSED CLEANLY (100% SUCCESS)!")


if __name__ == "__main__":
    main()
