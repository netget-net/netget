#!/usr/bin/env python3
"""Regenerate `fuzz/corpus/` — the committed seed inputs for every fuzz target.

Run as: `python3 fuzz/seed_corpus.py .` from the repository root.

Two kinds of seed live here, and the second is the one worth understanding.

**Valid messages.** A fuzzer that starts from random bytes spends its whole budget
rediscovering the header of every protocol. These are the shapes the real decoders
accept, from the protocols' own tests and their RFCs, so libFuzzer starts at the edges
that matter instead of at byte zero.

**Depth bombs**, for the decoders that have a nesting guard. Coverage-guided
fuzzing gives *no gradient toward depth*: a value nested 10,000 deep executes exactly
the same basic blocks as one nested 3 deep, so libFuzzer scores it as uninteresting and
throws it away. It will not grow one on its own. This was measured, not assumed — with
`utils::bencode`'s guard removed and no deep seed, 300 seconds and 15.5M executions
found nothing; with the bomb seeded, the same build died in 2.8 seconds. Every one of
this repository's eight stack overflows is in that class, so a corpus without depth in it
cannot find the next one.

With the guards in place the bombs are refused in microseconds and nothing downstream
sees them, so they cost the running fuzzer nothing. They exist for the day a guard
regresses.

This file is the provenance for the otherwise-opaque binary blobs; edit it rather than
the blobs.
"""
import os
import struct
import sys

ROOT = sys.argv[1]
CORPUS = os.path.join(ROOT, "fuzz", "corpus")


def write(target, name, data):
    d = os.path.join(CORPUS, target)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, name), "wb") as f:
        f.write(data)


# --- bencode: KRPC ping, and the shapes the guard has to get right ---------
write("bencode_structure", "krpc_ping",
      b"d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe")
write("bencode_structure", "krpc_find_node",
      b"d1:ad2:id20:abcdefghij01234567896:target20:mnopqrstuvwxyz123456e"
      b"1:q9:find_node1:t2:aa1:y1:qe")
write("bencode_structure", "int", b"i42e")
write("bencode_structure", "negative_int", b"i-1e")
write("bencode_structure", "list", b"l4:spam4:eggse")
write("bencode_structure", "nested", b"lli1eeli2eee")
write("bencode_structure", "empty_string", b"0:")
write("bencode_structure", "at_depth_limit", b"l" * 32 + b"e" * 32)

# A depth bomb, deliberately committed as a seed. With the guard in place it is refused
# in microseconds and nothing downstream sees it, so it costs the fuzzer nothing. Its
# purpose is the day the guard regresses: coverage-guided fuzzing gives **no gradient
# toward nesting depth** — a deeper value exercises exactly the same basic blocks, so
# libFuzzer discards it as uninteresting and will not grow one on its own. Measured here:
# with the guard removed and no deep seed, 300 seconds and 15.5M executions found nothing;
# with this seed present the crash is immediate. A depth-class bug is found only if the
# corpus already contains depth.
#
# It also sets libFuzzer's default -max_len (which it infers from the largest corpus
# entry), so the depth needed to overflow an 8 MiB main thread is reachable at all —
# under the 4096-byte default it is not. Note the module doc's "9,215 levels" figure is
# from a debug build; measured against this optimised fuzz build 12,000 levels survived
# and 20,000 died, so the bomb is sized well past either.
write("bencode_structure", "depth_bomb", b"l" * 32768)

# --- SNMP: v2c GetRequest for sysDescr.0 (1.3.6.1.2.1.1.1.0) --------------
def ber(tag, payload):
    if len(payload) < 0x80:
        return bytes([tag, len(payload)]) + payload
    ln = len(payload).to_bytes((len(payload).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(ln)]) + ln + payload


oid_sysdescr = bytes([0x2B, 6, 1, 2, 1, 1, 1, 0])  # 1.3 packed, then the rest
varbind = ber(0x30, ber(0x06, oid_sysdescr) + ber(0x05, b""))
varbinds = ber(0x30, varbind)
pdu = ber(0xA0, ber(0x02, b"\x00\x00\x00\x01") + ber(0x02, b"\x00") +
          ber(0x02, b"\x00") + varbinds)
for community in (b"public", b"private"):
    msg = ber(0x30, ber(0x02, b"\x01") + ber(0x04, community) + pdu)
    write("snmp_ber", "getrequest_" + community.decode(), msg)
write("snmp_ber", "at_depth_limit", b"".join(bytes([0x30, 0x80]) for _ in range(15)) +
      b"\x05\x00" + b"\x00\x00" * 15)
write("snmp_ber", "depth_bomb",
      b"".join(bytes([0x30, 0x80]) for _ in range(16384)))

# --- AMQP field table: {"product": S"NetGet", "copy": t True} -------------
def amqp_shortstr(s):
    return bytes([len(s)]) + s


def amqp_longstr(s):
    return struct.pack(">I", len(s)) + s


entries = (amqp_shortstr(b"product") + b"S" + amqp_longstr(b"NetGet") +
           amqp_shortstr(b"copy") + b"t" + b"\x01" +
           amqp_shortstr(b"count") + b"I" + struct.pack(">i", 7))
write("amqp_field_table", "client_properties", struct.pack(">I", len(entries)) + entries)
nested_inner = amqp_shortstr(b"a") + b"s" + amqp_shortstr(b"b")
nested = amqp_shortstr(b"caps") + b"F" + struct.pack(">I", len(nested_inner)) + nested_inner
write("amqp_field_table", "nested_table", struct.pack(">I", len(nested)) + nested)
write("amqp_field_table", "empty", struct.pack(">I", 0))

# Nested AMQP field tables cost the peer five bytes per level, which is what made one
# 128 KiB frame worth ~26,000 levels before MAX_FIELD_TABLE_DEPTH existed.
def amqp_nest(levels):
    inner = struct.pack(">I", 0)
    for _ in range(levels):
        body = amqp_shortstr(b"n") + b"F" + inner
        inner = struct.pack(">I", len(body)) + body
    return inner


write("amqp_field_table", "depth_bomb", amqp_nest(6000))

# --- NATS: the target's first byte is max_payload, the rest is the wire ----
NATS_PREFIX = b"\x40"  # 0x40 << 24 = 1 GiB payload bound
for name, frame in [
    ("connect", b"CONNECT {\"verbose\":false}\r\n"),
    ("ping", b"PING\r\n"),
    ("sub", b"SUB foo.bar 1\r\n"),
    ("pub", b"PUB foo.bar 5\r\nhello\r\n"),
    ("hpub", b"HPUB foo 22 27\r\nNATS/1.0\r\nX-A: b\r\n\r\nhello\r\n"),
    ("unsub", b"UNSUB 1 5\r\n"),
]:
    write("nats_frame", name, NATS_PREFIX + frame)
# NATS does not nest either. Its stack overflow was `parse_frame` recursing once per blank line
# (8 KB of newlines, one `read`, killed the process); `blank_line_prefix_len` is now a loop.
# The blank-line run is that class's depth bomb: 32 Ki of them ahead of a PING.
write("nats_frame", "blank_line_bomb", NATS_PREFIX + b"\r\n" * 32768 + b"PING\r\n")

# --- STOMP ----------------------------------------------------------------
write("stomp_frame", "connect",
      b"CONNECT\naccept-version:1.2\nhost:localhost\n\n\x00")
write("stomp_frame", "send_with_len",
      b"SEND\ndestination:/queue/a\ncontent-length:5\n\nhello\x00")
write("stomp_frame", "send_no_len", b"SEND\ndestination:/queue/a\n\nhello\x00")
write("stomp_frame", "subscribe",
      b"SUBSCRIBE\nid:0\ndestination:/queue/a\nack:client\n\n\x00")
write("stomp_frame", "escaped_header",
      b"SEND\ndestination:/queue/a\nx\\ckey:v\\nal\n\n\x00")
write("stomp_frame", "heartbeat", b"\n")
# STOMP does not nest: headers are a flat, MAX_HEADERS-bounded list and the inter-frame EOL
# drain is a loop. The recursion this framer once had was per blank line, so the equivalent of
# a depth bomb is a long run of them — 32 Ki heart-beats ahead of one frame. It costs the
# iterative drain nothing and is here for the day someone makes it recursive again.
write("stomp_frame", "blank_line_bomb", b"\r\n" * 32768 + b"SEND\ndestination:/q\n\nx\x00")

# --- RADIUS: Access-Request with User-Name and User-Password --------------
attrs = (bytes([1, 2 + 5]) + b"alice" +
         bytes([2, 2 + 16]) + bytes(range(16)) +
         bytes([4, 6]) + bytes([127, 0, 0, 1]) +
         bytes([5, 6]) + struct.pack(">I", 1))
pkt = bytes([1, 42]) + struct.pack(">H", 20 + len(attrs)) + bytes(range(16, 32)) + attrs
write("radius_packet", "access_request", pkt)
acct = (bytes([40, 6]) + struct.pack(">I", 1) + bytes([1, 2 + 5]) + b"alice")
write("radius_packet", "accounting_request",
      bytes([4, 7]) + struct.pack(">H", 20 + len(acct)) + bytes(16) + acct)

# --- DNS: a standard A query for example.com ------------------------------
def dns_name(host):
    out = b""
    for label in host.split(b"."):
        out += bytes([len(label)]) + label
    return out + b"\x00"


q = (struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) +
     dns_name(b"example.com") + struct.pack(">HH", 1, 1))
write("dns_message", "a_query", q)
resp = (struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0) +
        dns_name(b"example.com") + struct.pack(">HH", 1, 1) +
        b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 300, 4) + bytes([93, 184, 216, 34]))
write("dns_message", "a_response", resp)
write("dns_message", "compression_pointer_loop",
      struct.pack(">HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c" +
      struct.pack(">HH", 1, 1))

# --- LLDP: chassis id + port id + TTL + end ------------------------------
def lldp_tlv(t, v):
    return struct.pack(">H", (t << 9) | len(v)) + v


lldpdu = (lldp_tlv(1, b"\x04" + bytes([0, 0x0C, 0x29, 1, 2, 3])) +
          lldp_tlv(2, b"\x05" + b"eth0") +
          lldp_tlv(3, struct.pack(">H", 120)) +
          lldp_tlv(5, b"netget") +
          lldp_tlv(0, b""))
write("lldp_frame", "lldpdu", lldpdu)
write("lldp_frame", "full_frame",
      b"\x01\x80\xc2\x00\x00\x0e" + bytes([0, 0x0C, 0x29, 1, 2, 3]) +
      b"\x88\xcc" + lldpdu)

# --- CDP: version/ttl/checksum + device-id TLV ---------------------------
def cdp_tlv(t, v):
    return struct.pack(">HH", t, len(v) + 4) + v


cdp_body = cdp_tlv(1, b"switch1") + cdp_tlv(3, b"Ethernet0/1") + cdp_tlv(5, b"IOS")
cdp_payload = bytes([2, 180]) + b"\x00\x00" + cdp_body
write("cdp_frame", "payload", cdp_payload)
write("cdp_frame", "full_frame",
      b"\x01\x00\x0c\xcc\xcc\xcc" + bytes([0, 0x0C, 0x29, 1, 2, 3]) +
      struct.pack(">H", len(cdp_payload) + 8) +
      b"\xaa\xaa\x03\x00\x00\x0c\x20\x00" + cdp_payload)

# --- Modbus: MBAP + read holding registers / write single ---------------
def mbap(tid, unit, pdu):
    return struct.pack(">HHHB", tid, 0, len(pdu) + 1, unit) + pdu


write("modbus_adu", "read_holding", mbap(1, 1, bytes([3]) + struct.pack(">HH", 0, 10)))
write("modbus_adu", "read_coils", mbap(2, 1, bytes([1]) + struct.pack(">HH", 0, 8)))
write("modbus_adu", "write_single", mbap(3, 1, bytes([6]) + struct.pack(">HH", 1, 0xABCD)))
write("modbus_adu", "two_adus",
      mbap(4, 1, bytes([3]) + struct.pack(">HH", 0, 1)) +
      mbap(5, 1, bytes([3]) + struct.pack(">HH", 1, 1)))
# Modbus has no nesting — an ADU is a flat header and a flat PDU, and no decoder here calls
# itself — so there is no depth bomb to plant. What a peer controls instead is every length
# it declares, and these seeds sit on each one. `max_adu` is exactly MAX_ADU_LEN (MBAP length
# 254); `over_max_adu` is the same frame one octet longer (length 255, refused);
# `declared_longer_than_sent` announces 254 and carries 5 (must ask for more, never read past
# the end); `zero_length` and `not_modbus` are the two framing refusals.
write("modbus_adu", "max_adu", mbap(6, 1, bytes([0x41]) + b"\xaa" * 252))
write("modbus_adu", "over_max_adu", mbap(7, 1, bytes([0x41]) + b"\xaa" * 253))
write("modbus_adu", "declared_longer_than_sent",
      struct.pack(">HHHB", 8, 0, 254, 1) + bytes([3]) + struct.pack(">HH", 0, 1))
write("modbus_adu", "zero_length", struct.pack(">HHHB", 9, 0, 0, 1))
write("modbus_adu", "not_modbus", struct.pack(">HHHB", 10, 7, 6, 1) + bytes([3, 0, 0, 0, 1]))
# The PDU-level lengths: each quantity limit at its maximum, and a write whose byte count
# disagrees with its quantity.
write("modbus_adu", "read_coils_max", mbap(11, 1, bytes([1]) + struct.pack(">HH", 0, 2000)))
write("modbus_adu", "read_registers_max",
      mbap(12, 1, bytes([3]) + struct.pack(">HH", 0xFFFF - 124, 125)))
write("modbus_adu", "write_coils_max",
      mbap(13, 1, bytes([0x0F]) + struct.pack(">HHB", 0, 1968, 246) + b"\x55" * 246))
write("modbus_adu", "write_registers_max",
      mbap(14, 1, bytes([0x10]) + struct.pack(">HHB", 0, 123, 246) + b"\x00\x01" * 123))
write("modbus_adu", "byte_count_mismatch",
      mbap(15, 1, bytes([0x10]) + struct.pack(">HHB", 0, 2, 3) + b"\x00\x0a\x01"))

# --- CoAP: confirmable GET /.well-known/core ----------------------------
def coap_opt(delta, value):
    ln = len(value)
    assert delta < 13 and ln < 13
    return bytes([(delta << 4) | ln]) + value


get = (bytes([0x40 | 0x02, 0x01]) + struct.pack(">H", 0x1234) + b"\xab\xcd" +
       coap_opt(11, b".well-known") + coap_opt(0, b"core"))
write("coap_message", "get_wellknown", get)
write("coap_message", "empty_ack", bytes([0x60, 0x00]) + struct.pack(">H", 0x1234))
post = (bytes([0x40 | 0x02, 0x02]) + struct.pack(">H", 1) + b"\x01\x02" +
        coap_opt(11, b"sensor") + b"\xff" + b"23.5")
write("coap_message", "post_payload", post)

# CoAP has no nesting, so it has no depth bomb — the equivalent blind spot is the
# option delta/length *extension* encodings, and none of the three seeds above reaches
# one. Nibble 13 means "one more byte, +13"; nibble 14 means "two more bytes, +269", and
# `read_extended` saturates that addition. Every length a peer can state that the walker
# must then not run past lives behind those two nibbles, so without a seed here a
# coverage-guided run explores only the 0-12 forms and reports clean for the encoding
# that actually carries the arithmetic.
def coap_opt_ext(delta, value):
    """One option using the 13 form for the delta and, past 12 octets, for the length."""
    ln = len(value)
    assert 13 <= delta < 269 and 13 <= ln < 269
    return bytes([(13 << 4) | 13, delta - 13, ln - 13]) + value


ext13 = (bytes([0x40 | 0x02, 0x01]) + struct.pack(">H", 0x4711) + b"\xde\xad\xbe\xef" +
         coap_opt_ext(60, b"x" * 40))
write("coap_message", "option_delta_ext13", ext13)
# The 14 form on both nibbles: delta 600 (-> 331 in two bytes) and a 300-octet value.
ext14 = (bytes([0x40 | 0x02, 0x01]) + struct.pack(">H", 0x4712) + b"\xde\xad\xbe\xef" +
         bytes([(14 << 4) | 14]) + struct.pack(">H", 600 - 269) +
         struct.pack(">H", 300 - 269) + b"y" * 300)
write("coap_message", "option_delta_ext14", ext14)

# --- HSRP v1 hello and a v2 TLV ----------------------------------------
v1 = (bytes([0, 0, 3, 1, 100, 1, 10]) + b"cisco\x00\x00\x00" +
      bytes([192, 168, 1, 1]))
write("hsrp_message", "v1_hello", v1)
v2_body = (bytes([4, 0]) + bytes([1, 100, 1, 10]) + struct.pack(">H", 1) +
           bytes([0, 0x0C, 0x29, 1, 2, 3]) + bytes([192, 168, 1, 1]))
write("hsrp_message", "v2_hello", bytes([1, len(v2_body)]) + v2_body)

# --- M3UA: DATA and ASPUP ----------------------------------------------
def m3ua_param(tag, value):
    pad = (-len(value)) % 4
    return struct.pack(">HH", tag, len(value) + 4) + value + b"\x00" * pad


protocol_data = (struct.pack(">II", 1, 2) + bytes([3, 0, 0, 0]) + b"payload")
data_params = m3ua_param(0x0210, protocol_data)
write("m3ua_message", "data",
      bytes([1, 0, 1, 1]) + struct.pack(">I", 8 + len(data_params)) + data_params)
aspup = m3ua_param(0x0011, struct.pack(">I", 1))
write("m3ua_message", "aspup",
      bytes([1, 0, 3, 1]) + struct.pack(">I", 8 + len(aspup)) + aspup)

# --- BGP: first byte is asn4, then marker+length+type -------------------
MARKER = b"\xff" * 16
keepalive = MARKER + struct.pack(">HB", 19, 4)
write("bgp_message", "keepalive", b"\x01" + keepalive)
open_body = (bytes([4]) + struct.pack(">HH", 65001, 180) +
             bytes([192, 168, 1, 1]) + bytes([0]))
write("bgp_message", "open",
      b"\x01" + MARKER + struct.pack(">HB", 19 + len(open_body), 1) + open_body)
notification = MARKER + struct.pack(">HB", 21, 3) + bytes([6, 0])
write("bgp_message", "notification", b"\x00" + notification)


# BGP path attributes do not nest in anything netgauze 0.7 decodes: every PathAttributeValue
# variant is a flat value or a flat list, and ATTR_SET (RFC 6368), the one attribute that would
# contain attributes, is not implemented. So there is no depth bomb; the lengths are what a
# peer controls, and the corpus had no UPDATE at all. These seed one ordinary UPDATE and one at
# BGP's 4096-octet maximum, carried by a long AS_PATH.
def bgp_attr(flags, code, value):
    if len(value) > 255:
        return bytes([flags | 0x10, code]) + struct.pack(">H", len(value)) + value
    return bytes([flags, code, len(value)]) + value


def bgp_update(attrs, nlri):
    body = struct.pack(">H", 0) + struct.pack(">H", len(attrs)) + attrs + nlri
    return MARKER + struct.pack(">HB", 19 + len(body), 2) + body


update_attrs = (bgp_attr(0x40, 1, b"\x00") +
                bgp_attr(0x40, 2, bytes([2, 2]) + struct.pack(">II", 65001, 65002)) +
                bgp_attr(0x40, 3, bytes([192, 0, 2, 1])))
write("bgp_message", "update_ipv4",
      b"\x01" + bgp_update(update_attrs, bytes([24, 198, 51, 100])))
# 4096 = header 19 + two length fields 4 + ORIGIN 4 + AS_PATH (4-byte extended header + P) +
# NEXT_HOP 7 + NLRI 4, so the AS_PATH value is P = 4054 octets: five AS_SEQUENCE segments
# (a segment holds at most 255 four-byte ASNs, and 2k + 4N = 4054 needs k odd) of 1011 ASNs.
as_path = b""
for n in (255, 255, 255, 245, 1):
    as_path += bytes([2, n]) + b"".join(struct.pack(">I", 64512 + i) for i in range(n))
assert len(as_path) == 4054
max_attrs = (bgp_attr(0x40, 1, b"\x00") + bgp_attr(0x40, 2, as_path) +
             bgp_attr(0x40, 3, bytes([192, 0, 2, 1])))
max_update = bgp_update(max_attrs, bytes([24, 198, 51, 100]))
assert len(max_update) == 4096
write("bgp_message", "update_max_len", b"\x01" + max_update)

# --- NDEF: a text record and a URI record ------------------------------
text_payload = bytes([2]) + b"en" + b"hello"
write("ndef_message", "text_record",
      bytes([0xD1, 1, len(text_payload)]) + b"T" + text_payload)
uri_payload = bytes([0x03]) + b"netget.net"
write("ndef_message", "uri_record",
      bytes([0xD1, 1, len(uri_payload)]) + b"U" + uri_payload)
write("ndef_message", "two_records",
      bytes([0x91, 1, len(text_payload)]) + b"T" + text_payload +
      bytes([0x51, 1, len(uri_payload)]) + b"U" + uri_payload)

# --- ISO 7816 APDUs ----------------------------------------------------
write("nfc_apdu", "select_ndef", bytes([0x00, 0xA4, 0x04, 0x00, 0x07]) +
      bytes([0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01]) + bytes([0x00]))
write("nfc_apdu", "read_binary", bytes([0x00, 0xB0, 0x00, 0x00, 0x0F]))
write("nfc_apdu", "case1", bytes([0x00, 0x20, 0x00, 0x00]))
write("nfc_apdu", "extended",
      bytes([0x00, 0xB0, 0x00, 0x00, 0x00, 0x01, 0x00]) + bytes(256))

# --- NFS record markers: last-fragment bit is the high bit --------------
LAST = 0x80000000
write("nfs_record_guard", "single_small", struct.pack(">I", LAST | 100))
write("nfs_record_guard", "two_fragments",
      struct.pack(">I", 1024) + struct.pack(">I", LAST | 1024))
write("nfs_record_guard", "many_fragments",
      b"".join(struct.pack(">I", 512) for _ in range(8)) +
      struct.pack(">I", LAST | 512))
write("nfs_record_guard", "oversized_announce", struct.pack(">I", LAST | 0x7FFFFFFF))


# --- RESP2: what redis-cli and redis-rs send, and the shapes utils::resp refuses ---
def resp_command(*args):
    out = b"*%d\r\n" % len(args)
    for a in args:
        out += b"$%d\r\n%s\r\n" % (len(a), a)
    return out


write("resp_frame", "ping", resp_command(b"PING"))
write("resp_frame", "set", resp_command(b"SET", b"key", b"value"))
write("resp_frame", "pipelined", resp_command(b"PING") + resp_command(b"GET", b"k"))
write("resp_frame", "reply_shapes",
      b"*5\r\n+OK\r\n:42\r\n$-1\r\n*-1\r\n*2\r\n$0\r\n\r\n-ERR no\r\n")
write("resp_frame", "incomplete_bulk", b"*1\r\n$10\r\nabc")
write("resp_frame", "at_depth_limit", b"*1\r\n" * 32 + b":1\r\n")
# A declared length the 64 MiB buffer can never satisfy, refused on the header line.
write("resp_frame", "huge_declared_len", b"*4000000000\r\n")
write("resp_frame", "huge_declared_bulk", b"*1\r\n$4000000000\r\n")
# 65,536 levels at four bytes each: enough to overflow the fuzzer's 8 MiB main thread
# when the guard is removed (verified), and the input that sets libFuzzer's -max_len.
write("resp_frame", "depth_bomb", b"*1\r\n" * 65536 + b":1\r\n")


# --- BSON: MongoDB command documents, and the shapes utils::bson_depth refuses ---
def bson_doc(elements):
    return struct.pack("<i", 4 + len(elements) + 1) + elements + b"\x00"


def bson_el(kind, key, value):
    return bytes([kind]) + key + b"\x00" + value


def bson_str(s):
    return struct.pack("<i", len(s) + 1) + s + b"\x00"


def bson_nested(levels):
    """`levels` documents in all, `{a: {a: ... {} ...}}`, built without quadratic copying."""
    sizes = [5 + 8 * i for i in range(levels)]  # innermost first
    head = b"".join(struct.pack("<i", sizes[i]) + b"\x03a\x00"
                    for i in range(levels - 1, 0, -1))
    return head + bson_doc(b"") + b"\x00" * (levels - 1)


write("bson_document", "hello", bson_doc(
    bson_el(0x10, b"hello", struct.pack("<i", 1)) + bson_el(0x02, b"$db", bson_str(b"admin"))))
write("bson_document", "find_with_filter", bson_doc(
    bson_el(0x02, b"find", bson_str(b"users")) +
    bson_el(0x03, b"filter", bson_doc(bson_el(0x03, b"age", bson_doc(
        bson_el(0x10, b"$gte", struct.pack("<i", 25)))))) +
    bson_el(0x02, b"$db", bson_str(b"test"))))
write("bson_document", "insert_array", bson_doc(
    bson_el(0x02, b"insert", bson_str(b"users")) +
    bson_el(0x04, b"documents", bson_doc(
        bson_el(0x03, b"0", bson_doc(bson_el(0x02, b"name", bson_str(b"Alice")))) +
        bson_el(0x03, b"1", bson_doc(bson_el(0x02, b"name", bson_str(b"Bob")))))) +
    bson_el(0x02, b"$db", bson_str(b"test"))))
write("bson_document", "every_type", bson_doc(
    bson_el(0x01, b"d", struct.pack("<d", 1.5)) +
    bson_el(0x05, b"bin", struct.pack("<i", 3) + b"\x00abc") +
    bson_el(0x06, b"u", b"") +
    bson_el(0x07, b"oid", bytes(range(12))) +
    bson_el(0x08, b"t", b"\x01") +
    bson_el(0x09, b"dt", struct.pack("<q", 0)) +
    bson_el(0x0A, b"n", b"") +
    bson_el(0x0B, b"re", b"^a\x00i\x00") +
    bson_el(0x0C, b"ptr", bson_str(b"db.c") + bytes(12)) +
    bson_el(0x0D, b"js", bson_str(b"x")) +
    bson_el(0x0E, b"sym", bson_str(b"s")) +
    bson_el(0x11, b"ts", struct.pack("<q", 1)) +
    bson_el(0x12, b"i64", struct.pack("<q", -1)) +
    bson_el(0x13, b"dec", bytes(16)) +
    bson_el(0x7F, b"max", b"") +
    bson_el(0xFF, b"min", b"")))
code = bson_str(b"f()")
scope = bson_doc(bson_el(0x10, b"x", struct.pack("<i", 1)))
write("bson_document", "code_with_scope", bson_doc(
    bson_el(0x0F, b"cws", struct.pack("<i", 4 + len(code) + len(scope)) + code + scope)))
write("bson_document", "at_depth_limit", bson_nested(64))
# A document declaring 2 GiB: bson's reader_to_vec would reserve that before finding out.
write("bson_document", "huge_declared_len", struct.pack("<i", 0x7FFFFFFF) + b"\x00")
# 16,384 levels at eight bytes each (~128 KiB): past the 4,861 that overflow the fuzzer's
# 8 MiB main thread in a release build when the guard is removed (verified).
write("bson_document", "depth_bomb", bson_nested(16384))


# --- LDAP: SearchRequests, and the filter nesting MAX_FILTER_DEPTH bounds ---
def ber_len(n):
    if n < 0x80:
        return bytes([n])
    if n < 0x100:
        return bytes([0x81, n])
    if n < 0x10000:
        return b"\x82" + struct.pack(">H", n)
    return b"\x83" + n.to_bytes(3, "big")


def tlv(tag, value):
    return bytes([tag]) + ber_len(len(value)) + value


def ldap_search(filter_bytes, msg_id=1):
    body = (tlv(0x04, b"dc=example,dc=com") + tlv(0x0A, b"\x02") + tlv(0x0A, b"\x00") +
            tlv(0x02, b"\x00") + tlv(0x02, b"\x00") + tlv(0x01, b"\x00") +
            filter_bytes + tlv(0x30, tlv(0x04, b"cn") + tlv(0x04, b"mail")))
    return tlv(0x30, tlv(0x02, bytes([msg_id])) + tlv(0x63, body))


def ldap_nested_and(levels, inner):
    """`levels` nested `&` filters around `inner`, built without quadratic copying."""
    headers = []
    size = len(inner)
    for _ in range(levels):
        header = b"\xa0" + ber_len(size)
        headers.append(header)
        size += len(header)
    return b"".join(reversed(headers)) + inner


ldap_eq = tlv(0xA3, tlv(0x04, b"uid") + tlv(0x04, b"alice"))
write("ldap_filter", "search_equality", ldap_search(ldap_eq))
write("ldap_filter", "search_present", ldap_search(tlv(0x87, b"objectClass")))
write("ldap_filter", "search_and_or_not", ldap_search(tlv(0xA0,
      ldap_eq + tlv(0xA1, tlv(0xA3, tlv(0x04, b"ou") + tlv(0x04, b"eng")) +
                    tlv(0xA2, tlv(0x87, b"disabled"))))))
write("ldap_filter", "search_substrings", ldap_search(tlv(0xA4,
      tlv(0x04, b"cn") + tlv(0x30, tlv(0x80, b"al") + tlv(0x81, b"ic") + tlv(0x82, b"e")))))
write("ldap_filter", "bind_simple",
      tlv(0x30, tlv(0x02, b"\x01") + tlv(0x60, tlv(0x02, b"\x03") + tlv(0x04, b"cn=admin") +
                                         tlv(0x80, b"secret"))))
# render_filter stops at depth 32: the equality inside 32 `&`s is the first thing it elides.
write("ldap_filter", "at_depth_limit", ldap_search(ldap_nested_and(32, ldap_eq)))
# 60,000 levels at ~5 bytes each (~300 KiB, under the 1 MiB MAX_LDAP_MESSAGE, so it is framed
# and reaches the renderer): with the depth check removed this overflows the fuzzer's 8 MiB
# main thread (verified).
write("ldap_filter", "depth_bomb", ldap_search(ldap_nested_and(60000, ldap_eq)))
# The other request decoders the session dispatches to: add, modify, delete.
LDAP_NEW_DN = b"cn=new,dc=example,dc=com"
write("ldap_filter", "add_request",
      tlv(0x30, tlv(0x02, b"\x02") + tlv(0x68, tlv(0x04, LDAP_NEW_DN) + tlv(0x30,
          tlv(0x30, tlv(0x04, b"objectClass") +
              tlv(0x31, tlv(0x04, b"person") + tlv(0x04, b"top"))) +
          tlv(0x30, tlv(0x04, b"cn") + tlv(0x31, tlv(0x04, b"new")))))))
write("ldap_filter", "modify_request",
      tlv(0x30, tlv(0x02, b"\x03") + tlv(0x66, tlv(0x04, LDAP_NEW_DN) + tlv(0x30,
          tlv(0x30, tlv(0x0A, b"\x02") +
              tlv(0x30, tlv(0x04, b"mail") + tlv(0x31, tlv(0x04, b"n@example.com")))) +
          tlv(0x30, tlv(0x0A, b"\x01") + tlv(0x30, tlv(0x04, b"description") + tlv(0x31, b"")))))))
write("ldap_filter", "delete_request", tlv(0x30, tlv(0x02, b"\x04") + tlv(0x4A, LDAP_NEW_DN)))
# The flat walkers' long axis: one modify carrying 70 000 of the smallest change the walker
# reads (~840 KiB, under MAX_LDAP_MESSAGE and libFuzzer's 1 MiB -max_len inference).
ldap_small_change = tlv(0x30, tlv(0x0A, b"\x02") + tlv(0x30, tlv(0x04, b"a") + tlv(0x31, b"")))
write("ldap_filter", "modify_change_flood",
      tlv(0x30, tlv(0x02, b"\x05") + tlv(0x66, tlv(0x04, b"cn=x") +
          tlv(0x30, ldap_small_change * 70000))))


# --- ra_svn: tuples, and the nesting MAX_TUPLE_DEPTH bounds ---
write("svn_tuple", "client_greeting",
      b"( 2 ( edit-pipeline svndiff1 accepts-svndiff2 absent-entries depth mergeinfo log-revprops"
      b" ) 32:svn://127.0.0.1/repo/trunk/proj 10:SVN/1.14.2 ( ) ) ")
write("svn_tuple", "auth_anonymous", b"( ANONYMOUS ( 0: ) ) ")
write("svn_tuple", "get_latest_rev", b"( get-latest-rev ( ) ) ")
write("svn_tuple", "get_dir", b"( get-dir ( 0: ( ) true false ( kind size ) ) ) ")
write("svn_tuple", "counted_string_with_newline", b"( check-path ( 5:a\nb c ( 12 ) ) ) ")
write("svn_tuple", "two_commands", b"( get-latest-rev ( ) ) ( stat ( 0: ( ) ) ) ")
# The reader refuses a 65th open list, so 64 closed lists is the deepest item it accepts.
write("svn_tuple", "at_depth_limit", b"(" * 64 + b")" * 64)
# 32,000 closed lists: two bytes a level, so it fits MAX_COMMAND_BYTES (64 KiB) and is a size
# the server really admits. The reader is iterative, but the Item it builds is walked
# recursively (Display, to_json, Drop); with MAX_TUPLE_DEPTH removed this overflows the
# fuzzer's 8 MiB main thread (verified).
write("svn_tuple", "depth_bomb", b"(" * 32000 + b")" * 32000)


# --- XML-RPC: methodCalls, and the nesting MAX_VALUE_DEPTH bounds ---
def xmlrpc_call(params):
    return (b'<?xml version="1.0"?><methodCall><methodName>examples.getStateName</methodName>'
            b"<params>" + b"".join(b"<param>" + p + b"</param>" for p in params) +
            b"</params></methodCall>")


def xmlrpc_nested_array(levels, inner):
    return (b"<value><array><data>" * levels + inner +
            b"</data></array></value>" * levels)


write("xmlrpc_value", "int_param", xmlrpc_call([b"<value><i4>41</i4></value>"]))
write("xmlrpc_value", "every_scalar", xmlrpc_call([
    b"<value><int>-7</int></value>", b"<value><i8>9007199254740993</i8></value>",
    b"<value><boolean>1</boolean></value>", b"<value><string>a &amp; b</string></value>",
    b"<value><double>2.5</double></value>",
    b"<value><dateTime.iso8601>19980717T14:08:55</dateTime.iso8601></value>",
    b"<value><base64>aGVsbG8=</base64></value>", b"<value><nil/></value>",
    b"<value>untyped</value>", b"<value/>"]))
write("xmlrpc_value", "struct_and_array", xmlrpc_call([
    b"<value><struct><member><name>id</name><value><int>1</int></value></member>"
    b"<member><name>tags</name><value><array><data><value>a</value><value>b</value>"
    b"</data></array></value></member></struct></value>"]))
# 31 levels of <value><array> plus the innermost <value> is 63 frames, one under the guard.
write("xmlrpc_value", "at_depth_limit",
      xmlrpc_call([xmlrpc_nested_array(31, b"<value><i4>1</i4></value>")]))
# 20,000 closed levels at 42 bytes each (~860 KB): the parser is iterative, but the
# XmlRpcValue it builds is walked recursively (to JSON, and on drop); with MAX_VALUE_DEPTH
# removed this overflows the fuzzer's 8 MiB main thread (verified; 16,000 already does).
# It must stay under 1 MiB: libFuzzer caps the -max_len it infers from a corpus at 1 MiB and
# silently TRUNCATES larger seeds, so a 40,000-level bomb (1.7 MB) arrived as malformed XML,
# never reached the recursion, and ran 60 seconds "clean" with the guard removed.
write("xmlrpc_value", "depth_bomb",
      xmlrpc_call([xmlrpc_nested_array(20000, b"<value><i4>1</i4></value>")]))

# --- Bolt: PackStream message bodies and chunked streams ----------------------
# The shapes are what cypher-shell 2026.09 (neo4j-java-driver 6.2) was recorded sending; see
# src/server/bolt/CLAUDE.md. The target decodes every input both as one message body and as a
# chunked stream, so each message is seeded in both forms.
def ps(v):
    """A minimal PackStream encoder: None, bool, int, str, list, dict, and (tag, [fields])."""
    if v is None:
        return b"\xC0"
    if v is True:
        return b"\xC3"
    if v is False:
        return b"\xC2"
    if isinstance(v, int):
        if -16 <= v < 128:
            return struct.pack(">b", v)
        if -128 <= v < 128:
            return b"\xC8" + struct.pack(">b", v)
        if -32768 <= v < 32768:
            return b"\xC9" + struct.pack(">h", v)
        if -2**31 <= v < 2**31:
            return b"\xCA" + struct.pack(">i", v)
        return b"\xCB" + struct.pack(">q", v)
    if isinstance(v, str):
        b = v.encode()
        if len(b) < 16:
            return bytes([0x80 | len(b)]) + b
        if len(b) < 256:
            return b"\xD0" + bytes([len(b)]) + b
        return b"\xD1" + struct.pack(">H", len(b)) + b
    if isinstance(v, list):
        head = bytes([0x90 | len(v)]) if len(v) < 16 else b"\xD4" + bytes([len(v)])
        return head + b"".join(ps(x) for x in v)
    if isinstance(v, dict):
        head = bytes([0xA0 | len(v)]) if len(v) < 16 else b"\xD8" + bytes([len(v)])
        return head + b"".join(ps(k) + ps(x) for k, x in v.items())
    tag, fields = v
    return bytes([0xB0 | len(fields), tag]) + b"".join(ps(f) for f in fields)


def bolt_chunk(body):
    out = b""
    for i in range(0, len(body), 65535):
        piece = body[i:i + 65535]
        out += struct.pack(">H", len(piece)) + piece
    return out + b"\x00\x00"


BOLT_MESSAGES = {
    "hello": (0x01, [{
        "bolt_agent": {"product": "neo4j-java/6.2.1", "language": "Java/21",
                       "platform": "Mac OS X; 27.0; aarch64"},
        "user_agent": "neo4j-cypher-shell/v2026.09.0",
        "routing": {"address": "127.0.0.1:7687"}}]),
    "logon": (0x6A, [{"principal": "neo4j", "scheme": "basic", "credentials": "pw"}]),
    "run": (0x10, ["MATCH (n:Person {name: $name}) RETURN n", {"name": "Alice", "n": [1, -2, 300]},
                   {"tx_metadata": {"type": "user-direct", "app": "cypher-shell_v2026.09.0"},
                    "db": "neo4j", "mode": "r"}]),
    "pull": (0x3F, [{"n": 1000}]),
    "pull_qid": (0x3F, [{"n": -1, "qid": 3}]),
    "begin": (0x11, [{"mode": "r", "db": "movies", "tx_metadata": {"type": "user-direct"}}]),
    "route": (0x66, [{"address": "127.0.0.1:7687"}, [], {}]),
    "reset": (0x0F, []),
    "goodbye": (0x02, []),
}
for name, message in BOLT_MESSAGES.items():
    body = ps(message)
    write("packstream_message", name, body)
    write("packstream_message", name + "_chunked", bolt_chunk(body))
write("packstream_message", "pipelined_run_pull",
      bolt_chunk(ps(BOLT_MESSAGES["run"])) + b"\x00\x00" + bolt_chunk(ps(BOLT_MESSAGES["pull"])))
# Parameters exactly at MAX_PACKSTREAM_DEPTH (message struct 1, parameter map 2, 30 lists).
write("packstream_message", "at_depth_limit",
      b"\xB3\x10\x81q\xA1\x81p" + b"\x91" * 30 + b"\x01\xA0")
# 100,000 one-element lists (100 KB, under libFuzzer's 1 MiB inferred -max_len), as a bare body
# and chunked: with the depth checks removed this overflows the fuzzer's 8 MiB main thread.
BOLT_BOMB = b"\xB3\x10\x81q\xA1\x81p" + b"\x91" * 100000 + b"\xC0\xA0"
write("packstream_message", "depth_bomb", BOLT_BOMB)
write("packstream_message", "depth_bomb_chunked", bolt_chunk(BOLT_BOMB))
write("packstream_message", "map_depth_bomb", b"\xA1\x81k" * 60000 + b"\xC0")
write("packstream_message", "struct_depth_bomb", b"\xB1\x4E" * 60000 + b"\xC0")
# Declared lengths four billion strong in five bytes: refused on the count, never allocated.
for name, header in [("list32_huge", b"\xD6\xFF\xFF\xFF\xFF"),
                     ("map32_huge", b"\xDA\xFF\xFF\xFF\xFF"),
                     ("string32_huge", b"\xD2\xFF\xFF\xFF\xFF"),
                     ("bytes32_huge", b"\xCE\xFF\xFF\xFF\xFF"),
                     ("struct16_huge", b"\xDD\xFF\xFF\x4E")]:
    write("packstream_message", name, header)
    write("packstream_message", name + "_chunked", bolt_chunk(header))
# A chunk stream that never sends its terminating zero chunk.
write("packstream_message", "unterminated_chunks", (b"\xFF\xFF" + b"\x00" * 65535) * 3)


total =sum(len(files) for _, _, files in os.walk(CORPUS))
# --- zabbix: the ZBXD framing and the sender-data request ------------------
def zbxd(payload, flags=0x01, declared=None, reserved=0):
    n = len(payload) if declared is None else declared
    if flags & 0x04:
        return b"ZBXD" + bytes([flags]) + struct.pack("<QQ", n, reserved) + payload
    return b"ZBXD" + bytes([flags]) + struct.pack("<II", n, reserved) + payload


# Byte for byte what zabbix_sender 7.4 sent to a capture listener.
write("zabbix_packet", "sender_one_value", zbxd(
    b'{"request":"sender data","data":[{"host":"host1","key":"key1","value":"42"}],'
    b'"clock":1790403191,"ns":583083000}'))
write("zabbix_packet", "sender_batch", zbxd(
    b'{"request":"sender data","data":[{"host":"host1","key":"key1","value":"1"},'
    b'{"host":"host1","key":"key2","value":"two words"},{"host":"dflt","key":"key3","value":"3"}],'
    b'"clock":1790403284,"ns":288425000}'))
write("zabbix_packet", "large_header", zbxd(b'{"request":"sender data","data":[]}', flags=0x05))
write("zabbix_packet", "response", zbxd(
    b'{"response":"success","info":"processed: 1; failed: 0; total: 1; seconds spent: 0.000055"}'))
write("zabbix_packet", "other_request", zbxd(b'{"request":"active checks","host":"web1"}'))
write("zabbix_packet", "compressed", zbxd(b"x\x9c\x03\x00\x00\x00\x00\x01", flags=0x03))
# Declared lengths past the 1 MiB bound, in both header forms: refused from the header alone.
write("zabbix_packet", "huge_declared_len", zbxd(b"", declared=0xFFFFFFFF))
write("zabbix_packet", "huge_declared_large", zbxd(b"", flags=0x05, declared=1 << 62))
# A JSON nesting bomb in the body: serde_json's own recursion limit (128) must turn it into a
# parse error. 65,536 levels overflow any stack if that limit is ever switched off.
write("zabbix_packet", "depth_bomb", zbxd(b"[" * 65536 + b"]" * 65536))

# --- gearman: the binary packet protocol and the admin lines ---------------
def gearman(magic, ptype, *args, declared=None):
    data = b"\0".join(args)
    n = len(data) if declared is None else declared
    return magic + struct.pack(">II", ptype, n) + data


REQ = b"\0REQ"
# Byte for byte what the gearman(1) CLI sent to a capture listener.
write("gearman_packet", "submit_job", gearman(
    REQ, 7, b"reverse", b"BE19BA24-7778-4CF6-BBFB-04CA7A3789E9", b"hello world"))
write("gearman_packet", "submit_job_bg", gearman(
    REQ, 18, b"reverse", b"CC4564F0-40CE-4753-A20D-75856AF9B5ED", b"bg job"))
write("gearman_packet", "submit_job_high", gearman(REQ, 21, b"reverse", b"", b"high"))
write("gearman_packet", "echo_req", gearman(REQ, 16, b"ping"))
write("gearman_packet", "can_do", gearman(REQ, 1, b"reverse"))
write("gearman_packet", "grab_job_all", gearman(REQ, 39))
write("gearman_packet", "option_exceptions", gearman(REQ, 26, b"exceptions"))
write("gearman_packet", "work_complete_res", gearman(b"\0RES", 13, b"H:netget:1", b"dlrow olleh"))
write("gearman_packet", "admin_status", b"status\r\n")
# A declared size past the 1 MiB bound: refused from the header alone.
write("gearman_packet", "huge_declared_size", gearman(REQ, 7, declared=0xFFFFFFFF))
# 65,536 NULs as a SUBMIT_JOB body: split_args splits only on the first two.
write("gearman_packet", "nul_bomb", gearman(REQ, 7, b"\0" * 65536))

# --- nsq: nsqd's TCP protocol (V2) -------------------------------------------
def nsq_body(line, body, declared=None):
    n = len(body) if declared is None else declared
    return line + struct.pack(">I", n & 0xFFFFFFFF) + body


def nsq_mpub(topic, *messages, count=None):
    n = len(messages) if count is None else count
    body = struct.pack(">I", n & 0xFFFFFFFF) + b"".join(
        struct.pack(">I", len(m)) + m for m in messages)
    return nsq_body(b"MPUB " + topic + b"\n", body)


V2 = b"  V2"
IDENTIFY = b'{"client_id":"fuzz","hostname":"fuzz","feature_negotiation":true,' \
    b'"heartbeat_interval":30000,"user_agent":"go-nsq/1.1.0"}'
# What go-nsq sends at connect, then a consumer's SUB and RDY.
write("nsq_frame", "consumer_session", V2 + nsq_body(b"IDENTIFY\n", IDENTIFY)
      + b"SUB orders workers#ephemeral\nRDY 200\n")
write("nsq_frame", "pub", V2 + nsq_body(b"PUB orders\n", b"order 1 shipped"))
write("nsq_frame", "dpub", nsq_body(b"DPUB orders 1500\n", b"later"))
write("nsq_frame", "mpub", nsq_mpub(b"orders", b"a", b"bb", b"ccc"))
write("nsq_frame", "fin_req_touch", b"FIN 0000000000000001\nREQ 0000000000000002 5000\n"
      b"TOUCH 0000000000000003\nNOP\nCLS\r\n")
write("nsq_frame", "auth", nsq_body(b"AUTH\n", b"secret"))
# The server's frames, for parse_frame / parse_message.
write("nsq_frame", "response_frame", struct.pack(">II", 6, 0) + b"OK")
write("nsq_frame", "message_frame", struct.pack(">II", 4 + 26 + 5, 2)
      + struct.pack(">qH", 1700000000000000000, 1) + b"0000000000000001" + b"hello")
# Oversize declarations, refused from the size field alone.
write("nsq_frame", "pub_declared_huge", nsq_body(b"PUB t\n", b"", declared=0x7FFFFFFF))
write("nsq_frame", "pub_declared_negative", nsq_body(b"PUB t\n", b"", declared=0xFFFFFFFF))
write("nsq_frame", "pub_one_past_the_limit", nsq_body(b"PUB t\n", b"", declared=1024 * 1024 + 1))
write("nsq_frame", "mpub_declared_huge", nsq_body(b"MPUB t\n", b"", declared=5 * 1024 * 1024 + 1))
write("nsq_frame", "mpub_count_bomb", nsq_mpub(b"t", b"x", count=0x7FFFFFFF))
write("nsq_frame", "line_bomb", b"x" * 65536)
# A JSON nesting bomb as the IDENTIFY body: serde_json's recursion limit (128) must refuse it.
write("nsq_frame", "identify_depth_bomb", nsq_body(b"IDENTIFY\n", b"[" * 65536 + b"]" * 65536))


# --- nostr: NIP-01 client messages, as a relay reads them -------------------
# The EVENTs were signed by nak 0.20.7 (go-nostr); the second carries every escape class,
# including the C0 controls the three id serialisations in use disagree about.
NAK_EVENT = (
    b'{"kind":1,"id":"4601ba921e79b93ee9610fc66536bcab72e34da88d62bf03c662440682a45033",'
    b'"pubkey":"17162c921dc4d2518f9a101db33695df1afb56ab82f5ff3e5da6eec3ca5cd917",'
    b'"created_at":1700000000,"tags":[],"content":"hello","sig":"5faead673a8e534c473d951da9726ce7'
    b'263b38c4d77c525eeb7e6ad06b48a0000edda8f74706fdb3ed88c826925a21e028f2ad558633d815e60ac4c40384'
    b'00ee"}')
NAK_CONTESTED = (
    b'{"kind":1,"id":"ede3685aa62627e9a0246c0709c4167017ced5cb79b663245cab1b17afc05955",'
    b'"pubkey":"17162c921dc4d2518f9a101db33695df1afb56ab82f5ff3e5da6eec3ca5cd917",'
    b'"created_at":1700000001,"tags":[["t","nostr"],["e","5c83da77af1dec6d7289834998ad7aafbd9e2191'
    b'396d75ec3cc27f5a77226f36"]],"content":"line1\\nline2 \\"quoted\\" back\\\\slash\\ttab\\rcr'
    b'\\u0008bs\\u000cfeed\\u0001ctl\\u001fus \xe2\x9c\x93 \xf0\x9f\x98\x80 \\u2028 / end",'
    b'"sig":"580226f6414004a05ae24b7c0d0c7e5f1f83333b81556f7c836d51bae94aa30a175ed6a24f7c7d53dddd'
    b'bf3e17ed4ef57d6d64838ec111e77e54a1a40f38170c"}')
write("nostr_message", "event_nak", b'["EVENT",' + NAK_EVENT + b']')
write("nostr_message", "event_contested_escapes", b'["EVENT",' + NAK_CONTESTED + b']')
write("nostr_message", "event_tampered",
      b'["EVENT",' + NAK_EVENT.replace(b'"hello"', b'"hellO"') + b']')
write("nostr_message", "req", b'["REQ","sub1",{"kinds":[1],"limit":10}]')
write("nostr_message", "req_tags_and_times",
      b'["REQ","s",{"#t":["film"],"since":1,"until":2000000000},'
      b'{"authors":["17162c921dc4d2518f9a101db33695df1afb56ab82f5ff3e5da6eec3ca5cd917"],'
      b'"search":"x"}]')
write("nostr_message", "close", b'["CLOSE","sub1"]')
write("nostr_message", "count_unsupported", b'["COUNT","c",{}]')
write("nostr_message", "too_many_filters", b'["REQ","s"' + b',{}' * 11 + b']')
write("nostr_message", "long_subscription_id", b'["REQ","' + b's' * 65 + b'",{}]')
# serde_json's recursion limit (128) is the depth guard; this is ~65 000 levels, inside the
# 128 KiB message bound.
write("nostr_message", "depth_bomb", b'["REQ","s",' + b'[' * 65000 + b']' * 65000 + b']')
# The largest message the framing admits, as a REQ whose ids list fills it.
ids = b','.join([b'"' + b'0' * 64 + b'"'] * 1900)
body = b'["REQ","s",{"ids":[' + ids + b']}]'
write("nostr_message", "at_message_bound", body + b' ' * (131072 - len(body)))

# --- SMB2: requests as smbclient and smbprotocol send them, compounds, and lengths --------
# `smb2_request` walks a frame as the server does and hands every request to every parser;
# `ntlmssp_token` is the SESSION_SETUP security buffer. See both targets' module docs.
def smb2_header(cmd, mid, tid=0, sid=0, flags=0, next_command=0):
    return (b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ", 64, 0, 0, cmd, 8, flags, next_command,
                                     mid, 0, tid, sid) + b"\x00" * 16)

def utf16(s):
    return s.encode("utf-16-le")

FID = bytes(range(16))

def smb2_negotiate(mid=0, dialects=(0x0202, 0x0210), count=None):
    n = len(dialects) if count is None else count
    return (smb2_header(0, mid) + struct.pack("<HHHHI", 36, n, 1, 0, 0) + b"\x11" * 16 +
            b"\x00" * 8 + b"".join(struct.pack("<H", d) for d in dialects))

def smb2_session_setup(mid, sid, blob, blob_len=None, blob_off=88):
    n = len(blob) if blob_len is None else blob_len
    return (smb2_header(1, mid, 0, sid) + struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, blob_off, n, 0)
            + blob)

def smb2_tree_connect(mid, sid, unc, path_len=None):
    path = utf16(unc)
    n = len(path) if path_len is None else path_len
    return smb2_header(3, mid, 0, sid) + struct.pack("<HHHH", 9, 0, 72, n) + path

def smb2_create(mid, tid, sid, name, options=0, disposition=1, name_len=None, flags=0,
                next_command=0):
    nm = utf16(name)
    n = len(nm) if name_len is None else name_len
    body = (struct.pack("<HBBI", 57, 0, 0, 2) + b"\x00" * 16 +
            struct.pack("<IIIIIHHII", 0x00120089, 0, 7, disposition, options, 120, n, 0, 0))
    return smb2_header(5, mid, tid, sid, flags, next_command) + body + (nm or b"\x00")

def smb2_file_id_request(cmd, mid, tid, sid, fid=FID, flags=0, next_command=0):
    # CLOSE and FLUSH: StructureSize 24, a 16-bit field, 4 reserved, the FileId.
    return smb2_header(cmd, mid, tid, sid, flags, next_command) + struct.pack("<HHI", 24, 0, 0) + fid

def smb2_read(mid, tid, sid, length=65536, offset=0, fid=FID):
    return (smb2_header(8, mid, tid, sid) + struct.pack("<HBBIQ", 49, 0x50, 0, length, offset) +
            fid + struct.pack("<IIIHH", 0, 0, 0, 0, 0) + b"\x00")

def smb2_write(mid, tid, sid, data, length=None, data_offset=112, offset=0, fid=FID):
    n = len(data) if length is None else length
    return (smb2_header(9, mid, tid, sid) + struct.pack("<HHIQ", 49, data_offset, n, offset) +
            fid + struct.pack("<IIHHI", 0, 0, 0, 0, 0) + data)

def smb2_query_info(mid, tid, sid, info_type=1, cls=18, out_len=0xFFFF, fid=FID, flags=0,
                    next_command=0):
    return (smb2_header(0x10, mid, tid, sid, flags, next_command) +
            struct.pack("<HBBIHHIII", 41, info_type, cls, out_len, 0, 0, 0, 0, 0) + fid + b"\x00")

def smb2_query_directory(mid, tid, sid, pattern="*", cls=37, name_len=None, out_len=0xFFFF):
    nm = utf16(pattern)
    n = len(nm) if name_len is None else name_len
    return (smb2_header(0x0E, mid, tid, sid) + struct.pack("<HBBI", 33, cls, 0, 0) + FID +
            struct.pack("<HHI", 96, n, out_len) + nm)

def smb2_simple(cmd, mid, tid=0, sid=0):
    return smb2_header(cmd, mid, tid, sid) + b"\x04\x00\x00\x00"

def smb2_compound(msgs):
    out = b""
    for i, m in enumerate(msgs):
        if i + 1 < len(msgs):
            m = m + b"\x00" * (-len(m) % 8)
            m = m[:20] + struct.pack("<I", len(m)) + m[24:]
        out += m
    return out

RELATED = 0x4
NTLM_NEGOTIATE = b"NTLMSSP\x00" + struct.pack("<II", 1, 0x62088215) + b"\x00" * 16

def ntlm_authenticate(user, domain="", workstation="WS", lm=b"", nt=b"", flags=0x62088215):
    fields = [lm, nt, utf16(domain), utf16(user), utf16(workstation), b""]
    off = 64
    fixed = b"NTLMSSP\x00" + struct.pack("<I", 3)
    payload = b""
    for f in fields:
        fixed += struct.pack("<HHI", len(f), len(f), off + len(payload))
        payload += f
    fixed += struct.pack("<I", flags)
    return fixed + payload

def der(tag, content):
    n = len(content)
    if n < 0x80:
        return bytes([tag, n]) + content
    if n <= 0xFF:
        return bytes([tag, 0x81, n]) + content
    return bytes([tag, 0x82, n >> 8, n & 0xFF]) + content

NTLMSSP_OID = bytes([0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a])
SPNEGO_OID = bytes([0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02])

def spnego_init(token):
    init = der(0x30, der(0xa0, der(0x30, NTLMSSP_OID)) + der(0xa2, der(0x04, token)))
    return der(0x60, SPNEGO_OID + der(0xa0, init))

def spnego_resp(token):
    return der(0xa1, der(0x30, der(0xa2, der(0x04, token))))

ANON_AUTH = ntlm_authenticate("", lm=b"\x00", flags=0x62088A15)
GUEST_AUTH = ntlm_authenticate("guest", "WORKGROUP", nt=b"\x00" * 24)

write("smb2_request", "negotiate", smb2_negotiate())
write("smb2_request", "session_setup_spnego_negotiate",
      smb2_session_setup(1, 0, spnego_init(NTLM_NEGOTIATE)))
write("smb2_request", "session_setup_spnego_authenticate",
      smb2_session_setup(2, 7, spnego_resp(ANON_AUTH)))
write("smb2_request", "session_setup_guest", smb2_session_setup(1, 0, b""))
write("smb2_request", "tree_connect", smb2_tree_connect(3, 1, r"\\127.0.0.1\share"))
write("smb2_request", "create_root", smb2_create(4, 1, 1, "", options=1))
write("smb2_request", "create_file", smb2_create(5, 1, 1, r"dir\report.bin", options=0x40))
write("smb2_request", "create_delete_on_close",
      smb2_create(5, 1, 1, "upload.bin", options=0x1040))
write("smb2_request", "close", smb2_file_id_request(6, 6, 1, 1))
write("smb2_request", "flush", smb2_file_id_request(7, 7, 1, 1))
write("smb2_request", "read", smb2_read(8, 1, 1))
write("smb2_request", "write", smb2_write(9, 1, 1, b"hello world"))
write("smb2_request", "query_info_all", smb2_query_info(10, 1, 1))
write("smb2_request", "query_info_fs", smb2_query_info(11, 1, 1, info_type=2, cls=7))
write("smb2_request", "query_directory", smb2_query_directory(12, 1, 1, "*.bin"))
write("smb2_request", "echo", smb2_simple(0x0D, 13))
write("smb2_request", "logoff", smb2_simple(0x02, 14, 0, 1))
# smbprotocol's stat: CREATE, five QUERY_INFOs and CLOSE, all but the first RELATED_OPERATIONS
# with the all-ones "the handle just opened" FileId.
ONES = b"\xff" * 16
write("smb2_request", "compound_stat", smb2_compound(
    [smb2_create(20, 1, 1, "report.bin")] +
    [smb2_query_info(21 + i, 1, 1, cls=c, fid=ONES, flags=RELATED)
     for i, c in enumerate((4, 5, 6, 35))] +
    [smb2_query_info(25, 1, 1, info_type=2, cls=1, fid=ONES, flags=RELATED),
     smb2_file_id_request(6, 26, 1, 1, fid=ONES, flags=RELATED)]))
# Lengths a peer declares, each at and past what the message holds.
write("smb2_request", "negotiate_dialect_count_bomb", smb2_negotiate(count=0xFFFF))
write("smb2_request", "session_setup_blob_past_end",
      smb2_session_setup(1, 0, b"NTLMSSP\x00", blob_len=0xFFFF))
write("smb2_request", "session_setup_blob_offset_past_end",
      smb2_session_setup(1, 0, b"x", blob_off=0xFFFF))
write("smb2_request", "tree_connect_path_past_end",
      smb2_tree_connect(3, 1, r"\\a\b", path_len=0xFFFF))
write("smb2_request", "create_name_past_end", smb2_create(4, 1, 1, "x", name_len=0xFFFF))
write("smb2_request", "create_odd_name_len", smb2_create(4, 1, 1, "xy", name_len=3))
write("smb2_request", "write_length_bomb", smb2_write(9, 1, 1, b"x", length=0xFFFFFFFF))
write("smb2_request", "write_offset_bomb", smb2_write(9, 1, 1, b"x", data_offset=0xFFFF))
write("smb2_request", "read_length_bomb", smb2_read(8, 1, 1, length=0xFFFFFFFF,
                                                    offset=0xFFFFFFFFFFFFFFFF))
write("smb2_request", "query_directory_name_past_end",
      smb2_query_directory(12, 1, 1, "*", name_len=0xFFFF, out_len=0xFFFFFFFF))
write("smb2_request", "query_info_out_len_bomb", smb2_query_info(10, 1, 1, out_len=0xFFFFFFFF))
write("smb2_request", "next_command_past_end",
      smb2_header(0x0D, 1, next_command=0xFFFFFFF8) + b"\x04\x00\x00\x00")
write("smb2_request", "next_command_unaligned",
      smb2_compound([smb2_simple(0x0D, 1), smb2_simple(0x0D, 2)])[:20] + struct.pack("<I", 68)
      + smb2_compound([smb2_simple(0x0D, 1), smb2_simple(0x0D, 2)])[24:])
write("smb2_request", "next_command_short", smb2_header(0x0D, 1, next_command=8) + b"\x04\x00\x00\x00")
write("smb2_request", "smb1_negotiate", b"\xffSMBr" + b"\x00" * 60)
# SMB2 has no nesting; a compound chain is its long axis. 14 000 minimal ECHOs, each 72 bytes
# padded: ~1 MB, under both the server's frame bound and the 1 MiB at which libFuzzer silently
# truncates a seed (fuzz/README.md).
write("smb2_request", "chain_length_bomb",
      smb2_compound([smb2_simple(0x0D, i) for i in range(14000)]))

write("ntlmssp_token", "bare_negotiate", NTLM_NEGOTIATE)
write("ntlmssp_token", "spnego_negotiate", spnego_init(NTLM_NEGOTIATE))
write("ntlmssp_token", "spnego_authenticate_anonymous", spnego_resp(ANON_AUTH))
write("ntlmssp_token", "bare_authenticate_guest", GUEST_AUTH)
write("ntlmssp_token", "authenticate_oem", ntlm_authenticate("bob", flags=0x62088202)[:64] +
      b"bob")
write("ntlmssp_token", "authenticate_truncated", b"NTLMSSP\x00" + struct.pack("<I", 3) + b"\x00" * 20)
write("ntlmssp_token", "authenticate_field_past_end",
      b"NTLMSSP\x00" + struct.pack("<I", 3) +
      struct.pack("<HHI", 0xFFFF, 0xFFFF, 0xFFFFFFF0) * 6 + struct.pack("<I", 1))
write("ntlmssp_token", "authenticate_odd_utf16",
      ntlm_authenticate("x")[:36] + struct.pack("<HHI", 3, 3, 64) + ntlm_authenticate("x")[44:])
write("ntlmssp_token", "kerberos_only", der(0x60, SPNEGO_OID + der(0xa0, der(0x30, b""))))
# The depth bomb. SPNEGO is ASN.1, and a DER walker recurses once per constructed TLV. The
# server does not walk the DER — it scans for the NTLMSSP signature — so this is refused by
# nothing and costs a linear scan. It is here for the day a real DER parser replaces the scan:
# 20 000 nested SEQUENCEs (indefinite-length form, two bytes a level) with a token at the bottom,
# inside the 16-bit SecurityBufferLength.
write("ntlmssp_token", "der_depth_bomb",
      b"\x30\x80" * 20000 + NTLM_NEGOTIATE + b"\x00\x00" * 8000)

# ---------------------------------------------------------------------------------- hdfs_wire
# Hadoop IPC frame bodies (what follows the four-byte length) and DataTransferProtocol packets,
# encoded here field by field from the .proto files in proto/hadoop rather than by NetGet.

def pb_varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def pb_key(num, wire):
    return pb_varint(num << 3 | wire)


def pb_ld(num, payload):
    return pb_key(num, 2) + pb_varint(len(payload)) + payload


def pb_int(num, n):
    return pb_key(num, 0) + pb_varint(n)


def pb_sint(num, n):
    return pb_int(num, (n << 1) ^ (n >> 31))


def pb_delimited(msg):
    return pb_varint(len(msg)) + msg


CLIENT_ID = bytes(range(16))


def rpc_header(call_id):
    return pb_int(1, 2) + pb_int(2, 0) + pb_sint(3, call_id) + pb_ld(4, CLIENT_ID) + pb_sint(5, 0)


def rpc_call(call_id, method, body):
    method_header = (pb_ld(1, method.encode()) +
                     pb_ld(2, b"org.apache.hadoop.hdfs.protocol.ClientProtocol") + pb_int(3, 1))
    return (pb_delimited(rpc_header(call_id)) + pb_delimited(method_header) +
            pb_delimited(body))


def packet(offset, seqno, last, data, sums):
    header = (pb_key(1, 1) + struct.pack("<q", offset) + pb_key(2, 1) + struct.pack("<q", seqno) +
              pb_int(3, 1 if last else 0) + pb_key(4, 5) + struct.pack("<i", len(data)))
    return struct.pack(">IH", 4 + len(sums) + len(data), len(header)) + header + sums + data


def crc32c_py(data):
    crc = 0xFFFFFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0x82F63B78 if crc & 1 else crc >> 1
    return crc ^ 0xFFFFFFFF


def chunk_sums(data):
    return b"".join(struct.pack(">I", crc32c_py(data[i:i + 512])) for i in range(0, len(data), 512))


write("hdfs_wire", "connection_context",
      pb_delimited(rpc_header(-3)) +
      pb_delimited(pb_ld(2, pb_ld(1, b"alice")) +
                   pb_ld(3, b"org.apache.hadoop.hdfs.protocol.ClientProtocol")))
write("hdfs_wire", "sasl_negotiate", pb_delimited(rpc_header(-33)) + pb_delimited(pb_int(2, 1)))
write("hdfs_wire", "get_file_info", rpc_call(0, "getFileInfo", pb_ld(1, b"/user/alice")))
write("hdfs_wire", "get_listing",
      rpc_call(1, "getListing", pb_ld(1, b"/") + pb_ld(2, b"") + pb_int(3, 0)))
write("hdfs_wire", "create",
      rpc_call(2, "create", pb_ld(1, b"/tmp/a") + pb_ld(2, pb_int(1, 0o644)) +
               pb_ld(3, b"DFSClient_1") + pb_int(4, 1) + pb_int(5, 1) + pb_int(6, 1) +
               pb_int(7, 134217728)))
write("hdfs_wire", "response_success",
      pb_delimited(pb_int(1, 0) + pb_int(2, 0) + pb_int(3, 9)) +
      pb_delimited(pb_ld(1, pb_ld(1, b""))))
write("hdfs_wire", "response_error",
      pb_delimited(pb_int(1, 7) + pb_int(2, 1) + pb_ld(4, b"java.io.FileNotFoundException") +
                   pb_ld(5, b"File does not exist: /x") + pb_int(6, 1)))
DATA = b"hello from netget\n" * 40
write("hdfs_wire", "packet", packet(0, 0, False, DATA, chunk_sums(DATA)))
write("hdfs_wire", "packet_train",
      b"".join(packet(i * 512, i, False, b"x" * 512, chunk_sums(b"x" * 512)) for i in range(64)) +
      packet(64 * 512, 64, True, b"", b""))
write("hdfs_wire", "packet_bad_checksum", packet(0, 0, False, DATA, b"\x00" * len(chunk_sums(DATA))))
write("hdfs_wire", "oversize_plen", struct.pack(">IH", 0xFFFFFFF0, 25) + b"\x00" * 25)
write("hdfs_wire", "acks_and_responses",
      pb_delimited(pb_int(1, 0)) + pb_delimited(pb_key(1, 0) + pb_varint(2) + pb_int(2, 0)) +
      pb_delimited(pb_int(1, 6)))
# The depth bomb. None of Hadoop's messages nests itself, but prost skips an unknown group by
# recursing into it, one level per start-group key: 10 000 of them (field 15, wire type 3) in
# a create request's body. prost stops at 100 levels; a decoder without that counter would
# overflow the stack.
write("hdfs_wire", "depth_bomb",
      rpc_call(3, "create", pb_ld(1, b"/tmp/a") + pb_key(15, 3) * 10000 + pb_key(15, 4) * 10000))

# ---------------------------------------------------------------------------- zigbee_ash_ezsp
# ASH as a Zigbee host writes it (UG101): CRC-CCITT over control+data, the data field of a
# DATA frame XORed with the LFSR sequence (seed 0x42, feedback 0xB8), reserved bytes escaped.
ASH_RESERVED = {0x7E, 0x7D, 0x11, 0x13, 0x18, 0x1A}


def ash_crc(b):
    c = 0xFFFF
    for x in b:
        c ^= x << 8
        for _ in range(8):
            c = ((c << 1) ^ 0x1021) & 0xFFFF if c & 0x8000 else (c << 1) & 0xFFFF
    return c


def ash_stuff(b):
    out = bytearray()
    for x in b:
        out += bytes([0x7D, x ^ 0x20]) if x in ASH_RESERVED else bytes([x])
    return bytes(out) + b"\x7e"


def ash_frame(body):
    return ash_stuff(body + struct.pack(">H", ash_crc(body)))


def ash_data(frm, ack, ezsp):
    r, data = 0x42, bytearray()
    for x in ezsp:
        data.append(x ^ r)
        r = (r >> 1) ^ 0xB8 if r & 1 else r >> 1
    return ash_frame(bytes([(frm << 4) | ack]) + bytes(data))


def ezsp_ext(seq, frame_id, params=b""):
    return bytes([seq, 0x00, 0x01]) + struct.pack("<H", frame_id) + params


RST = b"\x1a" + ash_frame(b"\xc0")
write("zigbee_ash_ezsp", "rst_version", RST + ash_data(0, 0, b"\x00\x00\x00\x04") +
      ash_data(1, 1, ezsp_ext(1, 0x0000, b"\x11")) + ash_frame(b"\x82"))
write("zigbee_ash_ezsp", "startup",
      RST + ash_data(0, 0, ezsp_ext(0, 0x0000, b"\x11")) +
      ash_data(1, 0, ezsp_ext(1, 0x0052, b"\x01")) +
      ash_data(2, 0, ezsp_ext(2, 0x0002, b"\x01\x04\x01\x00\x04\x00\x01\x00\x06\x00")) +
      ash_data(3, 0, ezsp_ext(3, 0x0017, b"\x00\x00")))
SEC = struct.pack("<H", 0x0B04) + b"ZigBeeAlliance09" + bytes(range(16)) + b"\x00" + b"\xff" * 8
FORM = b"\xdd" * 8 + struct.pack("<HBBBHBI", 0x1A62, 8, 15, 0, 0, 0, 1 << 15)
write("zigbee_ash_ezsp", "form_permit",
      RST + ash_data(0, 0, ezsp_ext(0, 0x0000, b"\x11")) +
      ash_data(1, 0, ezsp_ext(1, 0x0068, SEC)) + ash_data(2, 0, ezsp_ext(2, 0x001E, FORM)) +
      ash_data(3, 0, ezsp_ext(3, 0x0022, b"\x1e")))
APS = struct.pack("<HHBBHHB", 0x0104, 0x0006, 1, 1, 0x0140, 0, 0)
write("zigbee_ash_ezsp", "send_unicast_on",
      RST + ash_data(0, 0, ezsp_ext(0, 0x0000, b"\x11")) +
      ash_data(1, 0, ezsp_ext(1, 0x0034, b"\x00" + struct.pack("<H", 0x1234) + APS +
                                  struct.pack("<H", 7) + b"\x03\x01\x2a\x01")))
write("zigbee_ash_ezsp", "zcl_write_attributes",
      b"\x00\x00\x09\x00\x00\x02\x00\x00\x10\x01\x00\x40\x42\x05hello")
write("zigbee_ash_ezsp", "zcl_configure_reporting",
      b"\x00\x00\x09\x00\x00\x06\x00\x00\x00\x10\x00\x00\x2c\x01\x00\x00\x00\x20\x01\x00\x10\x00\x05")
write("zigbee_ash_ezsp", "zdo_match_desc", b"\x06\x00\x01\x34\x12\x04\x01\x02\x06\x00\x08\x00\x01\x19\x00")
write("zigbee_ash_ezsp", "max_frame", RST + ash_data(0, 0, ezsp_ext(0, 0x0005) + b"\x00" * 215))
write("zigbee_ash_ezsp", "bad_crc", RST + ash_data(0, 0, b"\x00\x00\x00\x04")[:-2] + b"\x00\x7e")
# The shapes a byte bound alone does not stop: a long run of escapes with no flag, and a write
# whose string lengths claim more than the frame holds, repeated. Nothing here recurses; these
# are for the day something does.
write("zigbee_ash_ezsp", "escape_run", RST + b"\x7d\x5e" * 50000)
write("zigbee_ash_ezsp", "deep_attributes",
      b"\x00\x00\x09\x00\x00\x02" + b"\x00\x00\x42\xff" * 2000)

# --- onvif_request: SOAP 1.2 requests to the ONVIF device's PTZ, Events and Imaging services --
ONVIF_NS = ('xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
            'xmlns:tptz="http://www.onvif.org/ver20/ptz/wsdl" '
            'xmlns:tev="http://www.onvif.org/ver10/events/wsdl" '
            'xmlns:timg="http://www.onvif.org/ver20/imaging/wsdl" '
            'xmlns:wsnt="http://docs.oasis-open.org/wsn/b-2" '
            'xmlns:tt="http://www.onvif.org/ver10/schema"')


def onvif(body):
    return ('<?xml version="1.0" encoding="UTF-8"?><s:Envelope %s><s:Body>%s</s:Body></s:Envelope>'
            % (ONVIF_NS, body)).encode()


write("onvif_request", "create_pull_point", onvif(
    '<tev:CreatePullPointSubscription><tev:Filter><wsnt:TopicExpression '
    'Dialect="http://www.onvif.org/ver10/tev/topicExpression/ConcreteSet">'
    'tns1:RuleEngine//.|tns1:VideoSource/MotionAlarm</wsnt:TopicExpression></tev:Filter>'
    '<tev:InitialTerminationTime>PT1H</tev:InitialTerminationTime></tev:CreatePullPointSubscription>'))
write("onvif_request", "pull_messages", onvif(
    '<tev:PullMessages><tev:Timeout>PT1M30.5S</tev:Timeout><tev:MessageLimit>10</tev:MessageLimit>'
    '</tev:PullMessages>'))
write("onvif_request", "renew_absolute", onvif(
    '<wsnt:Renew><wsnt:TerminationTime>2026-10-23T10:00:00Z</wsnt:TerminationTime></wsnt:Renew>'))
write("onvif_request", "continuous_move", onvif(
    '<tptz:ContinuousMove><tptz:ProfileToken>main</tptz:ProfileToken><tptz:Velocity>'
    '<tt:PanTilt x="0.5" y="-0.25" space="http://www.onvif.org/ver10/tptz/PanTiltSpaces/VelocityGenericSpace"/>'
    '<tt:Zoom x="0.1"/></tptz:Velocity><tptz:Timeout>PT5S</tptz:Timeout></tptz:ContinuousMove>'))
write("onvif_request", "absolute_move", onvif(
    '<tptz:AbsoluteMove><tptz:ProfileToken>main</tptz:ProfileToken><tptz:Position>'
    '<tt:PanTilt x="-1" y="1"/><tt:Zoom x="0.5"/></tptz:Position><tptz:Speed><tt:PanTilt x="1" y="1"/>'
    '</tptz:Speed></tptz:AbsoluteMove>'))
write("onvif_request", "set_imaging_settings", onvif(
    '<timg:SetImagingSettings><timg:VideoSourceToken>cam</timg:VideoSourceToken><timg:ImagingSettings>'
    '<tt:Brightness>70</tt:Brightness><tt:Focus><tt:AutoFocusMode>MANUAL</tt:AutoFocusMode></tt:Focus>'
    '<tt:IrCutFilter>AUTO</tt:IrCutFilter></timg:ImagingSettings></timg:SetImagingSettings>'))
write("onvif_request", "focus_move", onvif(
    '<timg:Move><timg:VideoSourceToken>cam</timg:VideoSourceToken><timg:Focus><tt:Relative>'
    '<tt:Distance>-0.25</tt:Distance></tt:Relative></timg:Focus></timg:Move>'))
# Elements nested far past wire::MAX_DEPTH inside a real Body; a topic filter of 20,000
# alternatives (past MAX_TOPIC_ALTERNATIVES and MAX_TOPIC_EXPRESSION); a duration whose number
# is 4,000 digits.
write("onvif_request", "depth_bomb", onvif("<a>" * 20000 + "</a>" * 20000))
write("onvif_request", "alternatives_bomb", onvif(
    '<tev:CreatePullPointSubscription><tev:Filter><wsnt:TopicExpression Dialect="">'
    + "|".join(["tns1:VideoSource/MotionAlarm"] * 20000)
    + '</wsnt:TopicExpression></tev:Filter></tev:CreatePullPointSubscription>'))
write("onvif_request", "duration_bomb", onvif(
    '<tev:PullMessages><tev:Timeout>PT' + "9" * 4000 + 'S</tev:Timeout></tev:PullMessages>'))


# unixfs_dag: dag-pb / UnixFS blocks, block sets for the walk, and ipfs_add descriptions.
# The first byte is the mode (0 node, 1 walk, 2 description).
import hashlib
import json


def uvarint(n):
    out = b""
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out += bytes([b | 0x80])
        else:
            return out + bytes([b])


def pb_bytes(field, value):
    return uvarint(field << 3 | 2) + uvarint(len(value)) + value


def pb_varint(field, value):
    return uvarint(field << 3) + uvarint(value)


def cid_v1(codec, data):
    return b"\x01" + uvarint(codec) + b"\x12\x20" + hashlib.sha256(data).digest()


def unixfs(kind, data=b"", filesize=None, blocksizes=()):
    out = pb_varint(1, kind)
    if data:
        out += pb_bytes(2, data)
    if filesize is not None:
        out += pb_varint(3, filesize)
    for s in blocksizes:
        out += pb_varint(4, s)
    return out


def pb_node(links, data):
    out = b""
    for cid, name, size in links:
        out += pb_bytes(2, pb_bytes(1, cid) + pb_bytes(2, name) + pb_varint(3, size))
    return out + pb_bytes(1, data)


def block_set(blocks, raw_root=False):
    out = bytes([1 if raw_root else 0])
    for b in blocks:
        out += struct.pack("<I", len(b)) + b
    return out


leaf_a, leaf_b = b"hello ", b"world\n"
file_node = pb_node([(cid_v1(0x55, leaf_a), b"", 6), (cid_v1(0x55, leaf_b), b"", 6)],
                    unixfs(2, filesize=12, blocksizes=(6, 6)))
single = pb_node([], unixfs(2, b"hello from a single block\n", 26))
dir_node = pb_node([(cid_v1(0x70, file_node), b"hello.txt", 0),
                    (cid_v1(0x70, single), b"single.txt", 0)], unixfs(1))
symlink = pb_node([], unixfs(4, b"hello.txt"))
write("unixfs_dag", "node_file", b"\x00" + file_node)
write("unixfs_dag", "node_directory", b"\x00" + dir_node)
write("unixfs_dag", "node_symlink", b"\x00" + symlink)
write("unixfs_dag", "walk_file", b"\x01" + block_set([file_node, leaf_a, leaf_b]))
write("unixfs_dag", "walk_directory",
      b"\x01" + block_set([dir_node, file_node, single, leaf_a, leaf_b]))
write("unixfs_dag", "walk_raw", b"\x01" + block_set([b"just bytes"], raw_root=True))
# A chain 200 nodes deep, each linking to the next by its real CID: past MAX_DAG_DEPTH (32),
# so the walk must refuse it — and do so without recursion.
chain = [b"bottom"]
link = cid_v1(0x55, b"bottom")
for _ in range(200):
    node = pb_node([(link, b"", 6)], unixfs(2, filesize=6, blocksizes=(6,)))
    chain.insert(0, node)
    link = cid_v1(0x70, node)
write("unixfs_dag", "depth_bomb", b"\x01" + block_set(chain))
# 3000 links to a node of 3000 links to one leaf: nine million blocks named in two small
# nodes; the walk stops at MAX_WALK_BLOCKS.
fan_leaf = b"x"
inner = pb_node([(cid_v1(0x55, fan_leaf), b"", 1)] * 3000, unixfs(2, filesize=3000))
outer = pb_node([(cid_v1(0x70, inner), b"", 1)] * 3000, unixfs(2, filesize=9000000))
write("unixfs_dag", "fan_bomb", b"\x01" + block_set([outer, inner, fan_leaf]))
write("unixfs_dag", "add_file", b"\x02" + json.dumps(
    {"text": "hello\n", "chunk_size": 256, "max_links": 3}).encode())
write("unixfs_dag", "add_tree", b"\x02" + json.dumps({"entries": [
    {"name": "a.txt", "text": "a"},
    {"name": "sub", "kind": "dir", "entries": [{"name": "b", "hex": "00ff"}]},
    {"name": "link", "kind": "symlink", "target": "a.txt"},
    {"name": "sparse", "size": 4096, "extents": [{"offset": 100, "length": 50, "fill": 7}]},
], "cid_version": 1}).encode())
nested = {"name": "d", "kind": "dir", "entries": []}
for _ in range(100):
    nested = {"name": "d", "kind": "dir", "entries": [nested]}
write("unixfs_dag", "depth_bomb_description", b"\x02" + json.dumps({"entries": [nested]}).encode())


# ipns_record: DHT messages carrying IPNS records. The records are signed here with RFC 8032
# Ed25519 (the RFC's own reference arithmetic, section 6), so they verify and the fuzzer
# starts past the signature, at the record's fields and its CBOR data.
ED_P = 2 ** 255 - 19
ED_Q = 2 ** 252 + 27742317777372353535851937790883648493
ED_D = -121665 * pow(121666, ED_P - 2, ED_P) % ED_P


def ed_add(P, Q):
    A, B = (P[1] - P[0]) * (Q[1] - Q[0]) % ED_P, (P[1] + P[0]) * (Q[1] + Q[0]) % ED_P
    C, D = 2 * P[3] * Q[3] * ED_D % ED_P, 2 * P[2] * Q[2] % ED_P
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F, G * H, F * G, E * H)


def ed_mul(s, P):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            Q = ed_add(Q, P)
        P = ed_add(P, P)
        s >>= 1
    return Q


def ed_compress(P):
    zinv = pow(P[2], ED_P - 2, ED_P)
    x, y = P[0] * zinv % ED_P, P[1] * zinv % ED_P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def ed_base():
    y = 4 * pow(5, ED_P - 2, ED_P) % ED_P
    x2 = (y * y - 1) * pow(ED_D * y * y + 1, ED_P - 2, ED_P)
    x = pow(x2, (ED_P + 3) // 8, ED_P)
    if (x * x - x2) % ED_P != 0:
        x = x * pow(2, (ED_P - 1) // 4, ED_P) % ED_P
    if x & 1:
        x = ED_P - x
    return (x, y, 1, x * y % ED_P)


ED_G = ed_base()


def ed_keys(secret):
    h = hashlib.sha512(secret).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:], ed_compress(ed_mul(a, ED_G))


def ed_sign(secret, msg):
    a, prefix, A = ed_keys(secret)
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % ED_Q
    R = ed_compress(ed_mul(r, ED_G))
    h = int.from_bytes(hashlib.sha512(R + A + msg).digest(), "little") % ED_Q
    return R + int.to_bytes((r + h * a) % ED_Q, 32, "little")


def cbor_head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    for info, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * size):
            return bytes([major << 5 | info]) + n.to_bytes(size, "big")


def ipns_data(value, validity, sequence, ttl):
    out = cbor_head(5, 5)
    for key, major, v in (("TTL", 0, ttl), ("Value", 2, value), ("Sequence", 0, sequence),
                          ("Validity", 2, validity), ("ValidityType", 0, 0)):
        out += cbor_head(3, len(key)) + key.encode()
        out += cbor_head(major, v) if major == 0 else cbor_head(2, len(v)) + v
    return out


IPNS_SECRET = b"\x07" * 32
IPNS_PUB = ed_keys(IPNS_SECRET)[2]
IPNS_NAME = b"\x00\x24" + b"\x08\x01\x12\x20" + IPNS_PUB
IPNS_KEY = b"/ipns/" + IPNS_NAME


def ipns_record(data, v1=None):
    sig = ed_sign(IPNS_SECRET, b"ipns-signature:" + data)
    out = b""
    if v1:
        value, validity, sequence, ttl = v1
        out += pb_bytes(1, value) + pb_bytes(2, b"\x00" * 64) + pb_varint(3, 0)
        out += pb_bytes(4, validity) + pb_varint(5, sequence) + pb_varint(6, ttl)
    return out + pb_bytes(8, sig) + pb_bytes(9, data)


def put_value(key, record):
    dht_record = pb_bytes(1, key) + pb_bytes(2, record)
    return pb_bytes(2, key) + pb_bytes(3, dht_record)


VALID = b"2099-01-01T00:00:00.000000000Z"
data = ipns_data(b"/ipfs/QmUNLLsPACCz1vLxQVkXqqLX5R1X345qqfHbsf67hvA3Nn", VALID, 3, 300 * 10 ** 9)
write("ipns_record", "put_v2", put_value(IPNS_KEY, ipns_record(data)))
write("ipns_record", "put_v1_and_v2", put_value(IPNS_KEY, ipns_record(
    data, (b"/ipfs/QmUNLLsPACCz1vLxQVkXqqLX5R1X345qqfHbsf67hvA3Nn", VALID, 3, 300 * 10 ** 9))))
write("ipns_record", "get_value_answer", pb_varint(1, 1) + put_value(IPNS_KEY, ipns_record(data)))
write("ipns_record", "find_node_record_key", pb_varint(1, 4) + pb_bytes(2, IPNS_KEY))
write("ipns_record", "data_only", data)
# A thousand nested maps as the record's data, signed, so verification reaches the reader.
bomb = (cbor_head(5, 1) + cbor_head(3, 1) + b"x") * 1000 + cbor_head(0, 1)
write("ipns_record", "depth_bomb", put_value(IPNS_KEY, ipns_record(bomb)))
write("ipns_record", "depth_bomb_data", bomb)

# --- GRE (RFC 2784/2890): gretap ARP, gre ping, a keepalive, and each optional field ---
def inet_sum(b):
    if len(b) % 2:
        b += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def gre(proto, payload, key=None, csum=False, seq=None):
    flags = (0x80 if csum else 0) | (0x20 if key is not None else 0) | (0x10 if seq is not None else 0)
    out = bytes([flags, 0]) + struct.pack("!H", proto)
    if csum:
        out += b"\x00\x00\x00\x00"
    if key is not None:
        out += struct.pack("!I", key)
    if seq is not None:
        out += struct.pack("!I", seq)
    out += payload
    if csum:
        out = out[:4] + struct.pack("!H", inet_sum(out)) + out[6:]
    return out


def ipv4(src, dst, proto, payload):
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0x4000, 64, proto, 0,
                    bytes(src), bytes(dst))
    h = h[:10] + struct.pack("!H", inet_sum(h)) + h[12:]
    return h + payload


arp_request = (b"\xff" * 6 + bytes([2, 0, 0, 0, 0, 1]) + b"\x08\x06"
               + bytes([0, 1, 8, 0, 6, 4, 0, 1]) + bytes([2, 0, 0, 0, 0, 1]) + bytes([10, 99, 0, 1])
               + b"\x00" * 6 + bytes([10, 99, 0, 2]))
echo = bytes([8, 0, 0, 0, 0x12, 0x34, 0, 1]) + b"abc"
echo = echo[:2] + struct.pack("!H", inet_sum(echo)) + echo[4:]
ping = ipv4([10, 99, 0, 1], [10, 99, 0, 2], 1, echo)
write("gre_packet", "gretap_arp_all_fields", gre(0x6558, arp_request, key=42, csum=True, seq=7))
write("gre_packet", "gretap_arp_bare", gre(0x6558, arp_request))
write("gre_packet", "gre_ping_keyed", gre(0x0800, ping, key=0xDEADBEEF, seq=0xFFFFFFFF))
write("gre_packet", "gre_ping_checksum", gre(0x0800, ping, csum=True))
# A Cisco keepalive as the fuzz target's server (198.18.0.1) receives it from 198.18.0.2.
write("gre_packet", "keepalive", gre(0x0800, ipv4([198, 18, 0, 1], [198, 18, 0, 2], 47, gre(0, b""))))
# Flags that announce fields the packet does not carry, and the forbidden ones.
write("gre_packet", "ends_inside_sequence", gre(0x6558, b"", key=1, seq=2)[:10])
write("gre_packet", "routing_bit", bytes([0x40, 0, 0x65, 0x58]) + arp_request)
write("gre_packet", "version_1", bytes([0x30, 1, 0x88, 0x0B, 0, 0, 0, 0, 0, 0, 0, 0]))


# --- mysql_stmt_execute: COM_STMT_EXECUTE parameter blocks -----------------
# Seed layout (see the target): count, flags (bit 0 = previous types follow), long-data
# mask, [previous types], then the payload after the 0x17 command byte.
def mysql_exec(count, payload, prev_types=None, long_mask=0):
    head = bytes([count, 1 if prev_types is not None else 0, long_mask])
    return head + (bytes(prev_types) if prev_types is not None else b"") + payload


def mysql_exec_payload(stmt, nulls, types, values, bound=1):
    p = struct.pack("<IBI", stmt, 0, 1)
    if nulls:
        bitmap = bytearray((len(nulls) + 7) // 8)
        for i, n in enumerate(nulls):
            if n:
                bitmap[i // 8] |= 1 << (i % 8)
        p += bytes(bitmap) + bytes([bound])
        if bound:
            p += bytes(types)
    return p + values


def mysql_lenenc_str(b):
    if len(b) < 0xFB:
        return bytes([len(b)]) + b
    return b"\xfc" + struct.pack("<H", len(b)) + b


MY_TYPES = [0x08, 0, 0x08, 0x80, 0x03, 0, 0x01, 0, 0x05, 0, 0x04, 0, 0xFD, 0, 0xF6, 0,
            0x06, 0, 0x0C, 0, 0x0A, 0, 0x0B, 0, 0xFC, 0]
MY_VALUES = (struct.pack("<q", 42) + struct.pack("<Q", 2**64 - 1) + struct.pack("<i", -7)
             + b"\xff" + struct.pack("<d", 2.5) + struct.pack("<f", 0.1)
             + mysql_lenenc_str("alice ⟩".encode()) + mysql_lenenc_str(b"12.50")
             + bytes([11]) + struct.pack("<HBBBBBI", 2026, 10, 31, 12, 34, 56, 789)
             + bytes([4]) + struct.pack("<HBB", 2026, 1, 2)
             + bytes([12, 1]) + struct.pack("<IBBBI", 1, 2, 3, 4, 5)
             + mysql_lenenc_str(b"\xff\xfe\x00" * 100))
write("mysql_stmt_execute", "every_type",
      mysql_exec(13, mysql_exec_payload(1, [False] * 13, MY_TYPES, MY_VALUES)))
write("mysql_stmt_execute", "no_params", mysql_exec(0, mysql_exec_payload(2, [], [], b"")))
write("mysql_stmt_execute", "rebound_types",
      mysql_exec(2, mysql_exec_payload(3, [False, True], [], struct.pack("<i", 5), bound=0),
                 prev_types=[0x03, 0, 0xFD, 0]))
write("mysql_stmt_execute", "long_data",
      mysql_exec(2, mysql_exec_payload(4, [False, False], [0x03, 0, 0xFC, 0],
                                       struct.pack("<i", 9)), long_mask=0b10))
write("mysql_stmt_execute", "many_nulls",
      mysql_exec(200, mysql_exec_payload(5, [True] * 200, [0x06, 0] * 200, b"")))
# The shapes that panic opensrv-mysql's ParamParser, and lying lengths.
write("mysql_stmt_execute", "no_bitmap", mysql_exec(2, struct.pack("<IBI", 1, 0, 1)))
write("mysql_stmt_execute", "short_types",
      mysql_exec(2, struct.pack("<IBI", 1, 0, 1) + b"\x00\x01\x08\x00"))
write("mysql_stmt_execute", "bad_type",
      mysql_exec(1, mysql_exec_payload(1, [False], [0x42, 0], b"\x00" * 4)))
write("mysql_stmt_execute", "never_bound",
      mysql_exec(1, mysql_exec_payload(1, [False], [], b"\x00" * 8, bound=0)))
write("mysql_stmt_execute", "u64_max_length",
      mysql_exec(1, mysql_exec_payload(1, [False], [0xFD, 0],
                                       b"\xfe" + struct.pack("<Q", 2**64 - 1) + b"abc")))
write("mysql_stmt_execute", "ff_length",
      mysql_exec(1, mysql_exec_payload(1, [False], [0xFD, 0], b"\xff\x00")))
write("mysql_stmt_execute", "bad_temporal_length",
      mysql_exec(1, mysql_exec_payload(1, [False], [0x0C, 0], b"\x05" + b"\x00" * 5)))
# --- SNMP: the recursion rasn has -----------------------------------------
# rasn recurses on a *constructed OCTET STRING* (`24 80`; unbounded in 0.18, 128 levels since
# 0.30), and `community` is one; the
# `30 80` bomb above nests SEQUENCEs, which the guard refuses for the same reason but which
# is not the path that overflowed. Indefinite outer SEQUENCE, version 1, then the bomb.
write("snmp_ber", "octet_string_depth_bomb",
      b"\x30\x80\x02\x01\x01" + b"\x24\x80" * 30000)


# --- DNS: a backwards compression-pointer chain ---------------------------
def dns_pointer_chain(links):
    m = bytearray([0x12, 0x34, 0x01, 0x00, 0, 1, 0, 1, 0, 0, 0, 1])
    m += b"\x00" + struct.pack(">HH", 1, 1)          # root question at offset 12
    m += b"\x00" + struct.pack(">HHI", 10, 1, 0)      # NULL answer, root owner
    rdlength_at = len(m)
    m += b"\x00\x00"
    start, previous = len(m), 12
    for _ in range(links):
        here = len(m)
        m += struct.pack(">H", 0xC000 | previous)
        previous = here
    m[rdlength_at:rdlength_at + 2] = struct.pack(">H", len(m) - start)
    m += struct.pack(">H", 0xC000 | previous)          # owner name: the chain's far end
    m += struct.pack(">HHIH", 1, 1, 0, 4) + bytes([127, 0, 0, 1])
    return bytes(m)


# hickory-proto 0.24 recurses once per hop: a debug build dies at 1 702 on a 2 MiB stack.
# 8 000 links keeps every offset under the 14-bit pointer limit.
write("dns_message", "pointer_chain_bomb", dns_pointer_chain(8000))
write("dns_message", "pointer_chain_at_limit", dns_pointer_chain(126))


# --- Cassandra: CQL v4 request frames and the headers from_buffer panics on -
def cql(version, flags, stream, opcode, body):
    return struct.pack(">BBhBI", version, flags, stream, opcode, len(body)) + body


def cql_string(s):
    return struct.pack(">H", len(s)) + s


write("cassandra_envelope", "startup",
      cql(4, 0, 1, 0x01, struct.pack(">H", 1) + cql_string(b"CQL_VERSION") + cql_string(b"3.0.0")))
write("cassandra_envelope", "options", cql(4, 0, 0, 0x05, b""))
write("cassandra_envelope", "query_tracing",
      cql(4, 0x02, 2, 0x07, struct.pack(">I", 8) + b"SELECT 1" + struct.pack(">HB", 1, 0)))
write("cassandra_envelope", "response_tracing_no_id", cql(0x84, 0x02, 3, 0x07, b""))
write("cassandra_envelope", "warning_negative_count", cql(4, 0x08, 4, 0x01, b"\xff\xff"))
write("cassandra_envelope", "warning_string_past_body",
      cql(4, 0x08, 5, 0x01, b"\x00\x01\x00\x10xy"))
write("cassandra_envelope", "body_length_high_bit", struct.pack(">BBhBI", 4, 0, 6, 1, 0xFFFFFFFF))


# --- MySQL: what a client sends after the greeting -------------------------
def mysql_packet(seq, payload):
    return struct.pack("<I", len(payload))[:3] + bytes([seq]) + payload


handshake = (struct.pack("<IIB", 0x0000_8200, 16777216, 0x21) + b"\x00" * 23
             + b"root\x00" + b"\x00")
login = mysql_packet(1, handshake)
write("mysql_session", "login_query_ping",
      login + mysql_packet(0, b"\x03select 1") + mysql_packet(0, b"\x0e"))
write("mysql_session", "login_prepare_execute_close",
      login + mysql_packet(0, b"\x16select ?")
      + mysql_packet(0, b"\x17" + struct.pack("<IBI", 1, 0, 1))
      + mysql_packet(0, b"\x19" + struct.pack("<I", 1)) + mysql_packet(0, b"\x01"))
write("mysql_session", "login_long_data",
      login + mysql_packet(0, b"\x16select ?")
      + mysql_packet(0, b"\x18" + struct.pack("<IH", 1, 0) + b"chunk"))
# Sequence id 255: `set_seq(seq + 1)` overflows. The reader refuses it.
write("mysql_session", "handshake_sequence_255", mysql_packet(0xFF, handshake))
write("mysql_session", "command_sequence_255", login + mysql_packet(0xFF, b"\x0e"))
# --- ctap2_cbor: utils::cbor_depth + serde_cbor, the usb-fido2 CTAP2 parameter decoder ---------


def cbor_text(s):
    b = s.encode()
    assert len(b) < 24
    return bytes([0x60 | len(b)]) + b


def cbor_bytes(n, fill):
    assert n < 256
    return bytes([0x58, n]) + bytes([fill]) * n


def cbor_int(i):
    assert -24 <= i < 24
    return bytes([i]) if i >= 0 else bytes([0x20 | (-1 - i)])


# authenticatorMakeCredential's parameters (CTAP 2.1 6.1); three levels at their deepest.
write("ctap2_cbor", "make_credential",
      bytes([0xa5])
      + cbor_int(1) + cbor_bytes(32, 7)
      + cbor_int(2) + bytes([0xa1]) + cbor_text("id") + cbor_text("example.com")
      + cbor_int(3) + bytes([0xa2]) + cbor_text("id") + cbor_bytes(16, 8)
      + cbor_text("name") + cbor_text("ada")
      + cbor_int(4) + bytes([0x81, 0xa2]) + cbor_text("alg") + cbor_int(-7)
      + cbor_text("type") + cbor_text("public-key")
      + cbor_int(7) + bytes([0xa1]) + cbor_text("rk") + bytes([0xf5]))
# GetAssertion with hmac-secret: CTAP2's four levels, a COSE key at the bottom.
cose_key = (bytes([0xa4]) + cbor_int(1) + cbor_int(2) + cbor_int(3) + cbor_int(-7)
            + cbor_int(-1) + cbor_int(1) + cbor_int(-2) + cbor_bytes(32, 1))
write("ctap2_cbor", "get_assertion_hmac_secret",
      bytes([0xa3])
      + cbor_int(1) + cbor_text("example.com")
      + cbor_int(2) + cbor_bytes(32, 9)
      + cbor_int(4) + bytes([0xa1]) + cbor_text("hmac-secret")
      + bytes([0xa2]) + cbor_int(1) + cose_key + cbor_int(2) + cbor_bytes(32, 3))
write("ctap2_cbor", "client_pin_get_retries", bytes([0xa2, 0x01, 0x01, 0x02, 0x01]))
write("ctap2_cbor", "floats_and_simple",
      bytes([0x84, 0xf9, 0x3c, 0x00, 0xfa, 0x3f, 0x80, 0, 0, 0xf8, 0x20, 0xf6]))
write("ctap2_cbor", "at_depth_limit", bytes([0x81]) * 8 + b"\x00")
write("ctap2_cbor", "depth_bomb", bytes([0x81]) * 10000 + b"\x00")
write("ctap2_cbor", "map_depth_bomb", bytes([0xa1, 0x00]) * 5000 + b"\x00")
write("ctap2_cbor", "tag_depth_bomb", bytes([0xc6]) * 10000 + b"\x00")
write("ctap2_cbor", "indefinite_array", bytes([0x9f, 0x01, 0x02, 0xff]))
write("ctap2_cbor", "huge_declared_len", bytes([0x5b]) + b"\xff" * 8)
write("ctap2_cbor", "huge_declared_count", bytes([0xbb, 0x7f]) + b"\xff" * 7)

# --- Shared helpers for the W15 targets ----------------------------------------
# Named apart from the protobuf helpers above: `pb_varint` is defined twice in this file with
# two signatures, and the later one wins.
import gzip
import zlib


def pbv(n):
    """Protobuf base-128 varint (n >= 0)."""
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def pbld(field, payload):
    return pbv((field << 3) | 2) + pbv(len(payload)) + payload


def pbint(field, n):
    return pbv(field << 3) + pbv(n)


def grpc_frame(msg, declared=None):
    n = len(msg) if declared is None else declared
    return b"\x00" + struct.pack(">I", n) + msg


def nest_bomb(levels, wrap):
    """Build `levels` of nesting from the inside out without quadratic copying of the head."""
    inner = b""
    for _ in range(levels):
        inner = wrap(inner)
    return inner


# --- MQTT: the broker's own decoder ---------------------------------------------
def mqtt_varint(n):
    out = bytearray()
    while True:
        b = n % 128
        n //= 128
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def mqtt_str(s):
    b = s.encode() if isinstance(s, str) else s
    return struct.pack(">H", len(b)) + b


def mqtt_pkt(first, body):
    return bytes([first]) + mqtt_varint(len(body)) + body


def mqtt_props(*entries):
    body = b"".join(entries)
    return mqtt_varint(len(body)) + body


MQTT_CONNECT_311 = mqtt_pkt(0x10, mqtt_str("MQTT") + bytes([4, 0x02]) + struct.pack(">H", 60)
                            + mqtt_str("fuzz-311"))
MQTT_CONNECT_5 = mqtt_pkt(
    0x10,
    mqtt_str("MQTT") + bytes([5, 0xC6]) + struct.pack(">H", 30)
    + mqtt_props(b"\x11" + struct.pack(">I", 120),            # session expiry
                 b"\x21" + struct.pack(">H", 10),             # receive maximum
                 b"\x27" + struct.pack(">I", 65536),          # maximum packet size
                 b"\x26" + mqtt_str("k") + mqtt_str("v"))     # user property
    + mqtt_str("fuzz-5")
    + mqtt_props(b"\x18" + struct.pack(">I", 5))              # will delay interval
    + mqtt_str("will/topic") + mqtt_str(b"gone")
    + mqtt_str("user") + mqtt_str(b"pass"))
write("mqtt_packet", "connect_311", MQTT_CONNECT_311)
write("mqtt_packet", "connect_5_will_props", MQTT_CONNECT_5)
write("mqtt_packet", "session_311",
      MQTT_CONNECT_311
      + mqtt_pkt(0x32, mqtt_str("a/b") + struct.pack(">H", 1) + b"payload")
      + mqtt_pkt(0x82, struct.pack(">H", 2) + mqtt_str("a/#") + b"\x01" + mqtt_str("+/x") + b"\x00")
      + mqtt_pkt(0xA2, struct.pack(">H", 3) + mqtt_str("a/#"))
      + bytes([0xC0, 0x00]) + bytes([0xE0, 0x00]))
write("mqtt_packet", "session_5",
      MQTT_CONNECT_5
      + mqtt_pkt(0x34, mqtt_str("t") + struct.pack(">H", 7)
                 + mqtt_props(b"\x01\x01", b"\x03" + mqtt_str("text/plain"),
                              b"\x23" + struct.pack(">H", 4), b"\x09" + mqtt_str(b"corr"))
                 + b"{\"v\":1}")
      + mqtt_pkt(0x82, struct.pack(">H", 8) + mqtt_props(b"\x0b" + mqtt_varint(17))
                 + mqtt_str("s/+") + b"\x2e")
      + mqtt_pkt(0xA2, struct.pack(">H", 9) + mqtt_props() + mqtt_str("s/+"))
      + mqtt_pkt(0xE0, b"\x04" + mqtt_props(b"\x1f" + mqtt_str("bye"))))
# Size lies: the varint's legal maximum (268 435 455), a five-byte varint, and v5 property
# blocks whose declared length runs past their packet.
write("mqtt_packet", "remaining_length_max", bytes([0x10, 0xFF, 0xFF, 0xFF, 0x7F]) + b"\x00" * 16)
write("mqtt_packet", "remaining_length_five_bytes", bytes([0x30, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F]))
write("mqtt_packet", "property_length_lie",
      mqtt_pkt(0x10, mqtt_str("MQTT") + bytes([5, 0x02]) + struct.pack(">H", 30)
               + mqtt_varint(0x0FFFFFFF) + b"\x11"))
write("mqtt_packet", "string_length_lie",
      MQTT_CONNECT_311 + mqtt_pkt(0x30, b"\xff\xff" + b"t"))
write("mqtt_packet", "duplicate_properties",
      mqtt_pkt(0x10, mqtt_str("MQTT") + bytes([5, 0x02]) + struct.pack(">H", 30)
               + mqtt_props(*([b"\x26" + mqtt_str("k") + mqtt_str("v")] * 200
                              + [b"\x11" + struct.pack(">I", 1)] * 2))
               + mqtt_str("dup")))
# The long axis: one SUBSCRIBE carrying 30 000 filters, under the 256 KiB packet cap.
write("mqtt_packet", "subscribe_30000_filters",
      MQTT_CONNECT_311 + mqtt_pkt(0x82, struct.pack(">H", 1)
                                  + (mqtt_str("a") + b"\x00") * 30000))

# --- Kafka: kafka-protocol's request decoders + NetGet's bounded batch decoder ----
def k_str(s):
    b = s.encode()
    return struct.pack(">h", len(b)) + b


def k_compact_str(s):
    b = s.encode()
    return pbv(len(b) + 1) + b


def k_header(api_key, version, corr, flexible):
    h = struct.pack(">hhi", api_key, version, corr) + k_str("fuzz")
    return h + (b"\x00" if flexible else b"")


def zz(n):
    """Zigzag varint, as Kafka's record fields use."""
    return pbv((n << 1) ^ (n >> 63) if n < 0 else n << 1)


def k_record(value, key=None, offset_delta=0):
    body = (b"\x00" + zz(0) + zz(offset_delta)
            + (zz(-1) if key is None else zz(len(key)) + key)
            + zz(len(value)) + value + zz(0))
    return zz(len(body)) + body


def crc32c_bytes(data):
    return struct.pack(">I", crc32c_py(data))


def k_batch(records_bytes, count, compression=0, record_count=None):
    after_crc = (struct.pack(">hiqqqhi", compression, count - 1, 0, 0, -1, -1, -1)
                 + struct.pack(">i", count if record_count is None else record_count)
                 + records_bytes)
    tail = struct.pack(">i", 0) + b"\x02" + crc32c_bytes(after_crc) + after_crc
    return struct.pack(">q", 0) + struct.pack(">i", len(tail)) + tail


def k_produce_v3(records):
    body = (struct.pack(">h", -1) + struct.pack(">hi", 1, 30000)
            + struct.pack(">i", 1) + k_str("orders")
            + struct.pack(">i", 1) + struct.pack(">i", 0)
            + struct.pack(">i", len(records)) + records)
    return k_header(0, 3, 7, False) + body


write("kafka_request", "api_versions_v3",
      k_header(18, 3, 1, True) + k_compact_str("netget-fuzz") + k_compact_str("1.0") + b"\x00")
write("kafka_request", "api_versions_v0", k_header(18, 0, 2, False))
write("kafka_request", "metadata_v1",
      k_header(3, 1, 3, False) + struct.pack(">i", 1) + k_str("orders"))
write("kafka_request", "metadata_v1_all_topics", k_header(3, 1, 4, False) + struct.pack(">i", -1))
write("kafka_request", "offset_commit_v2",
      k_header(8, 2, 5, False) + k_str("group") + struct.pack(">i", 1) + k_str("member")
      + struct.pack(">q", -1) + struct.pack(">i", 1) + k_str("orders")
      + struct.pack(">i", 1) + struct.pack(">iq", 0, 42) + struct.pack(">h", -1))
two_records = k_record(b"hello", key=b"k") + k_record(b"world", offset_delta=1)
write("kafka_request", "produce_v3_plain", k_produce_v3(k_batch(two_records, 2)))
write("kafka_request", "produce_v3_gzip",
      k_produce_v3(k_batch(gzip.compress(two_records, mtime=0), 2, compression=1)))
# The decompression bomb: one record of 64 MiB of zeros, gzipped to ~64 KiB. Four times
# MAX_INFLATED_PRODUCE_BYTES, so decode_record_batches must refuse it as too large.
bomb_record = k_record(b"\x00" * (64 * 1024 * 1024))
write("kafka_request", "produce_gzip_inflation_bomb",
      k_produce_v3(k_batch(gzip.compress(bomb_record, compresslevel=9, mtime=0), 1,
                           compression=1)))
del bomb_record
# Size lies: an array count, a bytes length and a record count of i32::MAX.
write("kafka_request", "metadata_topic_count_lie",
      k_header(3, 1, 6, False) + struct.pack(">i", 0x7FFFFFFF) + k_str("x"))
write("kafka_request", "produce_records_length_lie",
      k_header(0, 3, 8, False) + struct.pack(">h", -1) + struct.pack(">hi", 1, 30000)
      + struct.pack(">i", 1) + k_str("orders") + struct.pack(">i", 1) + struct.pack(">i", 0)
      + struct.pack(">i", 0x7FFFFFFF) + b"\x00" * 16)
write("kafka_request", "produce_record_count_lie",
      k_produce_v3(k_batch(k_record(b"x"), 1, record_count=0x7FFFFFFF)))
write("kafka_request", "api_versions_compact_length_lie",
      k_header(18, 3, 9, True) + pbv(0x7FFFFFFF) + b"x")


# The consumer-group APIs, one request each at a pre-flexible version.
def k_array(items):
    return struct.pack(">i", len(items)) + b"".join(items)


def k_bytes(b):
    return struct.pack(">i", len(b)) + b


def k_subscription(topics, count=None):
    """A ConsumerProtocolSubscription v1: what a consumer puts in JoinGroup's metadata."""
    return (struct.pack(">h", 1) + struct.pack(">i", len(topics) if count is None else count)
            + b"".join(k_str(t) for t in topics) + struct.pack(">i", -1) + struct.pack(">i", 0))


def k_join_v5(protocols):
    return (k_header(11, 5, 7, False) + k_str("g") + struct.pack(">ii", 10000, 30000)
            + k_str("") + struct.pack(">h", -1) + k_str("consumer") + protocols)


write("kafka_request", "join_group_v5_subscription",
      k_join_v5(k_array([k_str("range") + k_bytes(k_subscription(["orders"]))])))
write("kafka_request", "join_group_v5_subscription_topic_count_lie",
      k_join_v5(k_array([k_str("range")
                         + k_bytes(k_subscription(["orders"], count=0x7FFFFFFF))])))
write("kafka_request", "join_group_v5_protocol_count_lie",
      k_join_v5(struct.pack(">i", 0x7FFFFFFF)))
write("kafka_request", "offset_fetch_v5",
      k_header(9, 5, 7, False) + k_str("g")
      + k_array([k_str("orders") + k_array([struct.pack(">i", 0), struct.pack(">i", 1)])]))
write("kafka_request", "list_offsets_v5",
      k_header(2, 5, 7, False) + struct.pack(">ib", -1, 0)
      + k_array([k_str("orders") + k_array([struct.pack(">iiq", 0, -1, -2)])]))
write("kafka_request", "find_coordinator_v2",
      k_header(10, 2, 7, False) + k_str("g") + b"\x00")
write("kafka_request", "sync_group_v3",
      k_header(14, 3, 7, False) + k_str("g") + struct.pack(">i", 1) + k_str("m")
      + struct.pack(">h", -1)
      + k_array([k_str("m") + k_bytes(b"\x00\x01\x00\x00\x00\x00\xff\xff\xff\xff")]))
write("kafka_request", "heartbeat_v3",
      k_header(12, 3, 7, False) + k_str("g") + struct.pack(">i", 1) + k_str("m")
      + struct.pack(">h", -1))
write("kafka_request", "leave_group_v3",
      k_header(13, 3, 7, False) + k_str("g")
      + k_array([k_str("m") + struct.pack(">h", -1)]))


# Snappy as Apache Kafka's Java client frames it (snappy-java's stream format): a 16-byte
# header, then blocks of a big-endian length and that much raw snappy. The block here is one
# literal, which is valid raw snappy for up to 60 bytes.
def snappy_literal(data):
    assert 0 < len(data) <= 60
    return pbv(len(data)) + bytes([(len(data) - 1) << 2]) + data


def xerial_snappy(blocks):
    return (b"\x82SNAPPY\x00" + struct.pack(">ii", 1, 1)
            + b"".join(struct.pack(">i", n) + b for n, b in blocks))


# Element bombs: a Produce v3 naming 9 000 partitions with no records (past
# MAX_PRODUCE_ELEMENTS), and a Produce v9 whose body carries 9 000 empty tagged fields.
write("kafka_request", "produce_v3_partition_count_bomb",
      k_header(0, 3, 7, False) + struct.pack(">h", -1) + struct.pack(">hi", 1, 30000)
      + struct.pack(">i", 1) + k_str("orders") + struct.pack(">i", 9000)
      + b"".join(struct.pack(">ii", i, -1) for i in range(9000)))
write("kafka_request", "produce_v9_tagged_field_bomb",
      k_header(0, 9, 7, True) + b"\x00" + struct.pack(">hi", 1, 30000)
      + pbv(2) + k_compact_str("orders") + pbv(2) + struct.pack(">i", 0) + b"\x00" + b"\x00"
      + b"\x00" + pbv(9000) + b"".join(pbv(t) + b"\x00" for t in range(9000)))

# The codec reads an unsigned varint as at most five bytes and stops there even when the
# fifth says more follow; the element walker refused that once (found by this target).
write("kafka_request", "produce_v9_five_byte_tag_varint",
      k_header(0, 9, 7, True) + b"\x00" + struct.pack(">hi", 1, 30000)
      + pbv(2) + k_compact_str("orders") + pbv(2) + struct.pack(">i", 0) + b"\x00" + b"\x00"
      + b"\x00" + pbv(1) + b"\xff\xff\xff\xff\xdf" + b"\x00")

xerial_block = snappy_literal(two_records)
write("kafka_request", "produce_v3_snappy_stream_framing",
      k_produce_v3(k_batch(xerial_snappy([(len(xerial_block), xerial_block)]), 2,
                           compression=2)))
write("kafka_request", "produce_v3_snappy_stream_block_length_lie",
      k_produce_v3(k_batch(xerial_snappy([(0x7FFFFFFF, xerial_block)]), 2, compression=2)))

# --- etcd: unary_message + the generated prost decoders ---------------------------
# The first byte picks the method: 0 Range, 1 Put, 2 DeleteRange, 3 Txn, 4 Compact.
def etcd(method, msg, declared=None):
    return bytes([method]) + grpc_frame(msg, declared)


write("etcd_request", "range", etcd(0, pbld(1, b"/config/") + pbld(2, b"/config0")
                                    + pbint(3, 10) + pbint(4, 0)))
write("etcd_request", "put", etcd(1, pbld(1, b"k") + pbld(2, b"v") + pbint(3, 7) + pbint(4, 1)))
write("etcd_request", "delete_range", etcd(2, pbld(1, b"k") + pbld(2, b"l") + pbint(3, 1)))
compare = pbint(1, 0) + pbint(2, 3) + pbld(3, b"k") + pbld(7, b"v")
write("etcd_request", "txn",
      etcd(3, pbld(1, compare) + pbld(2, pbld(2, pbld(1, b"k") + pbld(2, b"v2")))
           + pbld(3, pbld(1, pbld(1, b"k")))))
write("etcd_request", "compact", etcd(4, pbint(1, 42) + pbint(2, 1)))
# TxnRequest -> success RequestOp -> request_txn TxnRequest, 20 000 times: the depth bomb
# prost's recursion limit refuses at 100.
write("etcd_request", "txn_depth_bomb",
      etcd(3, nest_bomb(20000, lambda inner: pbld(2, pbld(4, inner)))))
# An unknown field (15) of wire type 3, as 20 000 nested groups.
write("etcd_request", "txn_group_bomb", etcd(3, b"\x7b" * 20000 + b"\x7c" * 20000))
write("etcd_request", "frame_length_lie", etcd(0, pbld(1, b"k"), declared=0xFFFFFFFF))
write("etcd_request", "field_length_lie", etcd(1, b"\x0a" + pbv(0xFFFFFFFF) + b"k"))

# --- gRPC: decode_grpc_frame + prost-reflect + the bounded JSON conversion --------
# Against the target's own schema: message Node { 1 name, 2 count, 3 repeated Node children,
# 4 map<string, Node> by_name, 5 Node child, 6 double, 7 bool, 8 enum Kind, 9 packed sint32,
# 10 fixed64, oneof { 11 text, 12 Node nested }, 13 bytes, 14 float, 15 uint32 }.
leaf = pbld(1, b"a") + pbint(7, 1)
node = (pbld(1, b"root") + pbint(2, 42) + pbld(3, leaf) + pbld(3, pbld(1, b"b"))
        + pbld(4, pbld(1, b"key") + pbld(2, leaf))
        + pbld(5, pbv((6 << 3) | 1) + struct.pack("<d", 1.5))
        + pbint(8, 2) + pbld(9, zz(-1) + zz(2) + zz(-300))
        + pbv((10 << 3) | 1) + struct.pack("<Q", 2**63)
        + pbld(11, b"chosen") + pbld(13, b"\x00\xff")
        + pbv((14 << 3) | 5) + struct.pack("<f", -0.25) + pbint(15, 2**32 - 1))
write("grpc_message", "node_every_field", grpc_frame(node))
write("grpc_message", "oneof_nested", grpc_frame(pbld(12, leaf) + pbld(11, b"last-wins")))
write("grpc_message", "empty", grpc_frame(b""))
write("grpc_message", "deep_inside_prost_limit",
      grpc_frame(nest_bomb(90, lambda inner: pbld(5, inner))))
write("grpc_message", "nested_child_bomb",
      grpc_frame(nest_bomb(20000, lambda inner: pbld(5, inner))))
write("grpc_message", "nested_map_bomb",
      grpc_frame(nest_bomb(20000, lambda inner: pbld(4, pbld(1, b"k") + pbld(2, inner)))))
# Field 20, wire type 3: 20 000 nested unknown groups.
write("grpc_message", "unknown_group_bomb",
      grpc_frame(pbv((20 << 3) | 3) * 20000 + pbv((20 << 3) | 4) * 20000))
write("grpc_message", "frame_length_lie", grpc_frame(leaf, declared=0xFFFFFFFF))
write("grpc_message", "field_length_lie", grpc_frame(b"\x0a" + pbv(0xFFFFFFFF) + b"a"))
write("grpc_message", "packed_length_lie", grpc_frame(b"\x4a" + pbv(0x7FFFFFFF) + b"\x01"))

# --- PostgreSQL: pgwire's frontend decoder, behind NetGet's frontend screen ----------
def pg_msg(tag, body, declared=None):
    n = len(body) + 4 if declared is None else declared
    return bytes([tag]) + struct.pack(">i", n) + body


def pg_startup(params=(("user", "netget"), ("database", "netget")), declared=None):
    body = struct.pack(">i", 196608)
    for k, v in params:
        body += k.encode() + b"\0" + v.encode() + b"\0"
    body += b"\0"
    n = len(body) + 4 if declared is None else declared
    return struct.pack(">i", n) + body


PG_STARTUP = pg_startup()
write("pgwire_frontend", "startup", PG_STARTUP)
write("pgwire_frontend", "ssl_then_startup",
      struct.pack(">ii", 8, 80877103) + PG_STARTUP + pg_msg(ord("Q"), b"SELECT 1\0"))
write("pgwire_frontend", "gss_then_startup", struct.pack(">ii", 8, 80877104) + PG_STARTUP)
write("pgwire_frontend", "cancel_request", struct.pack(">iiii", 16, 80877102, 1234, 5678))
write("pgwire_frontend", "simple_query",
      PG_STARTUP + pg_msg(ord("Q"), b"SELECT id, name FROM users WHERE id = 1\0")
      + pg_msg(ord("X"), b""))
write("pgwire_frontend", "password", PG_STARTUP + pg_msg(ord("p"), b"secret\0"))
bind = (b"\0stmt\0" + struct.pack(">h", 1) + struct.pack(">h", 0)
        + struct.pack(">h", 2) + struct.pack(">i", 1) + b"7" + struct.pack(">i", -1)
        + struct.pack(">h", 1) + struct.pack(">h", 1))
write("pgwire_frontend", "extended_query",
      PG_STARTUP
      + pg_msg(ord("P"), b"stmt\0SELECT $1, $2\0" + struct.pack(">h", 2) + struct.pack(">ii", 23, 25))
      + pg_msg(ord("B"), bind)
      + pg_msg(ord("D"), b"P\0") + pg_msg(ord("E"), b"\0" + struct.pack(">i", 0))
      + pg_msg(ord("C"), b"Sstmt\0") + pg_msg(ord("H"), b"") + pg_msg(ord("S"), b""))
write("pgwire_frontend", "copy_data",
      PG_STARTUP + pg_msg(ord("d"), b"1\tada\n") + pg_msg(ord("c"), b"")
      + pg_msg(ord("f"), b"aborted\0"))
# Six bytes after the handshake that panicked pgwire before 0.42.3.
write("pgwire_frontend", "query_without_nul", PG_STARTUP + pg_msg(ord("Q"), b"x"))
# Size lies.
write("pgwire_frontend", "startup_length_lie", pg_startup(declared=0x7FFFFFFF))
write("pgwire_frontend", "query_length_lie", PG_STARTUP + pg_msg(ord("Q"), b"x\0", declared=0x7FFFFFFF))
write("pgwire_frontend", "copydata_length_3", PG_STARTUP + pg_msg(ord("d"), b"", declared=3))
# pgwire reads an SSLRequest as 8 bytes whatever it declares; one that declares more carries a
# StartupMessage and a Query the screen would have held as its body (found by this target).
_smuggled = PG_STARTUP + pg_msg(ord("Q"), b"x")
write("pgwire_frontend", "ssl_request_length_lie",
      struct.pack(">ii", 8 + len(_smuggled), 80877103) + _smuggled)
write("pgwire_frontend", "bind_param_count_lie",
      PG_STARTUP + pg_msg(ord("B"), b"\0\0" + struct.pack(">hH", 0, 0xFFFF)))
write("pgwire_frontend", "bind_param_length_lie",
      PG_STARTUP + pg_msg(ord("B"), b"\0\0" + struct.pack(">hhi", 0, 1, 0x7FFFFFFF) + b"5"))
# The long axis: a Bind with 60 000 NULL parameters.
write("pgwire_frontend", "bind_60000_params",
      PG_STARTUP + pg_msg(ord("B"), b"\0\0" + struct.pack(">hH", 0, 60000)
                          + struct.pack(">i", -1) * 60000 + struct.pack(">h", 0)))

# --- WebSocket: head parser, deflate negotiation, DeflateStream, tungstenite ------
WS_KEY_HEADERS = ("GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n"
                  "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                  "Sec-WebSocket-Version: 13\r\n")


def ws_head(*extensions, extra=""):
    h = WS_KEY_HEADERS + extra
    for e in extensions:
        h += "Sec-WebSocket-Extensions: " + e + "\r\n"
    return (h + "\r\n").encode()


def ws_frame(opcode, payload, fin=True, rsv1=False, mask=b"\x37\xfa\x21\x3d", declared=None):
    b0 = (0x80 if fin else 0) | (0x40 if rsv1 else 0) | opcode
    n = len(payload) if declared is None else declared
    if n < 126:
        hdr = bytes([b0, 0x80 | n])
    elif n <= 0xFFFF:
        hdr = bytes([b0, 0x80 | 126]) + struct.pack(">H", n)
    else:
        hdr = bytes([b0, 0x80 | 127]) + struct.pack(">Q", n)
    return hdr + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload))


def ws_deflate(data):
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    out = c.compress(data) + c.flush(zlib.Z_SYNC_FLUSH)
    return out[:-4] if out.endswith(b"\x00\x00\xff\xff") else out


DEFLATE_OFFER = "permessage-deflate; client_max_window_bits"
write("websocket_session", "plain_text_ping_close",
      ws_head(extra="Sec-WebSocket-Protocol: chat, superchat\r\n")
      + ws_frame(1, b"hello") + ws_frame(2, b"\x00\x01\x02") + ws_frame(9, b"ping")
      + ws_frame(8, struct.pack(">H", 1000) + b"bye"))
write("websocket_session", "deflate_text",
      ws_head(DEFLATE_OFFER) + ws_frame(1, ws_deflate(b"hello hello hello"), rsv1=True)
      + ws_frame(1, b"uncompressed too"))
compressed = ws_deflate(b"fragmented and compressed " * 20)
write("websocket_session", "deflate_fragmented",
      ws_head("permessage-deflate; client_no_context_takeover; server_max_window_bits=10")
      + ws_frame(1, compressed[:10], fin=False, rsv1=True)
      + ws_frame(9, b"interleaved ping")
      + ws_frame(0, compressed[10:]))
write("websocket_session", "negotiation_parameters",
      ws_head("permessage-deflate; server_max_window_bits=8; client_max_window_bits=16",
              "x-webkit-deflate-frame, permessage-deflate; server_no_context_takeover; "
              "client_max_window_bits=9", "permessage-deflate; unknown_param")
      + ws_frame(1, ws_deflate(b"{}"), rsv1=True))
# The decompression bomb: 64 MiB of zeros in one ~64 KiB compressed frame, 64 times the
# server's 1 MiB DEFAULT_MAX_MESSAGE_SIZE. Codec::inflate must stop at the limit.
write("websocket_session", "deflate_inflation_bomb",
      ws_head(DEFLATE_OFFER) + ws_frame(2, ws_deflate(b"\x00" * (64 * 1024 * 1024)), rsv1=True))
# Size lie: a 127-length frame declaring 2^63 - 1 bytes.
write("websocket_session", "frame_length_lie",
      ws_head(DEFLATE_OFFER) + ws_frame(1, b"x", declared=2**63 - 1))
write("websocket_session", "frame_length_lie_plain", ws_head() + ws_frame(2, b"x", declared=2**63 - 1))
# The long axis: one message as 20 000 one-byte fragments, compressed and not.
write("websocket_session", "fragment_chain",
      ws_head() + ws_frame(1, b"a", fin=False)
      + b"".join(ws_frame(0, b"a", fin=False) for _ in range(19998)) + ws_frame(0, b"a"))
# Poorly compressible, so the compressed message is ~900 bytes and as many one-byte frames.
deflated = ws_deflate(bytes((i * 7919 + (i >> 3)) % 251 for i in range(20000)))
write("websocket_session", "deflate_fragment_chain",
      ws_head(DEFLATE_OFFER) + ws_frame(1, deflated[:1], fin=False, rsv1=True)
      + b"".join(ws_frame(0, deflated[i:i + 1], fin=False) for i in range(1, len(deflated) - 1))
      + ws_frame(0, deflated[-1:]))
# RSV1 on a continuation frame is a protocol error (RFC 7692 §6.1).
write("websocket_session", "rsv1_on_continuation",
      ws_head(DEFLATE_OFFER) + ws_frame(1, compressed[:10], fin=False, rsv1=True)
      + ws_frame(0, compressed[10:], rsv1=True))
write("websocket_session", "unmasked_frame",
      ws_head() + bytes([0x81, 0x05]) + b"hello")

# --- telnet_lines: the telnet server's IAC stripping and line framing ------------------
# The first byte of every seed picks how the reads split the rest (fuzz_targets/telnet_lines.rs).
T_IAC, T_SB, T_SE, T_WILL, T_DO, T_NOP = 255, 250, 240, 251, 253, 241
# What `telnet -- host -port` (GNU inetutils 2.8) opens with, then two typed lines.
write("telnet_lines", "inetutils_preamble",
      b"\x07" + bytes([T_IAC, T_DO, 3, T_IAC, T_WILL, 24, T_IAC, T_WILL, 31, T_IAC, T_WILL, 32,
                       T_IAC, T_WILL, 33, T_IAC, T_WILL, 34, T_IAC, T_WILL, 39, T_IAC, T_DO, 5,
                       T_IAC, T_WILL, 35]) + b"hello\r\nquit\r\n")
# PuTTY's plink: a different option set, and bare LF line ends.
write("telnet_lines", "plink_preamble",
      b"\x13" + bytes([T_IAC, T_WILL, 31, T_IAC, T_WILL, 32, T_IAC, T_WILL, 24, T_IAC, T_WILL, 39,
                       T_IAC, T_DO, 1, T_IAC, T_WILL, 3, T_IAC, T_DO, 3]) + b"hello\nquit\n")
# A subnegotiation whose payload holds 0x0A, and IAC DO NAOCRD, whose option byte is 0x0A.
write("telnet_lines", "newline_inside_negotiation",
      b"\x01" + bytes([T_IAC, T_DO, 10, T_IAC, T_SB, 24, 0]) + b"x\ny"
      + bytes([T_IAC, T_SE]) + b"line\r\n")
# The nesting bomb: ten thousand IAC SB openers and never an IAC SE, then a line.
write("telnet_lines", "subnegotiation_nesting_bomb",
      b"\x05" + bytes([T_IAC, T_SB, 24]) * 10000 + b"lost\r\n")
# Escaped 0xFF data bytes, and IAC NOP between every data byte.
write("telnet_lines", "iac_iac_run", b"\x02" + bytes([T_IAC, T_IAC]) * 3000 + b"\r\n")
write("telnet_lines", "iac_nop_between_bytes",
      b"\x03" + b"".join(bytes([c, T_IAC, T_NOP]) for c in b"interleaved") + b"\r\n")
# NVT's bare carriage return is CR NUL; telnet(1) sends it for a `\r` in its input.
write("telnet_lines", "cr_nul_runs", b"\x09" + b"a\r\x00b\r\x00\r\n" + b"\r\x00" * 2000 + b"\n")
# The bound itself, and one byte past it, with CRLF and with a bare LF.
write("telnet_lines", "line_at_bound", b"\x0b" + b"A" * 8192 + b"\r\nnext\r\n")
write("telnet_lines", "line_past_bound", b"\x0d" + b"A" * 8193 + b"\r\n")
write("telnet_lines", "line_past_bound_lf", b"\x11" + b"A" * 8193 + b"\n")
write("telnet_lines", "unterminated_past_bound", b"\x17" + b"A" * 12289)
write("telnet_lines", "final_line_without_newline", b"\x1d" + b"bye\r")


# --- NTP: requests parse_ntp_request answers, and the ones it drops ---
def ntp_header(first_byte, transmit=0xE5D3_1234_89AB_CDEF):
    return bytes([first_byte]) + bytes(39) + struct.pack(">Q", transmit)


write("ntp_packet", "client_v4", ntp_header((4 << 3) | 3))
write("ntp_packet", "client_v3", ntp_header((3 << 3) | 3))
write("ntp_packet", "client_v1_mode0", ntp_header(1 << 3))
write("ntp_packet", "server_reply_mode4", ntp_header((4 << 3) | 4))
write("ntp_packet", "control_mode6", bytes([(2 << 3) | 6, 1, 0, 1]) + bytes(8))
write("ntp_packet", "one_byte", bytes([(4 << 3) | 3]))
write("ntp_packet", "header_less_one", ntp_header((4 << 3) | 3)[:47])
write("ntp_packet", "raw_hex_reply",
      b"240201e900000000000000000000000000000000000000000000000000000000"
      b"eca56dd14ae94680eca56dd14ae94680eca56dd14ae94680")
# NTP does not nest; the long axis is the header followed by 4 000 empty RFC 7822 extension
# fields (type, length 16, 12 bytes of value), which nothing in the server interprets today.
write("ntp_packet", "extension_field_chain",
      ntp_header((4 << 3) | 3) + (struct.pack(">HH", 0x0104, 16) + bytes(12)) * 4000)

# --- memcached: every verb, and the long axis either side of MAX_COMMAND_LINE ---
MEMCACHED_MAX_COMMAND_LINE = 8 * 1024
for name, line in [
    ("get", b"get motd\r\n"),
    ("gets_many", b"gets a b c\r\n"),
    ("set", b"set k 0 0 5\r\nhello\r\n"),
    ("set_crlf_in_value", b"set k 1 60 9\r\nab\r\ncd\r\nx\r\n"),
    ("cas", b"cas k 0 0 1 42 noreply\r\nx\r\n"),
    ("append_prepend", b"append k 0 0 1\r\na\r\nprepend k 0 0 1\r\nb\r\n"),
    ("incr_decr", b"incr n 5\r\ndecr n 2 noreply\r\n"),
    ("delete_touch", b"delete k\r\ntouch k 10\r\n"),
    ("stats_version_flush", b"stats\r\nstats items\r\nversion\r\nflush_all 0 noreply\r\nquit\r\n"),
    ("bad_storage_header", b"set k notanumber 0 9\r\nversion\r\n\r\n"),
    ("oversized_value", b"set k 0 0 4000000000\r\n"),
]:
    write("memcached_command", name, line)
write("memcached_command", "line_at_bound",
      b"get " + b"k" * (MEMCACHED_MAX_COMMAND_LINE - 4) + b"\r\nversion\r\n")
write("memcached_command", "line_past_bound",
      b"get " + b"k" * (MEMCACHED_MAX_COMMAND_LINE - 3) + b"\r\nversion\r\n")
write("memcached_command", "pipeline_flood", b"get k\r\n" * 20000)


# --- MongoDB: OP_MSG and OP_QUERY bodies (selector byte 0 = OP_MSG, 1 = OP_QUERY) ---
def op_msg_body(flags, sections):
    return struct.pack("<I", flags) + sections


def op_msg_sequence(identifier, documents):
    payload = identifier + b"\x00" + b"".join(documents)
    return b"\x01" + struct.pack("<i", 4 + len(payload)) + payload


mongo_insert = bson_doc(bson_el(0x02, b"insert", bson_str(b"users")) +
                        bson_el(0x02, b"$db", bson_str(b"test")))
mongo_alice = bson_doc(bson_el(0x02, b"name", bson_str(b"Alice")))
write("mongodb_wire", "op_msg_hello", b"\x00" + op_msg_body(0, b"\x00" + bson_doc(
    bson_el(0x10, b"hello", struct.pack("<i", 1)) + bson_el(0x02, b"$db", bson_str(b"admin")))))
write("mongodb_wire", "op_msg_insert_sequence", b"\x00" + op_msg_body(
    0, b"\x00" + mongo_insert + op_msg_sequence(b"documents", [mongo_alice, mongo_alice])))
write("mongodb_wire", "op_msg_checksum_more_to_come", b"\x00" + op_msg_body(
    3, b"\x00" + mongo_insert + op_msg_sequence(b"documents", [mongo_alice]) + b"\xde\xad\xbe\xef"))
write("mongodb_wire", "sequence_depth_bomb", b"\x00" + op_msg_body(
    0, b"\x00" + mongo_insert + op_msg_sequence(b"documents", [bson_nested(20000)])))


def op_query_body(collection, query):
    return struct.pack("<i", 0) + collection + b"\x00" + struct.pack("<ii", 0, -1) + query


write("mongodb_wire", "op_query_is_master", b"\x01" + op_query_body(b"admin.$cmd", bson_doc(
    bson_el(0x10, b"isMaster", struct.pack("<i", 1)) +
    bson_el(0x03, b"client", bson_doc(bson_el(0x02, b"driver", bson_str(b"pymongo")))))))
write("mongodb_wire", "op_query_wrapped_hello", b"\x01" + op_query_body(b"admin.$cmd", bson_doc(
    bson_el(0x03, b"$query", bson_doc(bson_el(0x10, b"hello", struct.pack("<i", 1)))) +
    bson_el(0x03, b"$readPreference", bson_doc(bson_el(0x02, b"mode", bson_str(b"primary")))))))
write("mongodb_wire", "op_query_find", b"\x01" + op_query_body(b"test.users", bson_doc(b"")))
write("mongodb_wire", "op_query_depth_bomb",
      b"\x01" + op_query_body(b"admin.$cmd", bson_nested(20000)))


# ---- http_request: hyper's HTTP/1 parser, then NetGet's request extraction and event ----
# The input is a byte stream a peer sends; requests may be pipelined.
def http_req(method, target, headers=(), body=b"", chunked=False):
    head = "%s %s HTTP/1.1\r\nHost: 127.0.0.1\r\n" % (method, target)
    for k, v in headers:
        head += "%s: %s\r\n" % (k, v)
    if chunked:
        head += "Transfer-Encoding: chunked\r\n\r\n"
        out = head.encode()
        for i in range(0, len(body), 3):
            part = body[i:i + 3]
            out += b"%x\r\n" % len(part) + part + b"\r\n"
        return out + b"0\r\n\r\n"
    if body:
        head += "Content-Length: %d\r\n" % len(body)
    return (head + "\r\n").encode() + body


write("http_request", "get_query", http_req("GET", "/a/b?x=1&y=two+words&z=%2B"))
write("http_request", "post_json", http_req("POST", "/api", [("Content-Type", "application/json")],
                                            b'{"a": [1, 2, {"b": null}]}'))
write("http_request", "post_binary", http_req("POST", "/bin", body=bytes(range(256))))
write("http_request", "chunked", http_req("POST", "/c", body=b"chunked body here", chunked=True))
write("http_request", "pipelined", http_req("GET", "/1") + http_req("HEAD", "/2")
      + http_req("DELETE", "/3"))
write("http_request", "h2c_upgrade", http_req("GET", "/up", [
    ("Connection", "Upgrade, HTTP2-Settings"), ("Upgrade", "h2c"),
    ("HTTP2-Settings", "AAMAAABkAAQCAAAAAAIAAAAA"), ("Te", "trailers"), ("X-A", "b")]))
write("http_request", "h2c_upgrade_with_body", http_req("POST", "/up", [
    ("Connection", "Upgrade, HTTP2-Settings"), ("Upgrade", "h2c"),
    ("HTTP2-Settings", "AAMAAABkAAQCAAAAAAIAAAAA")], b"body"))
# h2c with a header block near the one-frame limit, so both sides of it are reachable.
write("http_request", "h2c_large_headers", http_req("GET", "/up", [
    ("Connection", "Upgrade, HTTP2-Settings"), ("Upgrade", "h2c"),
    ("HTTP2-Settings", "AAMAAABkAAQCAAAAAAIAAAAA"), ("X-Big", "v" * 16300)]))
# Depth bombs. Nothing on this path recurses — the query is parsed flat, the body is handed
# over as text and never parsed — and these are here to keep it that way: a nested query
# parser or a JSON body decoder added later meets them on the first run.
write("http_request", "depth_bomb_query", http_req("GET", "/q?" + "a" + "[" * 10000 + "]" * 10000 + "=1"))
write("http_request", "depth_bomb_body", http_req("POST", "/j", [("Content-Type", "application/json")],
                                                  b"[" * 100000 + b"]" * 100000))
write("http_request", "depth_bomb_header", http_req("GET", "/h", [("X-Nest", "(" * 8000 + ")" * 8000)]))

# ---- raw_transport: tcp's and udp's event rendering and the read queue tcp answers from ----
# Op stream: see fuzz_targets/raw_transport.rs. 0x00 n bytes = admit n bytes; 0x01 = answer
# done (next_or_idle); 0x02 = wait_for_more; the low bit of a following byte is batching.
write("raw_transport", "text_lines", b"\x00\x06\x00hello\n\x00\x06\x00world\n\x01\x00\x01\x00")
write("raw_transport", "binary", b"\x00\x04\x01\x00\x01\xfe\xff\x02\x00\x00\x02\x00ab\x01\x00")
write("raw_transport", "many_small_reads", b"\x00\x01\x00a" * 3000 + b"\x01\x00" * 3000)
write("raw_transport", "depth_bomb", b"\x00\xff\x00" + b"[" * 255 + b"\x00\xff\x00" + b"]" * 255
      + b"\x02\x00\x01\x01")


# --- KMIP TTLV: requests in both attribute forms, and the shapes the codec refuses ---
def ttlv(tag, kind, value):
    """One TTLV item: 3-byte tag, type, 4-byte length, value padded to eight bytes."""
    head = struct.pack(">I", tag)[1:] + bytes([kind]) + struct.pack(">I", len(value))
    return head + value + b"\x00" * ((8 - len(value) % 8) % 8)


def ttlv_struct(tag, *items):
    return ttlv(tag, 0x01, b"".join(items))


def ttlv_int(tag, v):
    return ttlv(tag, 0x02, struct.pack(">i", v))


def ttlv_enum(tag, v):
    return ttlv(tag, 0x05, struct.pack(">I", v))


def ttlv_text(tag, v):
    return ttlv(tag, 0x07, v.encode())


def kmip_request(major, minor, operation, *payload):
    header = ttlv_struct(0x420077,
                         ttlv_struct(0x420069, ttlv_int(0x42006A, major), ttlv_int(0x42006B, minor)),
                         ttlv_int(0x42000D, 1))
    item = ttlv_struct(0x42000F, ttlv_enum(0x42005C, operation), ttlv_struct(0x420079, *payload))
    return ttlv_struct(0x420078, header, item)


def kmip_name(name):
    return ttlv_struct(0x420053, ttlv_text(0x420055, name), ttlv_enum(0x420054, 1))


def kmip_attribute(name, value):
    return ttlv_struct(0x420008, ttlv_text(0x42000A, name), value)


write("kmip_ttlv", "create_1_4", kmip_request(1, 4, 0x01, ttlv_enum(0x420057, 2), ttlv_struct(
    0x420091,
    kmip_attribute("Cryptographic Algorithm", ttlv_enum(0x42000B, 3)),
    kmip_attribute("Cryptographic Length", ttlv_int(0x42000B, 256)),
    kmip_attribute("Cryptographic Usage Mask", ttlv_int(0x42000B, 12)),
    ttlv_struct(0x420008, ttlv_text(0x42000A, "Name"),
                ttlv_struct(0x42000B, ttlv_text(0x420055, "alpha"), ttlv_enum(0x420054, 1))))))
write("kmip_ttlv", "create_2_0", kmip_request(2, 0, 0x01, ttlv_enum(0x420057, 2), ttlv_struct(
    0x420125, ttlv_enum(0x420028, 3), ttlv_int(0x42002A, 128), kmip_name("beta"))))
write("kmip_ttlv", "get", kmip_request(1, 2, 0x0A, ttlv_text(0x420094, "uid-alpha")))
write("kmip_ttlv", "locate", kmip_request(1, 4, 0x08, ttlv_int(0x42004F, 2),
                                          kmip_attribute("Name", ttlv_struct(
                                              0x42000B, ttlv_text(0x420055, "alpha"),
                                              ttlv_enum(0x420054, 1)))))
write("kmip_ttlv", "every_type", ttlv_struct(
    0x420078, ttlv_int(0x42000D, -1), ttlv(0x4200D5, 0x03, struct.pack(">q", 1 << 40)),
    ttlv(0x420043, 0x04, b"\x01" * 16), ttlv(0x42008D, 0x06, struct.pack(">Q", 1)),
    ttlv(0x420043, 0x08, b"\xab" * 13), ttlv(0x420092, 0x09, struct.pack(">q", 1700000000)),
    ttlv(0x42004F, 0x0A, struct.pack(">I", 60)), ttlv(0x420092, 0x0B, struct.pack(">q", -1))))


def kmip_nest(levels):
    """`levels` nested Structures, the outer one a Request Message, without recursion."""
    out = bytearray()
    for i in range(levels):
        tag = 0x420078 if i == 0 else 0x420125
        out += struct.pack(">I", tag)[1:] + b"\x01" + struct.pack(">I", (levels - i - 1) * 8)
    return bytes(out)


write("kmip_ttlv", "at_depth_limit", kmip_nest(16))
write("kmip_ttlv", "over_depth_limit", kmip_nest(17))
# A declared length past MAX_MESSAGE_BYTES (256 KiB), refused on the header.
write("kmip_ttlv", "huge_declared_len", b"\x42\x00\x78\x01\xff\xff\xff\xf8")
# An item declaring more than its parent holds.
write("kmip_ttlv", "item_length_lie",
      b"\x42\x00\x78\x01\x00\x00\x00\x10" + b"\x42\x00\x9d\x07\xff\xff\xff\xff" + b"x" * 8)
# 30 000 levels in 240 000 bytes, inside the size bound: only MAX_DEPTH stands between it and
# the stack (and the input that sets libFuzzer's -max_len).
write("kmip_ttlv", "depth_bomb", kmip_nest(30000))

# --- SCEP: pkiMessages, and the nesting scep::message::MAX_DEPTH bounds -------------
# A PKCSReq exactly as certnanny sscep 0.10.0 sends it (`sscep enroll ... -m req.p7` against a
# NetGet SCEP server, then `openssl pkcs7 -outform DER`): AES-256 envelope, SHA-256 signature,
# and a self-signed signer certificate whose serial is 32 octets of sscep's transaction ID,
# which RustCrypto's RFC 5280 profile refuses (why `message::PeerCertificate` exists).
import base64
SSCEP_PKCSREQ = base64.b64decode(
    "MIIJiAYJKoZIhvcNAQcCoIIJeTCCCXUCAQExDzANBglghkgBZQMEAgEFADCCBGAGCSqGSIb3DQEHAaCCBFEEggRN"
    "MIIESQYJKoZIhvcNAQcDoIIEOjCCBDYCAQAxggFNMIIBSQIBADAxMBkxFzAVBgNVBAMMDk5ldEdldCBTQ0VQIENB"
    "AhQUTKZMCcsU/KKYjFU6EsMpgieeejANBgkqhkiG9w0BAQEFAASCAQCq2FOWWGIzDQwGXZrZYDdZrNjgA+fg0hhg"
    "vuvXPQ+5o7AR656ui4I8nzuS8b/wq2MfQotkGpU+43g7cgz4mQy3SAQkM37NQVpXSVYQdY4kS5Kd6P3/SwP8RppY"
    "Qrq36OzUgfuTvA0gg5nYddz8overnmIwwdADlznN9UqqA4F0PfJWeFK/basxvpUuLIz3nQDRA5UGTFD7gyq6tEUY"
    "y1qnCHPiXmNRTTKZRGq2CroQpaqv8w6dadu7xgp9rUVmr7f52VPPe74jo4gmTBiAEY+ue13YdEEcSOPyonJ8xgmD"
    "HkUxYDkCBRMYdTOsoDkzoEpThgnZoEOX/lQfPVB0+01bMIIC3gYJKoZIhvcNAQcBMB0GCWCGSAFlAwQBKgQQbHJ5"
    "qOwCroCRPZCRWpb4EYCCArCllTXZK7EDMAlInhIMWP+/tJ79bBSiyE8QV4HqpfJ5GR+vOBF7GOVRh6j6VVLpHkDb"
    "0okfnIPFTrsszIxtJId/z9vSNyuoACMz6EBwspj7BMVM0lTRvTakkrydmeu12uRhHdVaetJ8LX1mdVjXMssh4tGn"
    "nx1KFRXX1uPMNDQioRsZko74uD0DgMk0NU2lz5siZk5g8Y7lMtN9KbN++yQiiVDKKAY62se1pYCI/yUNgJRccINn"
    "8raI0WUaUyB6WAmmrouU035fB3OhSOEqEtDiB5J5mdt2upP+kVhKcQmGdk2m1W9uuAVhytPzBC6sgj/B7AcgT6ja"
    "Tx/IWG8ufA20E1TY97fFsrKZBt2RQqCypFaCaEOwxtB/5F4PJjTzChHUlYqVB3Dz8zFmzsMv2M+dBc/8a2JcPVj1"
    "sBzx0W9v7/intBrVSL4quiG48VSPqEwgdus4Wnx+FXiKTJQCx/rUI8gMgedeZubPuAHloPIU+Mk9C7W9G+WEayMX"
    "URJl7omXSNFqwjHmzZYTbMwdWK2y3DiwXr6lkYTe00ghOzaQ3QNuvYit2YopoSmb5sQktXagwt0ylIxupcIOQhuE"
    "5omUmZhqXgAuWXpDYtYul4SWLDqm7K/ta0AvVnanWK1PMvpzQLRdoaiyWA4tU7UvUoGDf/kgHVo2nJ2mbvXr6lRY"
    "IWVOeUJjd6gSpQvDOcO69IeGsmrDotA6tfnIHNDcqLzxlcq+g6EE81ohikYysE6OFFKJUEknqxsNiZ0Ho1kWjVmK"
    "ScGAaNRJ7B0UwQaJncWnWKgGwOmfmEtZCbszk8NeCC7HoYnJrix1mUTUtdMnVGjLFTqgKZDDbBKBjs0hVg8HCoFA"
    "f5MwLKGooukWLO/hxY7M8FV9sMszx36VH38F1vzQb4vKV9tmhfzNnjDgC0y5oIICwDCCArwwggGkoAMCAQICIDQ2"
    "Q0MzODJBMzc3MzQ5MjMyQzA5QkE1MjBEQTQzMzYAMA0GCSqGSIb3DQEBCwUAMBIxEDAOBgNVBAMMB3NzY2VwLTEw"
    "HhcNMjYxMjE0MTAyMDU4WhcNMjYxMjIwMTIyMDU4WjASMRAwDgYDVQQDDAdzc2NlcC0xMIIBIjANBgkqhkiG9w0B"
    "AQEFAAOCAQ8AMIIBCgKCAQEAjM4dI/RG16t8d4xoVY2goLE/XYIIvvwaKdpSIhxsyUtZuZF9gml2UY0G1+1Ubc6e"
    "01Hx5zsmxtqEeNeFoC1d2/2hrmgaAhf5kpIn0iiR4Tgq+DnmdotFOuu/mOtPB0ENv8N5XBUDKuLVMU6iFIq1XEtn"
    "o/MGJ4dRrjwFINy0UYUGtbdZ8Alky5e7lnTSXICYhicbdyygXOsOf8o+JQoZGKF6VhX9Gj179NmZyYrqLYPC4y/0"
    "wl7b76lhbeMcm2b3C3oOScjmdOVkGF0RsCI5a/vRQwNzFGeVZoVJxymYOK0LaEWAQbVDenTueg5/8PxwOrgPSlya"
    "tW5fodQt+eDqLwIDAQABMA0GCSqGSIb3DQEBCwUAA4IBAQBYv/NiuV/t3svuJMHCcFMnhOo3Apa9B3g7lUphqMcz"
    "MjpiBIGJNU58fz5bwoWLQlB1qNDlk42mKzIxzjdbEr6u+bD5CDSb+F56J5NOIn8oNNWapDrWBfrqmTHk3nLWP6lJ"
    "+UThBOqAtktbMRR64sb8KKvloTvM7zEw4gCLii8a408/mHAaNLb+Sl4iKoKTdcBv3P8NC3MmkQznzKKsysvqDMNr"
    "EVCzXEH1B23RpnSrmxPP0O6Y8BM+u0hAyR90r5ti/Nin30FhTP1TzVNHiaRNa8P+ya56Vq3OnTtL7crJhqGO5gl8"
    "qPlkyxjR2ll02k/hOubBJfjpGfKaTylnB/42MYICNTCCAjECAQEwNjASMRAwDgYDVQQDDAdzc2NlcC0xAiA0NkND"
    "MzgyQTM3NzM0OTIzMkMwOUJBNTIwREE0MzM2ADANBglghkgBZQMEAgEFAKCB0TASBgpghkgBhvhFAQkCMQQTAjE5"
    "MBgGCSqGSIb3DQEJAzELBgkqhkiG9w0BBwEwHAYJKoZIhvcNAQkFMQ8XDTI2MTIxNDEwMjA1OFowIAYKYIZIAYb4"
    "RQEJBTESBBDUMaGRGkXcVjZtOqppaN7qMC8GCSqGSIb3DQEJBDEiBCCZOZMjzB+ek3x1VtM9Wf2fOE4YcCLVUBmq"
    "wPWWw1kJBjAwBgpghkgBhvhFAQkHMSITIDQ2Q0MzODJBMzc3MzQ5MjMyQzA5QkE1MjBEQTQzMzZEMA0GCSqGSIb3"
    "DQEBAQUABIIBAEwBsccjkCZ9GkECWFCQfFeyLmdxeuz/NYt4iXKK7H6MdYYl6kPoH4nIXEKlQrC13/QUkrGXZSuD"
    "DijxdZJRps0WiEKcq3Djs+D73nLOncJJnV0OsnYXQ7WLpDf2NOnrzhcIHp0Y57jzbAoIMYL/OjW5LovrGfLR12wU"
    "4oXQU0+4EpykudE6IOcXeUeAtI+oDOlsQ2GGI5rArCHZrUoUMs+pZ0K3reEIXNJAI8Ekl8HkVA03cEk/2EISaL0l"
    "lwrJAK1qZbrOqzXwXLPMiWXscmxE5BAsCVbXNHblWqhe8SjbTZPkgP/i0BwRXCFHE6RiKIsfo3joWXiGChzv3la2"
    "XM0="
)
write("scep_message", "sscep_pkcsreq", SSCEP_PKCSREQ)


def der_nested(levels, inner=b""):
    out = inner
    for _ in range(levels):
        out = tlv(0x30, out)
    return out


SIGNED_DATA_OID = tlv(0x06, bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02]))
write("scep_message", "at_depth_limit", der_nested(32))
write("scep_message", "past_depth_limit", der_nested(33))
# 20 000 levels (about 80 KB, under libFuzzer's 1 MiB inference cap): bare, and where a
# requester can put it, as the content of a ContentInfo(SignedData).
write("scep_message", "depth_bomb", der_nested(20000))
write("scep_message", "signed_data_depth_bomb",
      tlv(0x30, SIGNED_DATA_OID + tlv(0xA0, der_nested(20000))))
# The lying axis: a length past the end, an indefinite length, a five-octet length, and one
# byte over MAX_MESSAGE_BYTES (64 KiB).
write("scep_message", "length_past_end", b"\x30\x84\x7f\xff\xff\xff\x02\x01\x00")
write("scep_message", "indefinite_length", b"\x30\x80\x02\x01\x00\x00\x00")
write("scep_message", "five_octet_length", b"\x30\x85\x00\x00\x00\x00\x03\x02\x01\x00")
write("scep_message", "one_over_max", b"\x04\x83\x01\x00\x00" + b"\x00" * (65536 - 4))

total = sum(len(files) for _, _, files in os.walk(CORPUS))
print("seeded %d corpus files across %d targets" %
      (total, len(os.listdir(CORPUS))))
