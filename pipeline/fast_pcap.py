"""Fast pcap iterator: bypasses scapy's per-frame layer dissection.

scapy.PcapReader builds a fully-decoded Packet object for every frame
(radiotap → Dot11 → … → payload). On a busy WiFi capture that's the
single biggest CPU cost in the pipeline. We don't need any of those
layers — we just need timestamp, on-wire length, and the two MACs.

This module reads raw bytes via RawPcapReader / RawPcapNgReader and
parses radiotap + 802.11 MAC headers (or Ethernet) inline with struct.
On a 60 MB monitor-mode pcap the speedup is ~10–20×.

Public surface:
    iter_pcap_fast(path) -> Iterator[(ts: float, length: int, src: str, dst: str)]
"""

from __future__ import annotations
import struct
from typing import Callable, Iterator, Optional, Tuple

# Pcap link-layer types we know how to parse
DLT_EN10MB = 1
DLT_IEEE802_11 = 105
DLT_IEEE802_11_RADIO = 127  # radiotap + 802.11

PacketTuple = Tuple[float, int, str, str]


def _fmt_mac(b: bytes) -> str:
    return f"{b[0]:02x}:{b[1]:02x}:{b[2]:02x}:{b[3]:02x}:{b[4]:02x}:{b[5]:02x}"


def _parse_dot11(mac: bytes) -> Optional[Tuple[str, str]]:
    """Parse a buffer that starts at the 802.11 MAC header.
    Returns (src=addr2, dst=addr1) or None for frames we can't use.

    Address fields:
      addr1 = receiver,    bytes 4–9
      addr2 = transmitter, bytes 10–15

    We only emit Management (type 0) and Data (type 2) frames. Control
    frames (type 1: ACK/CTS/RTS/Block-Ack/PS-Poll) have varying address
    layouts; treating all of them as having addr2 at offset 10 yields
    garbage MACs and inflates the per-MAC tracking dict.
    """
    if len(mac) < 16:
        return None
    fc0 = mac[0]
    frame_type = (fc0 >> 2) & 0x3
    if frame_type != 0 and frame_type != 2:
        return None
    return _fmt_mac(mac[10:16]), _fmt_mac(mac[4:10])


def _parse_radiotap_dot11(buf: bytes) -> Optional[Tuple[str, str]]:
    if len(buf) < 8:
        return None
    rt_len = struct.unpack_from("<H", buf, 2)[0]
    if rt_len < 8 or rt_len > len(buf):
        return None
    return _parse_dot11(buf[rt_len:])


def _parse_ethernet(buf: bytes) -> Optional[Tuple[str, str]]:
    if len(buf) < 14:
        return None
    return _fmt_mac(buf[6:12]), _fmt_mac(buf[0:6])


_PARSERS: dict[int, Callable[[bytes], Optional[Tuple[str, str]]]] = {
    DLT_IEEE802_11_RADIO: _parse_radiotap_dot11,
    DLT_IEEE802_11: _parse_dot11,
    DLT_EN10MB: _parse_ethernet,
}


def _ts_from_meta(meta) -> float:
    """Float Unix timestamp from scapy's per-version metadata shape.

    Order matters: PacketMetadataNg subclasses tuple via NamedTuple, so
    we have to test field-name shapes BEFORE the positional-tuple shape,
    otherwise we'd read meta[0]=linktype as seconds.
    """
    tshigh = getattr(meta, "tshigh", None)
    tslow = getattr(meta, "tslow", None)
    if tshigh is not None and tslow is not None:
        units = (int(tshigh) << 32) | int(tslow)
        resol = int(getattr(meta, "tsresol", 1_000_000) or 1_000_000)
        return units / resol if resol else 0.0
    sec = getattr(meta, "sec", None)
    if sec is not None:
        return float(sec) + float(getattr(meta, "usec", 0) or 0) / 1e6
    if isinstance(meta, tuple) and len(meta) >= 2:
        return float(meta[0]) + float(meta[1]) / 1e6
    return 0.0


def iter_pcap_fast(path: str) -> Iterator[PacketTuple]:
    """Yield (ts, length, src, dst) for every usable frame in the pcap.

    Drops broadcast destinations and frames we can't extract MACs from.
    Falls back to per-packet linktype lookup so mixed pcapng captures
    (different interfaces, different DLTs) still work.
    """
    is_ng = path.lower().endswith(".pcapng")
    if is_ng:
        from scapy.utils import RawPcapNgReader as Reader
    else:
        from scapy.utils import RawPcapReader as Reader

    BCAST = "ff:ff:ff:ff:ff:ff"

    with Reader(path) as r:
        # PCAP exposes a single linktype on the reader; PCAP-NG carries it per-packet.
        reader_linktype = getattr(r, "linktype", None)
        default_parser = _PARSERS.get(reader_linktype, _parse_radiotap_dot11)

        for data, meta in r:
            ts = _ts_from_meta(meta)
            buf = bytes(data)
            lt = getattr(meta, "linktype", reader_linktype)
            parser = _PARSERS.get(lt, default_parser) if lt is not None else default_parser
            parsed = parser(buf)
            if parsed is None:
                continue
            src, dst = parsed
            if dst == BCAST:
                continue
            yield ts, len(buf), src, dst
