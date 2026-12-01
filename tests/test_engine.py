"""End-to-end tests: build a small pcap, run the engine, check what survives."""
import os
import struct
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from dpi import engine as engine_module
from dpi.engine import DPIEngine
from dpi.pcap import PcapFormatError, PcapReader, PcapWriter
from dpi.types import AppType

CLIENT, SERVER = "10.0.0.5", "93.184.216.34"


def _ip_frame(src, dst, protocol, body, padding=b""):
    addr = lambda ip: bytes(int(x) for x in ip.split("."))
    eth = bytes(12) + b"\x08\x00"
    ip = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(body), 0, 0, 64, protocol, 0)
    return eth + ip + addr(src) + addr(dst) + body + padding


def tcp(src, sport, dst, dport, payload=b"", padding=b""):
    header = struct.pack(">HHIIBBHHH", sport, dport, 1, 0, 5 << 4, 0x18, 65535, 0, 0)
    return _ip_frame(src, dst, 6, header + payload, padding)


def ping(src=CLIENT, dst=SERVER):
    return _ip_frame(src, dst, 1, b"\x08\x00" + bytes(6))


def client_hello(host):
    name = host.encode()
    entry = b"\x00" + struct.pack(">H", len(name)) + name
    sni = struct.pack(">H", len(entry)) + entry
    ext = struct.pack(">HH", 0, len(sni)) + sni
    body = (b"\x03\x03" + bytes(32) + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00"
            + struct.pack(">H", len(ext)) + ext)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


def run(tmp_path, packets, workers=2, setup=None, cut_bytes=0):
    src, out = str(tmp_path / "in.pcap"), str(tmp_path / "out.pcap")
    with PcapWriter(src) as w:
        for i, p in enumerate(packets):
            w.write_packet(i, 0, p)
    if cut_bytes:
        os.truncate(src, os.path.getsize(src) - cut_bytes)
    eng = DPIEngine(num_workers=workers)
    if setup:
        setup(eng)
    stats = eng.process(src, out)
    with PcapReader(out) as r:
        return stats, [p.data for p in r]


@pytest.mark.parametrize("workers", [1, 2, 4])
def test_reply_packets_of_a_blocked_flow_are_dropped(tmp_path, workers):
    other = tcp(CLIENT, 50001, SERVER, 443, client_hello("example.com"))
    packets = []
    for port in range(51000, 51010):
        packets.append(tcp(CLIENT, port, SERVER, 443, client_hello("www.youtube.com")))
        packets.append(tcp(SERVER, 443, CLIENT, port, b"reply"))
    stats, out = run(tmp_path, packets + [other], workers, lambda e: e.block_app("YouTube"))
    assert out == [other]
    assert stats.dropped == 20


def test_output_keeps_input_order(tmp_path):
    packets = [tcp(CLIENT, 40000 + i, SERVER, 8080, b"%d" % i) for i in range(700)]
    stats, out = run(tmp_path, packets, 4)
    assert out == packets
    assert sum(stats.per_worker_processed.values()) == 700


def test_block_ip_covers_both_directions_and_ping(tmp_path):
    packets = [tcp(CLIENT, 50000, SERVER, 80), tcp(SERVER, 80, CLIENT, 50000), ping()]
    keep = ping("10.0.0.6")
    _, out = run(tmp_path, packets + [keep], setup=lambda e: e.block_ip(CLIENT))
    assert out == [keep]


def test_block_port_handles_a_capture_that_starts_with_a_reply(tmp_path):
    packets = [tcp(SERVER, 443, CLIENT, 50000), tcp(CLIENT, 50000, SERVER, 443)]
    _, out = run(tmp_path, packets, setup=lambda e: e.block_port(443))
    assert out == []


def test_split_client_hello_is_reassembled(tmp_path):
    hello = client_hello("www.youtube.com")
    for cut in (3, 40, len(hello) - 2):
        first = tcp(CLIENT, 50000, SERVER, 443, hello[:cut])
        # A padded ACK with no data must not disturb the reassembly.
        ack = tcp(CLIENT, 50000, SERVER, 443, b"", padding=bytes(6))
        second = tcp(CLIENT, 50000, SERVER, 443, hello[cut:])
        later = tcp(CLIENT, 50000, SERVER, 443, b"data")
        _, out = run(tmp_path, [first, ack, second, later], setup=lambda e: e.block_app("YouTube"))
        assert out == [first, ack]


def test_unknown_plain_http_site_is_labelled_http(tmp_path):
    pkt = tcp(CLIENT, 50000, SERVER, 80, b"GET / HTTP/1.1\r\nHost: mysite.test\r\n\r\n")
    stats, out = run(tmp_path, [pkt], setup=lambda e: e.block_app("HTTP"))
    assert stats.detected_snis == {"mysite.test": AppType.HTTP}
    assert out == []


def test_non_tcp_udp_packets_are_counted_and_forwarded(tmp_path):
    arp = bytes(12) + b"\x08\x06" + bytes(28)
    packets = [ping(), arp, b"tiny"]
    stats, out = run(tmp_path, packets)
    assert out == packets
    assert (stats.total_packets, stats.other_packets, stats.forwarded) == (3, 3, 3)


def test_cut_off_file_keeps_the_complete_packets(tmp_path):
    packets = [tcp(CLIENT, 50000 + i, SERVER, 8080, b"abcdef") for i in range(5)]
    stats, out = run(tmp_path, packets, cut_bytes=3)
    assert out == packets[:4]
    assert "truncated" in stats.warning


def test_non_ethernet_capture_is_rejected(tmp_path):
    src = str(tmp_path / "in.pcap")
    with PcapWriter(src, network=101):
        pass
    with pytest.raises(PcapFormatError):
        DPIEngine(2).process(src, str(tmp_path / "out.pcap"))


def _crash(*_args):
    os._exit(3)


def test_dead_worker_raises_instead_of_hanging(tmp_path, monkeypatch):
    monkeypatch.setattr(engine_module, "_worker_main", _crash)
    with pytest.raises(RuntimeError, match="worker"):
        run(tmp_path, [tcp(CLIENT, 50000, SERVER, 443)] * 2000)
