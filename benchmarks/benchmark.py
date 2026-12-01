"""Time the engine with different worker counts and check blocking is exact.

    python benchmarks/benchmark.py [packets]
"""
import contextlib
import io
import struct
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from dpi.engine import DPIEngine
from dpi.pcap import PcapWriter

HOSTS = ["www.youtube.com", "github.com", "www.netflix.com", "example.com", "discord.com"]
PACKETS_PER_FLOW = 10


def client_hello(host):
    name = host.encode()
    entry = b"\x00" + struct.pack(">H", len(name)) + name
    sni = struct.pack(">H", len(entry)) + entry
    ext = struct.pack(">HH", 0, len(sni)) + sni
    body = (b"\x03\x03" + bytes(32) + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00"
            + struct.pack(">H", len(ext)) + ext)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


def packet(flow, payload, reply):
    client = bytes([10, 0, flow >> 8 & 255, flow & 255])
    server = bytes([93, 184, 216, 34])
    sport, dport = 20000 + flow % 40000, 443
    if reply:
        client, server, sport, dport = server, client, dport, sport
    tcp = struct.pack(">HHIIBBHHH", sport, dport, 1, 0, 5 << 4, 0x18, 65535, 0, 0)
    ip = struct.pack(">BBHHHBBH", 0x45, 0, 40 + len(payload), 0, 0, 64, 6, 0)
    return bytes(12) + b"\x08\x00" + ip + client + server + tcp + payload


def main():
    total = int(sys.argv[1]) if len(sys.argv) > 1 else 100_000
    flows = total // PACKETS_PER_FLOW
    with tempfile.TemporaryDirectory() as d:
        src = f"{d}/in.pcap"
        with PcapWriter(src) as w:
            for i in range(PACKETS_PER_FLOW):
                for f in range(flows):
                    payload = client_hello(HOSTS[f % len(HOSTS)]) if i == 0 else bytes(600)
                    w.write_packet(i, f % 1_000_000, packet(f, payload, reply=i % 2 == 1))
        youtube = sum(1 for f in range(flows) if f % len(HOSTS) == 0) * PACKETS_PER_FLOW
        print(f"{flows * PACKETS_PER_FLOW:,} packets, {flows:,} flows, {youtube:,} YouTube packets")
        for workers in (1, 2, 4):
            engine = DPIEngine(workers)
            with contextlib.redirect_stdout(io.StringIO()):
                engine.block_app("YouTube")
                start = time.perf_counter()
                stats = engine.process(src, f"{d}/out.pcap")
                seconds = time.perf_counter() - start
            counts = stats.per_worker_processed.values()
            skew = max(counts) / (sum(counts) / len(counts)) - 1
            print(f"workers={workers}: {seconds:5.2f} s, dropped {stats.dropped:,}, "
                  f"busiest worker +{skew:.1%}")


if __name__ == "__main__":
    main()
