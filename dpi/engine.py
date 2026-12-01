"""
The engine itself: reads a pcap, hash-partitions each flow to one of N
worker processes, each worker classifies + applies blocking rules against
its own private flow table, and results stream back to the main process
for writing + reporting.

Architecture note:
Python's GIL means threads don't get real parallelism for this CPU-bound
parsing work, so the engine uses `multiprocessing`. The main process acts as
the dispatcher, hashing each five-tuple to a worker process's queue. Each
worker owns its own flow table, so no locking is needed: both directions of a
connection share one flow key, which always hashes to the same worker, so no
two workers ever touch the same flow.

Packets travel between processes in batches, because sending them one by one
costs more than inspecting them. With one worker, everything runs in the main
process and nothing is copied between processes.
"""
from __future__ import annotations

import multiprocessing as mp
import queue
from dataclasses import dataclass, field

from .extractors import extract_dns_query, extract_http_host, extract_sni, is_partial_tls_record
from .parser import PROTO_TCP, parse_packet
from .pcap import PcapFormatError, PcapReader, PcapWriter
from .rules import Rules
from .types import AppType, FiveTuple, FlowState, parse_ipv4, sni_to_app_type

_GENERIC_APPS = frozenset({AppType.UNKNOWN, AppType.DNS, AppType.TLS, AppType.QUIC, AppType.HTTP, AppType.HTTPS})

LINKTYPE_ETHERNET = 1
BATCH_SIZE = 256              # packets per message sent to a worker
RESULT_TIMEOUT = 0.5          # seconds to wait before checking that workers are alive
MAX_HELLO_BUFFER = 5 + 16384  # one full TLS record


@dataclass
class PacketJob:
    id: int
    tuple: FiveTuple
    payload: bytes
    length: int  # whole frame, for per-flow byte counts


@dataclass
class PacketResult:
    id: int
    app: AppType
    sni: str
    forwarded: bool


@dataclass
class WorkerDone:
    worker_id: int
    processed: int


@dataclass
class EngineStats:
    total_packets: int = 0
    total_bytes: int = 0
    tcp_packets: int = 0
    udp_packets: int = 0
    other_packets: int = 0  # ICMP, ARP, IPv6...: not inspected
    forwarded: int = 0
    dropped: int = 0
    warning: str = ""
    per_worker_processed: dict = field(default_factory=dict)
    app_counts: dict = field(default_factory=dict)
    detected_snis: dict = field(default_factory=dict)


def _extract_split_sni(payload: bytes, flow: FlowState):
    """Like extract_sni, but remembers an unfinished ClientHello and continues
    with the flow's next packet. Assumes packets arrive in order."""
    data = flow.hello_buffer + payload
    sni = extract_sni(data)
    if sni is None and len(data) < MAX_HELLO_BUFFER and is_partial_tls_record(data):
        flow.hello_buffer = data
    else:
        flow.hello_buffer = b""
    return sni


def _classify(job: PacketJob, flow: FlowState) -> None:
    """Try, in order: TLS SNI (port 443) -> HTTP Host (port 80) -> DNS
    query name -> port-based fallback."""
    payload = job.payload
    server_port = flow.tuple.dst_port
    from_client = job.tuple == flow.tuple

    if server_port == 443 and from_client and payload:
        if job.tuple.protocol == PROTO_TCP:
            sni = _extract_split_sni(payload, flow)
        else:
            sni = extract_sni(payload)
        if sni:
            flow.sni = sni
            flow.app_type = sni_to_app_type(sni)
            flow.classified = True
            return

    if server_port == 80 and from_client and len(payload) > 10:
        host = extract_http_host(payload)
        if host:
            flow.sni = host
            app = sni_to_app_type(host)
            # Unrecognised hosts come back as HTTPS, but this is plain HTTP.
            flow.app_type = AppType.HTTP if app == AppType.HTTPS else app
            flow.classified = True
            return

    if server_port == 53:
        flow.app_type = AppType.DNS
        query = extract_dns_query(payload) if from_client and payload else None
        if query:
            flow.sni = query
            flow.classified = True
        return

    # Port-based fallback -- not "classified" yet, might still get an SNI later
    if server_port == 443:
        flow.app_type = AppType.HTTPS
    elif server_port == 80:
        flow.app_type = AppType.HTTP


class FlowTable:
    """Classifies packets and applies the rules for the flows of one worker."""

    def __init__(self, rules: Rules):
        self.rules = rules
        self.flows: dict[FiveTuple, FlowState] = {}

    def handle(self, job: PacketJob) -> PacketResult:
        key = job.tuple.flow_key()
        flow = self.flows.get(key)
        if flow is None:
            flow = FlowState(tuple=job.tuple.oriented())
            self.flows[key] = flow
        flow.packets += 1
        flow.bytes += job.length

        if not flow.classified:
            _classify(job, flow)

        if not flow.blocked:
            reason = self.rules.is_blocked(flow.tuple.src_ip, flow.tuple.dst_ip, flow.tuple.dst_port,
                                           flow.app_type, flow.sni)
            flow.blocked = reason is not None

        return PacketResult(job.id, flow.app_type, flow.sni, not flow.blocked)


def _worker_main(worker_id: int, task_queue: mp.Queue, result_queue: mp.Queue, rules: Rules) -> None:
    table = FlowTable(rules)
    processed = 0

    while True:
        batch = task_queue.get()
        if batch is None:  # sentinel: no more work
            break
        processed += len(batch)
        result_queue.put([table.handle(job) for job in batch])

    result_queue.put(WorkerDone(worker_id=worker_id, processed=processed))


class _InlineRunner:
    """One worker: handle packets directly in the main process."""

    def __init__(self, rules: Rules):
        self.table = FlowTable(rules)
        self.results: list[PacketResult] = []

    def submit(self, job: PacketJob) -> None:
        self.results.append(self.table.handle(job))

    def finish(self, stats: EngineStats) -> list[PacketResult]:
        stats.per_worker_processed[0] = len(self.results)
        return self.results

    def close(self) -> None:
        pass


class _ProcessRunner:
    """Several workers: send each flow's packets to its own process."""

    def __init__(self, num_workers: int, rules: Rules):
        self.num_workers = num_workers
        self.task_queues = [mp.Queue() for _ in range(num_workers)]
        self.result_queue: mp.Queue = mp.Queue()
        self.batches: list[list[PacketJob]] = [[] for _ in range(num_workers)]
        self.workers = [
            mp.Process(target=_worker_main, args=(i, self.task_queues[i], self.result_queue, rules), daemon=True)
            for i in range(num_workers)
        ]
        for w in self.workers:
            w.start()

    def submit(self, job: PacketJob) -> None:
        idx = hash(job.tuple.flow_key()) % self.num_workers
        self.batches[idx].append(job)
        if len(self.batches[idx]) >= BATCH_SIZE:
            self._flush(idx)

    def _flush(self, idx: int) -> None:
        if self.batches[idx]:
            self.task_queues[idx].put(self.batches[idx])
            self.batches[idx] = []

    def finish(self, stats: EngineStats) -> list[PacketResult]:
        for idx, q in enumerate(self.task_queues):
            self._flush(idx)
            q.put(None)  # sentinel

        results: list[PacketResult] = []
        finished: set[int] = set()
        suspected: set[int] = set()
        while len(finished) < self.num_workers:
            try:
                msg = self.result_queue.get(timeout=RESULT_TIMEOUT)
            except queue.Empty:
                # Nothing arrived. A worker that exited without saying it was
                # done has crashed. Check twice, in case its last message was
                # still on the way.
                dead = {i for i, w in enumerate(self.workers) if i not in finished and not w.is_alive()}
                if dead & suspected:
                    raise RuntimeError(f"worker process(es) {sorted(dead)} stopped unexpectedly")
                suspected = dead
                continue
            if isinstance(msg, WorkerDone):
                stats.per_worker_processed[msg.worker_id] = msg.processed
                finished.add(msg.worker_id)
            else:
                results.extend(msg)

        for w in self.workers:
            w.join()
        return results

    def close(self) -> None:
        for w in self.workers:
            if w.is_alive():
                w.terminate()
            w.join()
        for q in self.task_queues:
            # Don't wait at exit for data that no worker will ever read.
            q.cancel_join_thread()
            q.close()


class DPIEngine:
    def __init__(self, num_workers: int = 4):
        self.num_workers = max(1, num_workers)
        self.rules = Rules()

    def block_ip(self, ip: str) -> None:
        self.rules.block_ip(ip)
        print(f"[Rules] Blocked IP: {ip}")

    def block_app(self, name: str) -> None:
        if self.rules.block_app(name):
            print(f"[Rules] Blocked app: {name}")
        else:
            print(f"[Rules] Unknown app: {name}")

    def block_domain(self, domain: str) -> None:
        self.rules.block_domain(domain)
        print(f"[Rules] Blocked domain: {domain}")

    def block_port(self, port: int) -> None:
        self.rules.block_port(port)
        print(f"[Rules] Blocked port: {port}")

    def process(self, input_path: str, output_path: str) -> EngineStats:
        stats = EngineStats()
        packets = []           # (ts_sec, ts_usec, data); the index is the packet id
        keep: list[bool] = []  # should packet i be written?

        with PcapReader(input_path) as reader:
            if reader.header.network != LINKTYPE_ETHERNET:
                raise PcapFormatError(
                    f"{input_path}: only Ethernet captures are supported (link type {reader.header.network})")

            if self.num_workers == 1:
                runner = _InlineRunner(self.rules)
            else:
                runner = _ProcessRunner(self.num_workers, self.rules)
            try:
                print(f"[Reader] Processing packets with {self.num_workers} worker(s)...")
                try:
                    for raw in reader:
                        self._dispatch(raw, len(packets), stats, keep, runner)
                        packets.append((raw.ts_sec, raw.ts_usec, raw.data))
                except PcapFormatError as e:
                    # Damaged or cut-off file: keep everything read so far.
                    stats.warning = f"stopped reading early: {e}"

                print(f"[Reader] Done reading {len(packets)} packets")
                results = runner.finish(stats)
            finally:
                runner.close()

        # Workers finish out of order; handle results in packet order so the
        # report is the same on every run.
        results.sort(key=lambda r: r.id)
        for result in results:
            keep[result.id] = result.forwarded
            self._count(result.app, result.sni, stats)

        with PcapWriter(output_path) as writer:
            for (ts_sec, ts_usec, data), forwarded in zip(packets, keep):
                if forwarded:
                    stats.forwarded += 1
                    writer.write_packet(ts_sec, ts_usec, data)
                else:
                    stats.dropped += 1

        return stats

    def _dispatch(self, raw, pkt_id: int, stats: EngineStats, keep: list, runner) -> None:
        stats.total_packets += 1
        stats.total_bytes += len(raw.data)
        parsed = parse_packet(raw.data)
        tup = parsed.tuple if parsed else None

        if tup is None:
            # Not TCP/UDP over IPv4 (ping, ARP, ...). There is nothing to
            # inspect, so only the IP rules apply.
            stats.other_packets += 1
            blocked = False
            if parsed and parsed.has_ip:
                ips = {parse_ipv4(parsed.src_ip), parse_ipv4(parsed.dest_ip)}
                blocked = bool(ips & self.rules.blocked_ips)
            keep.append(not blocked)
            self._count(AppType.UNKNOWN, "", stats)
            return

        if parsed.has_tcp:
            stats.tcp_packets += 1
        else:
            stats.udp_packets += 1
        keep.append(True)  # decided by the worker's result
        start = parsed.payload_offset
        runner.submit(PacketJob(pkt_id, tup, raw.data[start:start + parsed.payload_length], len(raw.data)))

    @staticmethod
    def _count(app: AppType, sni: str, stats: EngineStats) -> None:
        stats.app_counts[app] = stats.app_counts.get(app, 0) + 1
        if not sni:
            return
        existing = stats.detected_snis.get(sni)
        # A hostname can appear in more than one flow (e.g. a DNS lookup and a
        # TLS connection to the same domain). Don't let a generic
        # classification (DNS/HTTP/HTTPS/Unknown) replace a more specific one
        # (a recognized brand) that arrived first.
        if existing is None or existing in _GENERIC_APPS or app not in _GENERIC_APPS:
            stats.detected_snis[sni] = app
