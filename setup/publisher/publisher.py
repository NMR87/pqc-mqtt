"""B02: one prepared MQTT v5 connection and eleven serial QoS 1 exchanges."""
import argparse
from dataclasses import asdict
from functools import partial
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import socket
import ssl
import sys
import time
import uuid

import mqtt5

HERE = Path(__file__).resolve().parent
CLOCK = time.monotonic_ns
LIMIT = 10_000_000_000
PATHS = {"S2": ("broker", 18883), "S3": ("broker", 28883),
         "S4": ("proxyclient", 28883), "S5": ("proxyclient", 28883)}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def dump(path, data):
    temp = path.with_suffix(".partial")
    temp.write_text(json.dumps(data, indent=2) + "\n")
    temp.replace(path)


def anchor():
    before = CLOCK()
    wall = time.time_ns()
    return {"before_mono_ns": before, "unix_ns": wall, "after_mono_ns": CLOCK()}


def resolution():
    times = [CLOCK() for _ in range(10001)]
    deltas = [b-a for a, b in zip(times, times[1:])]
    positive = sorted(d for d in deltas if d > 0)
    p95 = positive[(95 * len(positive) - 1) // 100] if positive else None
    return {"clock": "time.monotonic_ns", "implementation": time.get_clock_info("monotonic").implementation,
            "nominal_ns": time.get_clock_info("monotonic").resolution * 1e9,
            "n_deltas": len(deltas), "nonpositive": len(deltas)-len(positive),
            "min_positive_ns": min(positive, default=None), "p95_positive_ns": p95,
            "target_ns": 25000, "p95_within_target": p95 is not None and p95 <= 25000 and min(deltas) >= 0}


def make_context(ca, messages, keylog=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.options |= ssl.OP_NO_TICKET
    ctx.load_verify_locations(cafile=str(ca))
    ctx.hostname_checks_common_name = False
    if keylog:
        ctx.keylog_filename = str(keylog)

    def observe(sock, direction, version, content_type, msg_type, data):
        if direction == "write" and int(content_type) == 22 and int(msg_type) == 1:
            messages.append((1, data[6:38]))  # ClientHello.random for trace correlation
        if direction == "read" and int(content_type) == 22 and int(msg_type) in (2, 4, 15):
            # ServerHello, NewSessionTicket, CertificateVerify. Copy no secrets.
            messages.append((int(msg_type), data if int(msg_type) == 2 else data[4:6]))

    ctx._msg_callback = observe
    return ctx


def handshake_fields(messages):
    fields = {"server_hello_group_id": None, "accepted_psk": None,
              "certificate_verify_scheme_id": None, "tickets_received": 0}
    for kind, data in messages:
        if kind == 1:
            fields["client_random"] = data.hex()
        elif kind == 2:
            # TLS 1.3 ServerHello, including legacy session ID. Final SH supersedes HRR.
            f = mqtt5.Fields(data[4:])
            f.take(34)
            f.take(f.number(1))
            f.take(3)
            ext = mqtt5.Fields(f.take(f.number(2)))
            fields.update(server_hello_group_id=None, accepted_psk=False)
            while ext.pos < len(ext.data):
                tag = ext.number(2)
                value = ext.take(ext.number(2))
                if tag == 51:
                    fields["server_hello_group_id"] = value[:2].hex()
                if tag == 41:
                    fields["accepted_psk"] = True
        elif kind == 15:
            fields["certificate_verify_scheme_id"] = data.hex()
        elif kind == 4:
            fields["tickets_received"] += 1
    return fields


class Transport:
    """One socket instance, one TLS handshake. No reconnect or retransmit path."""
    def __init__(self, raw, address, ctx, connect_packet, clock=CLOCK):
        self.raw = raw
        self.address = address
        self.ctx = ctx
        self.connect_packet = connect_packet
        self.clock = clock
        self.tls = None
        self.tls_verified = False
        self.flow = {}
        self.step = "prepared"

    def operation(self, index, frame):
        if index == 0:
            self.raw.settimeout(10)
            self.step = "tcp_connect"
            return partial(self.raw.connect, self.address)
        self.tls.settimeout(10)
        self.step = "publish_write"
        return partial(self.tls.sendall, frame)

    def remaining(self, deadline):
        ns = deadline - self.clock()
        if ns <= 0:
            raise TimeoutError("absolute_deadline")
        return ns / 1e9

    def handshake(self, deadline):
        self.step = "tcp_connected"
        self.flow = {"local": self.raw.getsockname(), "peer": self.raw.getpeername(),
                     "fd": self.raw.fileno(), "pid": os.getpid()}
        self.tls = self.ctx.wrap_socket(self.raw, server_hostname="broker",
                                        do_handshake_on_connect=False)
        self.step = "tls_handshake"
        self.tls.settimeout(self.remaining(deadline))
        self.tls.do_handshake()
        self.tls_verified = True
        self.step = "mqtt_connect_write"
        self.tls.settimeout(self.remaining(deadline))
        self.tls.sendall(self.connect_packet)

    def receive(self, deadline):
        stream = self.tls
        pending = bytearray()

        def take(n):
            while len(pending) < n:
                stream.settimeout(self.remaining(deadline))
                block = stream.recv(65536)
                if not block:
                    raise EOFError("peer_closed")
                pending.extend(block)
            data = bytes(pending[:n])
            del pending[:n]
            return data

        ack = mqtt5.read_ack(take)
        return stream, ack, bool(pending)

    def close(self, clean):
        if self.tls is not None:
            try:
                if clean:
                    self.tls.settimeout(1)
                    self.tls.sendall(b"\xe0\x00")
            finally:
                self.tls.close()
        self.raw.close()


def validate(ack, index):
    if index == 0:
        if ack.header != 0x20 or ack.reason != 0 or ack.session_flags != 0:
            return "invalid_connack"
    elif ack.header != 0x40 or ack.packet_id != index:
        return "wrong_puback"
    elif ack.reason not in (0x00, 0x10):
        return "puback_reason"
    return None


def measure(link, frames, ids, clock=CLOCK):
    """Journal in memory between exchanges. Serialize after the sequence."""
    stream = None
    failed = False
    rows = []
    previous_end = None
    for i, frame in enumerate(frames):
        row = dict(ids, message=i, event="setup" if i == 0 else "publish",
                   expected_packet_id=i or None, start_ns=None, end_ns=None,
                   status="not_reached", ack=None, elapsed_ns=None, error=None)
        rows.append(row)
        if failed:
            continue
        start = None
        try:
            if i and link.tls is not stream:
                raise ConnectionError("connection_changed")
            op = link.operation(i, frame)
            start = clock()
            op()  # Directly bound TCP connect / TLS write. No journal I/O in the hook.
            deadline = start + LIMIT
            if i == 0:
                link.handshake(deadline)
                stream = link.tls
            link.step = "wait_puback" if i else "wait_connack"
            observed, ack, extra = link.receive(deadline)
            end = clock()  # Fully decoded acknowledgement, prior to serialization.
            link.step = "ack_decoded"
            row.update(start_ns=start, end_ns=end, ack=ack,
                       ack_connection=ids["connection"] if observed is stream else "foreign_stream")
            if observed is not stream or link.tls is not stream:
                raise ConnectionError("connection_changed")
            if end <= start or (previous_end is not None and start < previous_end):
                raise ArithmeticError("timestamp_error")
            if end >= deadline:
                raise TimeoutError("absolute_deadline")
            invalid = validate(ack, i)
            if invalid:
                raise mqtt5.ProtocolError(invalid)
            row.update(status="confirmed", elapsed_ns=end-start)
            previous_end = end
            if extra or (not i and (ack.max_qos < 1 or
                                    (ack.max_packet and ack.max_packet < len(frames[1])))):
                # CONNACK/PUBACK itself is valid. Following exchange cannot start.
                row["stop_after"] = "unexpected_extra_data" if extra else "broker_limits"
                failed = True
        except (OSError, ValueError, EOFError, ArithmeticError, KeyboardInterrupt) as exc:
            if row["start_ns"] is None and start is not None:
                row["start_ns"] = start
            if row["end_ns"] is None:
                row["end_ns"] = clock()
            if isinstance(exc, TimeoutError) or (start is not None and row["end_ns"]-start >= LIMIT):
                error = "timeout"
            elif start is not None and (row["end_ns"] <= start or
                                         (previous_end is not None and start < previous_end)):
                error = "timestamp_error"
            else:
                error = str(exc) or type(exc).__name__
            row.update(status="failed", error=error, exception=type(exc).__name__,
                       detail=str(exc), errno=getattr(exc, "errno", None),
                       verify_code=getattr(exc, "verify_code", None), tls_reason=getattr(exc, "reason", None),
                       tls_library=getattr(exc, "library", None), last_step=link.step)
            failed = True
    for row in rows:
        if row["ack"] is not None:
            row["ack"] = asdict(row["ack"])
    return rows


def summarize(rows):
    times = [r["elapsed_ns"] for r in rows]
    def ms(ns):
        return None if ns is None else ns / 1_000_000
    identity = {k: rows[0][k] for k in ("schema", "data_kind", "run", "phase", "mode", "block", "path", "call", "connection")}
    return {**identity, "path_started": int(rows[0]["start_ns"] is not None),
            "path_failed": int(any(r["status"] != "confirmed" or "stop_after" in r for r in rows)),
            "setup_ms": ms(times[0]), "first_ms": ms(times[1]),
            "following_ms": list(map(ms, times[2:])),
            "following_mean_ms": sum(times[2:]) / 10_000_000 if None not in times[2:] else None,
            "status_counts": {s: sum(r["status"] == s for r in rows)
                              for s in ("confirmed", "failed", "not_reached")},
            "value_status": "mqtt_confirmed_before_profile_review",
            "profile_review": "pending", "primary_eligible": None}


def actual(link, ca, messages):
    observed = {"flow": link.flow, "expected_peer": "broker", "ca_file_sha256": digest(ca.read_bytes()),
                **handshake_fields(messages)}
    if link.tls_verified:
        stream = link.tls
        observed.update(version=stream.version(), suite=stream.cipher()[0],
                        name_and_chain_verified=True, session_reused=stream.session_reused,
                        presented_der_sha256=[digest(c) for c in stream.get_unverified_chain()],
                        verified_der_sha256=[digest(c) for c in stream.get_verified_chain()],
                        presented_pem=[ssl.DER_cert_to_PEM_cert(c) for c in stream.get_unverified_chain()])
    return observed


def main(*, data_kind="lab"):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--path", required=True, choices=PATHS)
    parser.add_argument("--run", required=True)
    parser.add_argument("--block", required=True)
    parser.add_argument("--phase", choices=("rehearsal", "pilot", "main"), default="rehearsal")
    parser.add_argument("--call", choices=(1, 2), type=int, default=1)
    parser.add_argument("--mode", required=True, choices=("diagnostic", "timing"))
    parser.add_argument("--target", help="Override TCP destination hostname; TLS identity stays broker")
    parser.add_argument("--port", type=int, help="Override TCP destination port (1 through 65535)")
    parser.add_argument("--ca-dir", type=Path, default=Path("/broker-shared"))
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    if not all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}", x) for x in (args.run, args.block)):
        parser.error("invalid run/block identifier")
    if args.port is not None and not 1 <= args.port <= 65535:
        parser.error("--port must be in the range 1 through 65535")
    if args.mode == "timing" and args.call != 1:
        parser.error("one timing cell per path and block")
    if args.phase != "rehearsal" and (data_kind != "lab" or args.mode != "timing"):
        parser.error("pilot and main require a laboratory timing call")
    pq = args.path == "S3"
    cfg = str(HERE / ("hybrid.cnf" if pq else "classic.cnf"))
    if os.environ.get("OPENSSL_CONF") != cfg:
        os.execve(sys.executable, [sys.executable, __file__, *sys.argv[1:]], dict(os.environ, OPENSSL_CONF=cfg))
    if sys.version_info < (3, 13):
        parser.error("Python 3.13+ required for presented/verified certificate chains")
    ca = args.ca_dir / ("ca-pqc.crt" if pq else "ca.crt")
    host, port = PATHS[args.path]
    if args.port is not None:
        port = args.port
    address = socket.getaddrinfo(args.target or host, port, socket.AF_INET, socket.SOCK_STREAM)[0][4]
    payload = (HERE / "payload.bin").read_bytes()
    cid = uuid.uuid4().hex
    frames = mqtt5.requests("b02-" + cid[:18], "b02/telemetry", "bench01",
                           os.environ["B02_PASSWORD"].encode(), payload)
    out = args.output / args.run / args.block / args.path / f"call-{args.call}"
    out.mkdir(parents=True, exist_ok=False)
    messages = []
    ctx = make_context(ca, messages, out/"inner.keys" if args.mode == "diagnostic" else None)
    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    link = Transport(raw, address, ctx, frames[0])
    ids = dict(schema="B02-v1", data_kind=data_kind, phase=args.phase if data_kind == "lab" else "offline_test",
               mode=args.mode,
               run=args.run, block=args.block, path=args.path, connection=cid, call=args.call, layer_evidence="manifest.json#observed")
    manifest = json.loads((HERE/"manifest.template.json").read_text())
    manifest.update(ids)
    manifest["required_layers"] = manifest["paths"][args.path]
    manifest.update(clock=resolution(), publisher_host=platform.node(), pid=os.getpid(),
                    python=sys.version, openssl=ssl.OPENSSL_VERSION, publisher_profile_sha256=digest(Path(cfg).read_bytes()),
                    payload_sha256=digest(payload), client_id="b02-"+cid[:18],
                    prepared_address=address, anchor_before=anchor(), state="armed",
                    release_sha256=digest((HERE/"SHA256SUMS").read_bytes()))
    dump(out/"manifest.json", manifest)
    rows = measure(link, frames, ids)
    # Persist raw outcomes before optional evidence collection or orderly disconnect.
    (out/"events.jsonl").write_text("".join(json.dumps(r)+"\n" for r in rows))
    summary = summarize(rows)
    dump(out/"summary.json", summary)
    try:
        manifest["observed"][manifest["required_layers"][0]]["publisher"] = actual(link, ca, messages)
    except (OSError, ValueError) as err:
        manifest["evidence_error"] = str(err)
    finally:
        try:
            link.close(not summary["path_failed"])
        except OSError as err:
            manifest["close_error"] = str(err)
        manifest.update(anchor_after=anchor(), state="incomplete_evidence" if "evidence_error" in manifest else "finished")
        dump(out/"manifest.json", manifest)
    return int(summary["path_failed"] or "evidence_error" in manifest)


if __name__ == "__main__":
    raise SystemExit(main())
