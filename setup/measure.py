"""Time one complete mosquitto_pub invocation in the six-path experiment (Linux)."""

import argparse
import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import time

PORTS = {"S1": 8884, "S2": 18883, "S3": 28883, "S4": 1883, "S5": 8883, "S6": 9883}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", choices=PORTS)
    parser.add_argument("payload", type=Path)
    parser.add_argument("--qos", type=int, choices=(0, 1, 2), default=1)
    parser.add_argument("--host", help="TCP destination and, for TLS, certificate name")
    parser.add_argument("--ca-dir", type=Path, default=Path("certs"))
    args = parser.parse_args()
    host = args.host or ("broker" if args.path in ("S1", "S2", "S3") else "proxyclient")
    size = args.payload.stat().st_size
    if not 1 <= size <= 268435200:
        parser.error("Use a payload of 1 to 268435200 bytes.")

    command = ["timeout", "120", "mosquitto_pub", "-V", "mqttv5", "-h", host,
               "-p", str(PORTS[args.path]), "-t", "b03/preflight", "-k", "60",
               "-q", str(args.qos), "-f", str(args.payload)]
    env = os.environ.copy()
    if args.path not in ("S1", "S6"):
        hybrid = args.path == "S3"
        ca = args.ca_dir / ("ca-pqc.crt" if hybrid else "ca.crt")
        profile = "hybrid.cnf" if hybrid else "classic.cnf"
        env["OPENSSL_CONF"] = str(Path(__file__).resolve().parent / "publisher" / profile)
        command.extend(["--cafile", str(ca), "--tls-version", "tlsv1.3"])

    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    start = time.monotonic_ns()
    result = subprocess.run(command, env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    elapsed = time.monotonic_ns() - start
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    # mosquitto_pub 2.0.21 can exit successfully after a negative PUBACK.
    status = result.returncode
    if result.stderr:
        sys.stderr.buffer.write(result.stderr)
        if b"Publish " in result.stderr and b" failed:" in result.stderr:
            status = status or 1
    print(json.dumps(dict(path=args.path, size=size, qos=args.qos, real_ns=elapsed,
                          user_s=after.ru_utime - before.ru_utime,
                          sys_s=after.ru_stime - before.ru_stime, exit=status)))
    return status


if __name__ == "__main__":
    raise SystemExit(main())
