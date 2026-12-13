# Run a measurement

We used four Debian 13 VMs with two vCPUs and 2 GB RAM each. The publisher and broker sit on opposite sides of a pair of proxies. Direct paths bypass both proxies.

```text
publisher ────── client proxy ────── server proxy ────── broker
vm-003           vm-004              vm-005              vm-006
192.0.2.103      192.0.2.104         192.0.2.105         192.0.2.106
```

Use an isolated test network. Replace the example addresses in the files, including the nginx access rule. Resolve `proxyclient`, `proxyserver` and `broker` to the last three hosts. We used Mosquitto 2.0.21, OpenSSL 3.5.5, stunnel 5.74 and nginx 1.26.3 with the stream module.

## Broker and proxies

1. Start Mosquitto with [broker.conf](broker.conf). Provide the local password file and certificate paths shown there. The classical listener uses X25519 with an RSA-4096 chain. The hybrid listener uses X25519MLKEM768 with an ML-DSA-65 chain. Both use TLS 1.3 and TLS_AES_256_GCM_SHA384.
2. Use a certificate for `broker` on each broker listener and one for `proxyserver` on the hybrid proxy link. On the publisher, place the two broker trust anchors in `certs/ca.crt` and `certs/ca-pqc.crt` relative to the repository root. Keep local credentials and keys outside Git.
3. Start the broker-side proxy first, then the matching client-side proxy. The templates below share port 28883 on different hosts. Run one pair at a time.

| Path | Publisher destination | Client proxy | Server proxy | Broker port |
|---|---|---|---|---|
| S2 | broker:18883 | — | — | 18883 |
| S3 | broker:28883 | — | — | 28883 |
| S4 | proxyclient:28883 | [stunnel](stunnel-client.conf) | [stunnel](stunnel-server.conf) | 18883 |
| S5 | proxyclient:28883 | [nginx](nginx-client.conf) | [nginx](nginx-server.conf) | 18883 |

## Time setup and individual acknowledgements

Use Python 3.13 or later. Create the MQTT user `bench01` with permission to publish to `b02/telemetry` and supply its password locally through `B02_PASSWORD`. From the repository root, try one direct connection first.

```sh
python3 setup/publisher/publisher.py --path S2 --run trial-01 --block B01 \
  --mode timing --ca-dir certs --output output/runs
```

Open `output/runs/trial-01/B01/S2/call-1/summary.json`. Each call times the first TCP connection attempt through CONNACK, then eleven 1 KiB QoS 1 publishes through PUBACK. Change `--path` for the other paths. Use a fresh run ID when repeating a call.

For the full-handshake series we restarted the services between runs and disabled tickets. Build the [OpenSSL adapter](tls_observer.c) on Linux with the OpenSSL development headers and load it for the broker and proxy processes only.

```sh
cc -shared -fPIC -O2 setup/tls_observer.c -o tls_observer.so -lssl -lcrypto -ldl
```

Set `LD_PRELOAD` to the absolute path of that library and `B02_POLICY=full` in each test service's environment. Check the negotiated parameters on both legs. [runs.csv](../data/paired/runs.csv) gives the path order and [tls_evidence.csv](../data/paired/tls_evidence.csv) gives the observed handshakes.

For the transit experiment, use S2, S3 and S5. The Linux [network profile script](net.py) assumes dedicated VMs named as above with interface `ens3` and iproute2. Adapt its address map to your lab. With administrative rights on each test VM, run `python3 setup/net.py 3 R10 49700` using the local host number (3–6). R10 used 10 Mbit/s with 49,700 µs delay per direction. R1 and LOSS used 1 Mbit/s with 49,000 µs. LOSS added 1% random loss per direction. Calibrate against the 100 ms round-trip target in your environment. Run `python3 setup/net.py 3 remove` with the corresponding host number to restore each interface.

## Time a complete publisher call

For the six-path sweep we ran a fresh `mosquitto_pub` process per message, with GNU `timeout`. Configure the local Mosquitto client account for topic `b03/preflight`. This example times a single 1 KiB call on S2.

```sh
python3 setup/measure.py S2 setup/publisher/payload.bin --qos 1
```

The JSON line reports wall time in nanoseconds, user and system CPU time in seconds, and the exit code. Exclude nonzero exits and verify delivery at the broker. [calls.csv](../data/sweep/calls.csv) contains these measurements and the separately observed [interface counts](../data/sweep/interface_counts.csv).

For this sweep use separate plaintext, classical and hybrid broker instances. Set the packet limit to 268435455 bytes for the largest payload. Use the following ports in your copies of the templates. Leave the full-handshake adapter off and allow outer session reuse. For S4 and S5 the broker certificate must also cover the hostname used to reach the client proxy with `mosquitto_pub`.

| Path | Publisher connects to | Proxy link | Broker port |
|---|---|---|---|
| S1 | broker:8884 | — | 8884 (plaintext) |
| S2, S3 | As above | — | 18883, 28883 |
| S4 | proxyclient:1883 | stunnel to proxyserver:1883 | 18883 |
| S5 | proxyclient:8883 | nginx to proxyserver:9883 | 18883 |
| S6 | proxyclient:9883 | nginx to proxyserver:28883 | 8884 (plaintext) |

For S4 set `sessionResume = yes` on both ends. For S5 and S6 enable nginx upstream session reuse and server tickets. The [schedule](../data/sweep/schedule_observed.csv) lists the payload size, QoS and path order. Each combination has five warm-up calls and ten blocks of ten measured calls per path. The [bulk comparison](../data/bulk/calls.csv) uses 268,435,200 bytes at QoS 1 for its crossover. Each of four windows pairs five test calls with five nginx reference calls.
