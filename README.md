# Post-quantum MQTT with stunnel and nginx

We measured how long it takes to publish an MQTT message when the client connects directly to a broker or sends it through two TLS proxies. The proxies let a conventional MQTT client use a hybrid TLS connection between sites.

**[Set up the four hosts and run a measurement](setup/)** · **[Browse the measurements](data/)** · **[Read the analysis code](analysis/)**

## Reproduce the results

From the repository root, run this command with Python 3.11 or later. It uses the standard library and works offline.

```sh
python3 analysis/reproduce.py
```

| Experiment | What we measured | Where to look |
|---|---|---|
| [Six paths](data/sweep/) | One publisher process per message, from launch to exit. We measured 41,400 calls after warm-up. | Table 3 in `output/sweep/table3_d04.csv`, paired differences in `path_contrasts.csv` |
| [Full handshakes](data/paired/) | Connection setup and 11 consecutive QoS 1 messages per connection, on a LAN and under controlled transit conditions. | Tables A.6 and A.7 in `output/paired/table_A6.txt` and `table_A7.txt` |
| [Large payloads](data/bulk/) | The effect of changing the publisher-side proxy while keeping the broker-side proxy fixed. | The command prints both mean differences against the nginx pair. |

For a quick check, look at S5 versus S2 in `output/sweep/core_contrasts.csv`. With a 1-byte payload and QoS 1, the nginx pair added **2.66 ms** per call on average (95% CI 1.67–3.64 ms, 10 paired blocks). The full-handshake experiment measures setup and acknowledgements separately.

## Paper and reuse

Nino Ricchizzi, Leonhard Widmer, Christian Schwinne and Jan Pelzl. *Non-Invasive Integration of Post-Quantum Cryptography into MQTT: Design and Performance Evaluation of TLS-Proxy Solutions.*

Please cite the version you used. The [MIT License](LICENSE) covers code and configurations. [CC BY 4.0](LICENSES/CC-BY-4.0.txt) covers measurement data, test inputs and documentation. Credit the authors, link to [this repository](https://github.com/NMR87/pqc-mqtt) and the [data license](https://creativecommons.org/licenses/by/4.0/), and indicate changes. [REUSE.toml](REUSE.toml) lists the files covered by each license.
