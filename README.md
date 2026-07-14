# Network Traffic Sniffer

A lightweight command-line packet sniffer built with [Scapy](https://scapy.net/), capable of live traffic capture on a specified network interface, protocol classification (TCP/UDP/ICMP), and basic payload preview.

## Features

- Live packet capture on a chosen network interface using Scapy's `sniff()`
- Optional BPF filter support (e.g. `tcp`, `port 80`, `host 192.168.1.1`)
- Per-packet display of source/destination IP and port
- Protocol classification and running counts (TCP, UDP, ICMP, Other)
- Payload preview: attempts UTF-8 decoding, falls back to hex if the payload isn't printable text
- Capture summary printed at the end of the session (total packets + per-protocol breakdown)
- Configurable packet count limit

## Requirements

- Python 3.8+
- [Scapy](https://scapy.net/)
- Root/administrator privileges (raw socket access is required for packet capture)

Install dependencies:

```bash
pip install -r requirements.txt
```

## Usage

Since raw packet capture requires elevated privileges, run with `sudo`:

```bash
sudo python3 net_traffic_capt.py --interface <interface_name>
```

### Examples

Capture the default 15 packets on `eth0`:
```bash
sudo python3 net_traffic_capt.py --interface eth0
```

Capture 50 packets, filtering for TCP traffic only:
```bash
sudo python3 net_traffic_capt.py --interface eth0 --count 50 --filter "tcp"
```

Capture traffic to/from a specific host:
```bash
sudo python3 net_traffic_capt.py --interface eth0 --filter "host 192.168.1.10"
```

### Arguments

| Flag          | Required | Default | Description                                              |
|---------------|----------|---------|-----------------------------------------------------------|
| `--interface` | Yes      | —       | Network interface to sniff on (e.g. `eth0`, `wlan0`)      |
| `--filter`    | No       | `""`    | BPF filter string, same syntax as tcpdump                 |
| `--count`     | No       | `15`    | Number of packets to capture before stopping               |

## Sample Output

```
-----------------------------------------------------
Source IP:  192.168.1.15
Destination IP:  142.250.190.14 

1:TCP:192.168.1.15:51322:142.250.190.14:443:None
-----------------------------------------------------
Source IP:  192.168.1.15
Destination IP:  8.8.8.8 

2:UDP:192.168.1.15:53211:8.8.8.8:53:b'\x12\x34\x01\x00...'

-------------------Summary------------------
Total Packets:  2
TCP : 1
UDP : 1
ICMP : 0
OTHER : 0
```

## How It Works

1. `main()` parses CLI arguments and confirms the script is running with root privileges (`os.geteuid() != 0` check), since raw sockets are required to sniff traffic.
2. `sniff()` is called with the chosen interface, filter, and packet count, invoking `packets_handler()` for every captured packet.
3. `packets_handler()` discards non-IP packets, extracts source/destination IPs, then identifies the transport-layer protocol (TCP, UDP, or ICMP) and increments the relevant counter in `protocols_stats`.
4. `extractpayload()` pulls the raw payload (if any), attempting a UTF-8 decode for a readable preview and falling back to a hex dump for binary/non-printable data. Output is truncated to 60 characters.
5. After the capture completes (or the packet count limit is reached), a summary of total packets and the per-protocol breakdown is printed.

## Limitations / Notes

- Currently only classifies TCP, UDP, and ICMP; all other IP protocols are grouped under `OTHER` without further inspection.
- Payload preview is truncated to 60 characters and is best-effort — encrypted or compressed traffic will typically fall back to hex.
- No output is written to disk (e.g. no `.pcap` export) — capture is console-only in this version.
- Requires root/administrator privileges to run.

## Disclaimer

This tool is intended for use on networks and systems you own or are explicitly authorized to monitor. Unauthorized packet capture on networks you do not control may violate local laws and organizational policy.

## Author

Built by Lucky Namenelubabari Noble as part of the CodeAlpha Internship cybersecurity task.
