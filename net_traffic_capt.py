from scapy.all import sniff, IP, TCP, ICMP, UDP, Raw
protocols_stats = {"TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0}
MAX_PACKETS = 15      # how many packets to capture (passed to sniff's count=)
packet_count = 0       # running tally, starts at 0

def packets_handler(packet):
	global packet_count
	
	if IP not in packet:
		return
		
	else:
		packet_count += 1
		print("\n-----------------------------------------------------")
		src_ip = packet[IP].src
		dst_ip = packet[IP].dst
		
		print("Source IP: ", src_ip)
		print("Destination IP: ", dst_ip,"\n")

	if TCP in packet:
		protocol = "TCP"
		src_port = packet[TCP].sport
		dst_port = packet[TCP].dport
		flags    = packet[TCP].flags
		protocols_stats["TCP"] += 1

	elif UDP in packet:
		protocol = "UDP"
		src_port = packet[UDP].sport
		dst_port = packet[UDP].dport
		protocols_stats["UDP"] += 1

	elif ICMP in packet:
		protocol = "ICMP"
		src_port = None
		dst_port = None
		protocols_stats["ICMP"] += 1

	else:
		protocol = "OTHER"
		src_port = None
		dst_port = None
		protocols_stats["OTHER"] += 1

	extractpayload(packet, protocol, src_ip, src_port, dst_ip, dst_port)

def extractpayload(packet, protocol, src_ip, src_port, dst_ip, dst_port):
    if packet.haslayer(Raw):
        payload = packet[Raw].load
        try:
            payload_preview = payload.decode("utf-8")[:60]
        except UnicodeDecodeError:
            payload_preview = payload.hex()[:60]
    else:
        payload_preview = None

    print(f"{packet_count}:{protocol}:{src_ip}:{src_port}:{dst_ip}:{dst_port}:{payload_preview}")


import argparse
import os

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--interface", required=True)
    parser.add_argument("--filter", default="")
    parser.add_argument("--count", type=int, default=MAX_PACKETS)
    args = parser.parse_args()

    if os.geteuid() != 0:
        print("Run with elevated privileges - use sudo")
        return

    sniff(
        iface=args.interface,
        filter=args.filter,
        prn=packets_handler,
        count=args.count
    )
if __name__ == "__main__":
    main()
    print("-------------------Summary------------------")
    print("Total Packets: ", packet_count)
    for protocol, count in protocols_stats.items():
        print(protocol, ":", count)




