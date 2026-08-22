from scapy.all import sniff, IP, TCP, UDP, ICMP

packet_count = 0
tcp_count = 0
udp_count = 0
icmp_count = 0
other_count = 0


def analyze_packet(packet):
    global packet_count
    global tcp_count, udp_count, icmp_count, other_count

    if IP not in packet:
        return

    packet_count += 1

    source_ip = packet[IP].src
    destination_ip = packet[IP].dst
    packet_length = len(packet)

    if TCP in packet:
        protocol = "TCP"
        source_port = packet[TCP].sport
        destination_port = packet[TCP].dport
        tcp_count += 1

    elif UDP in packet:
        protocol = "UDP"
        source_port = packet[UDP].sport
        destination_port = packet[UDP].dport
        udp_count += 1

    elif ICMP in packet:
        protocol = "ICMP"
        source_port = "-"
        destination_port = "-"
        icmp_count += 1

    else:
        protocol = "Other"
        source_port = "-"
        destination_port = "-"
        other_count += 1

    print("\n" + "=" * 55)
    print(f"Packet #{packet_count}")
    print("=" * 55)
    print(f"Source IP        : {source_ip}")
    print(f"Destination IP   : {destination_ip}")
    print(f"Protocol         : {protocol}")
    print(f"Source Port      : {source_port}")
    print(f"Destination Port : {destination_port}")
    print(f"Packet Length    : {packet_length} bytes")


print("=" * 55)
print("       CODEALPHA BASIC NETWORK SNIFFER")
print("=" * 55)
print("Capturing packets...")
print("Press CTRL+C to stop.")
print("=" * 55)

try:
    sniff(filter="ip", prn=analyze_packet, store=False)

except KeyboardInterrupt:
    print("\n\n" + "=" * 55)
    print("             CAPTURE SUMMARY")
    print("=" * 55)
    print(f"Total Packets : {packet_count}")
    print(f"TCP Packets   : {tcp_count}")
    print(f"UDP Packets   : {udp_count}")
    print(f"ICMP Packets  : {icmp_count}")
    print(f"Other Packets : {other_count}")
    print("=" * 55)
    print("Sniffer stopped successfully.")
