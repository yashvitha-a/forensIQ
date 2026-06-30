"""
ForensIQ-Lite | PCAP Network Forensics Module
Parses a .pcap file and extracts forensic indicators:
  - Packet summary & protocol breakdown
  - DNS queries (possible C2 beaconing)
  - HTTP requests & POST payloads
  - Top communicating IPs
  - Data volume per destination (exfiltration indicator)
"""

import os
import collections

OUTPUT_DIR = "output"
os.makedirs(OUTPUT_DIR, exist_ok=True)

# Known suspicious TLDs / keywords for flagging
SUSPICIOUS_KEYWORDS = [
    'darkc2', 'exfil', 'malware', 'beacon', 'c2', 'drop',
    'rat', 'trojan', 'payload', 'shell', '.ru', '.onion'
]

PRIVATE_RANGES = ['192.168.', '10.', '172.16.', '172.17.',
                  '172.18.', '172.19.', '172.20.', '172.21.',
                  '172.22.', '172.23.', '172.24.', '172.25.',
                  '172.26.', '172.27.', '172.28.', '172.29.',
                  '172.30.', '172.31.']


def is_external(ip):
    return not any(ip.startswith(r) for r in PRIVATE_RANGES)


def flag_domain(domain):
    domain_lower = domain.lower()
    return any(kw in domain_lower for kw in SUSPICIOUS_KEYWORDS)


def analyse_pcap(pcap_path):
    """Full forensic analysis of a PCAP file."""
    try:
        from scapy.all import rdpcap, IP, TCP, UDP, DNS, DNSQR, Raw
    except ImportError:
        return {"error": "Scapy not installed. Run: pip install scapy"}

    print(f"\n  → Analysing PCAP: {os.path.basename(pcap_path)}")

    try:
        packets = rdpcap(pcap_path)
    except Exception as e:
        return {"error": f"Could not read PCAP: {e}"}

    # ── Counters ──
    protocol_count = collections.Counter()
    ip_byte_out    = collections.defaultdict(int)   # bytes sent to each dst
    ip_packet_out  = collections.Counter()
    dns_queries    = []
    http_requests  = []
    suspicious_ips = set()
    alerts         = []

    for pkt in packets:
        if not pkt.haslayer(IP):
            continue

        src = pkt[IP].src
        dst = pkt[IP].dst
        size = len(pkt)

        # Protocol
        if pkt.haslayer(TCP):
            protocol_count['TCP'] += 1
        elif pkt.haslayer(UDP):
            protocol_count['UDP'] += 1
        else:
            protocol_count['Other'] += 1

        # Outbound bytes tracking
        if is_external(dst):
            ip_byte_out[dst] += size
            ip_packet_out[dst] += 1

        # ── DNS Analysis ──
        if pkt.haslayer(DNS) and pkt[DNS].qr == 0 and pkt.haslayer(DNSQR):
            domain = pkt[DNSQR].qname.decode('utf-8', errors='ignore').rstrip('.')
            entry = {
                "domain": domain,
                "src": src,
                "suspicious": flag_domain(domain)
            }
            dns_queries.append(entry)
            if entry["suspicious"]:
                suspicious_ips.add(dst)
                alerts.append(f"ALERT: Suspicious DNS query → {domain} (from {src})")

        # ── HTTP Analysis ──
        if pkt.haslayer(TCP) and pkt.haslayer(Raw):
            raw = pkt[Raw].load.decode('utf-8', errors='ignore')
            if raw.startswith(('GET ', 'POST ', 'PUT ', 'DELETE ')):
                lines = raw.split('\r\n')
                method_line = lines[0] if lines else ''
                host_line = next((l for l in lines if l.startswith('Host:')), '')
                body = raw.split('\r\n\r\n')[-1][:200] if '\r\n\r\n' in raw else ''

                entry = {
                    "method": method_line.split(' ')[0],
                    "request": method_line,
                    "host": host_line.replace('Host: ', ''),
                    "src": src,
                    "dst": dst,
                    "body_preview": body,
                    "suspicious": 'POST' in method_line and is_external(dst)
                }
                http_requests.append(entry)
                if entry["suspicious"]:
                    alerts.append(
                        f"ALERT: Outbound HTTP POST to {dst} "
                        f"(host: {entry['host']}) — possible data exfiltration"
                    )

    # ── Data Exfiltration Indicator ──
    HIGH_VOLUME_THRESHOLD = 5000  # bytes
    for dst_ip, total_bytes in ip_byte_out.items():
        if total_bytes > HIGH_VOLUME_THRESHOLD:
            alerts.append(
                f"ALERT: High outbound data volume to {dst_ip} "
                f"— {total_bytes} bytes across {ip_packet_out[dst_ip]} packets"
            )

    # ── Top External IPs ──
    top_ips = [
        {"ip": ip, "packets": ip_packet_out[ip], "bytes": ip_byte_out[ip],
         "suspicious": ip in suspicious_ips}
        for ip, _ in ip_packet_out.most_common(10)
    ]

    return {
        "tool": "PCAP Network Forensics",
        "file": os.path.basename(pcap_path),
        "total_packets": len(packets),
        "protocol_breakdown": dict(protocol_count),
        "dns_queries": dns_queries,
        "http_requests": http_requests,
        "top_external_ips": top_ips,
        "alerts": alerts,
        "verdict": "HIGH RISK" if len(alerts) >= 2 else ("SUSPICIOUS" if alerts else "CLEAN"),
        "risk_summary": f"{len(alerts)} forensic alert(s) detected across {len(packets)} packets."
    }
