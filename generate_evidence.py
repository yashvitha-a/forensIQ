"""
ForensIQ-Lite | Evidence Generator
Creates 3 test images + 1 simulated PCAP for the forensic investigation demo.

Evidence Set:
  evidence_A.png  → LSB steganography (hidden secret message)
  evidence_B.jpg  → Tampered/spliced image (ELA anomalies)
  evidence_C.jpg  → Clean image (control sample)
  capture.pcap    → Simulated network traffic (suspicious activity)
"""

from PIL import Image
import numpy as np
import os

EVIDENCE_DIR = "evidence"
os.makedirs(EVIDENCE_DIR, exist_ok=True)


# ─────────────────────────────────────────────
# IMAGE 1: LSB Steganography
# ─────────────────────────────────────────────
def create_lsb_image(filename, secret):
    img = Image.new('RGB', (500, 400))
    pixels = np.array(img, dtype=np.uint8)
    # Add realistic texture
    pixels[:] = np.random.randint(60, 180, pixels.shape, dtype=np.uint8)

    # Embed secret message in LSB of R channel
    binary = ''.join(format(ord(c), '08b') for c in secret + '\x00')
    flat_r = pixels[:, :, 0].flatten().copy()
    for i, bit in enumerate(binary):
        flat_r[i] = (flat_r[i] & 0xFE) | int(bit)
    pixels[:, :, 0] = flat_r.reshape(pixels[:, :, 0].shape)

    path = os.path.join(EVIDENCE_DIR, filename)
    Image.fromarray(pixels).save(path, 'PNG')
    print(f"[+] evidence_A.png → LSB stego image created (hidden: '{secret}')")
    return path


# ─────────────────────────────────────────────
# IMAGE 2: Tampered / Spliced Image (ELA bait)
# ─────────────────────────────────────────────
def create_tampered_image(filename):
    base = np.random.randint(40, 140, (400, 500, 3), dtype=np.uint8)
    # Add gradient background
    for i in range(400):
        base[i, :, 0] = np.clip(base[i, :, 0] + i // 4, 0, 255)

    img = Image.fromarray(base)
    # Save once (simulate original)
    img.save("evidence/_temp.jpg", 'JPEG', quality=75)

    # Load back (now has JPEG compression artifacts)
    img = Image.open("evidence/_temp.jpg").convert('RGB')
    pixels = np.array(img)

    # Splice a clean, uncompressed block in the middle
    clean_block = np.zeros((100, 160, 3), dtype=np.uint8)
    clean_block[:, :, 0] = 210  # reddish block
    clean_block[:, :, 1] = 90
    clean_block[:, :, 2] = 60
    pixels[150:250, 170:330] = clean_block

    path = os.path.join(EVIDENCE_DIR, filename)
    Image.fromarray(pixels).save(path, 'JPEG', quality=95)
    os.remove("evidence/_temp.jpg")
    print(f"[+] evidence_B.jpg → Tampered (spliced) image created")
    return path


# ─────────────────────────────────────────────
# IMAGE 3: Clean Control Image
# ─────────────────────────────────────────────
def create_clean_image(filename):
    pixels = np.random.randint(80, 200, (400, 500, 3), dtype=np.uint8)
    # Smooth gradient
    for j in range(500):
        pixels[:, j, 2] = np.clip(pixels[:, j, 2] + j // 6, 0, 255)

    path = os.path.join(EVIDENCE_DIR, filename)
    Image.fromarray(pixels).save(path, 'JPEG', quality=85)
    print(f"[+] evidence_C.jpg → Clean control image created")
    return path


# ─────────────────────────────────────────────
# PCAP: Simulated Network Capture
# ─────────────────────────────────────────────
def create_test_pcap(filename):
    try:
        from scapy.all import (IP, TCP, UDP, DNS, DNSQR, Raw,
                                Ether, wrpcap)
        packets = []

        # --- Suspicious DNS queries (C2 beaconing simulation) ---
        c2_domains = [
            b'beacon.darkc2-srv.net.',
            b'exfil.data-drop99.com.',
            b'update.malware-host.ru.'
        ]
        for domain in c2_domains:
            pkt = (Ether() /
                   IP(src='192.168.1.105', dst='8.8.8.8') /
                   UDP(sport=54123, dport=53) /
                   DNS(rd=1, qd=DNSQR(qname=domain)))
            packets.append(pkt)

        # --- Suspicious HTTP POST (data exfiltration simulation) ---
        exfil_payload = (
            b'POST /upload HTTP/1.1\r\n'
            b'Host: exfil.data-drop99.com\r\n'
            b'Content-Type: application/octet-stream\r\n'
            b'Content-Length: 42\r\n\r\n'
            b'FILE:confidential_employee_records_2024.zip'
        )
        pkt = (Ether() /
               IP(src='192.168.1.105', dst='45.33.32.156') /
               TCP(sport=49812, dport=80, flags='PA') /
               Raw(load=exfil_payload))
        packets.append(pkt)

        # --- Large outbound data transfer ---
        large_payload = b'X' * 1400  # max packet simulation
        for _ in range(5):
            pkt = (Ether() /
                   IP(src='192.168.1.105', dst='45.33.32.156') /
                   TCP(sport=49812, dport=80, flags='PA') /
                   Raw(load=large_payload))
            packets.append(pkt)

        # --- Normal traffic (control) ---
        normal = (b'GET /index.html HTTP/1.1\r\n'
                  b'Host: www.example.com\r\n\r\n')
        pkt = (Ether() /
               IP(src='192.168.1.100', dst='93.184.216.34') /
               TCP(sport=55001, dport=80, flags='PA') /
               Raw(load=normal))
        packets.append(pkt)

        path = os.path.join(EVIDENCE_DIR, filename)
        wrpcap(path, packets)
        print(f"[+] capture.pcap    → Simulated network capture created ({len(packets)} packets)")
        return path

    except Exception as e:
        print(f"[-] PCAP generation failed: {e}")
        return None


# ─────────────────────────────────────────────
# RUN
# ─────────────────────────────────────────────
if __name__ == "__main__":
    print("\n╔══════════════════════════════════════╗")
    print("║   ForensIQ-Lite | Evidence Generator  ║")
    print("╚══════════════════════════════════════╝\n")

    create_lsb_image("evidence_A.png", "OPERATION_PHANTOM: server=192.168.1.200 port=4444")
    create_tampered_image("evidence_B.jpg")
    create_clean_image("evidence_C.jpg")
    create_test_pcap("capture.pcap")

    print("\n[✓] All evidence files created in /evidence/")
