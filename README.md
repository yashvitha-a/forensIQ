# ForensIQ — Digital Forensics Investigation Platform

> **A Project on Cyber Crime & Cyber Forensics**  
> *100% client-side · No installation · No data leaves your browser*

---

## 📋 Table of Contents

- [Overview](#-overview)
- [Live Demo](#-live-demo)
- [Features](#-features)
- [Project Structure](#-project-structure)
- [Modules](#-modules)
  - [Module 01 — Image Forensics](#module-01--image-forensics)
  - [Module 02 — PCAP Network Analysis](#module-02--pcap-network-analysis)
  - [Module 03 — Forensic Report](#module-03--forensic-report)
- [Python Utilities](#-python-utilities)
- [Tech Stack](#-tech-stack)
- [Getting Started](#-getting-started)
- [Generating Test Evidence](#-generating-test-evidence)
- [Authors](#-authors)

---

## 🔍 Overview

**ForensIQ** is a self-contained, browser-based digital forensics workstation designed for investigating cyber crimes. It is delivered as a **single HTML file** (~2,500 lines) that runs entirely in the browser — no server, no installation, and **zero data transmitted externally**.

All analysis is performed using native Web APIs, making ForensIQ portable, private, and instantly deployable anywhere.

---

## 🚀 Live Demo

To run ForensIQ, simply open the HTML file in any modern browser:

```
Double-click → forensiq_platform (2).html
```

Or serve it locally:

```bash
# Python
python -m http.server 8000

# Then open http://localhost:8000
```

---

## ✨ Features

| Feature | Status |
|---|---|
| 🖼️ Image tampering detection via Error Level Analysis (ELA) | ✅ Implemented |
| 🔐 Steganography detection via LSB entropy analysis | ✅ Implemented |
| 📷 Real binary EXIF parsing (100+ tags) | ✅ Implemented |
| 📦 Upload & parse real `.pcap` / `.pcapng` files | ✅ Implemented |
| 🌐 Protocol classification from packet headers | ✅ Implemented |
| 🚨 IDS-style alert generation from traffic patterns | ✅ Implemented |
| 🔗 Cross-correlation of image and PCAP findings | ✅ Implemented |
| 📄 Structured forensic report export (TXT + HTML) | ✅ Implemented |

---

## 📁 Project Structure

```
cc&cf_project/
│
├── forensiq_platform (2).html   # Main platform — open this in your browser
│
├── ForensIQ_TDR.md              # Technical Design Reference document
├── ForensIQ_TDR.md.pdf          # PDF version of the TDR
│
├── generate_evidence.py         # Python script to create test evidence files
├── image_forensics.py           # Python image forensics module (ELA, EXIF, LSB)
├── pcap_analyzer.py             # Python PCAP network forensics module
│
└── README.md                    # This file
```

---

## 🧩 Modules

### Module 01 — Image Forensics

Analyse images for signs of digital tampering and hidden data.

#### 🔴 Error Level Analysis (ELA)
Re-saves the image at a known JPEG quality and measures pixel-level differences. Spliced or edited regions appear as bright anomalies in the ELA output because they have different compression histories than the rest of the image.

#### 🟢 LSB Steganography Detection
Analyses the Least Significant Bits of each colour channel (R/G/B). Natural images have approximately 50% random LSBs. A suspiciously uniform 50% distribution, especially with decodable ASCII text, indicates hidden data embedded via LSB steganography.

#### 🔵 EXIF Metadata Parsing
Extracts and parses raw binary EXIF data (100+ tags) directly from uploaded files using the `DataView` API. Forensic flags are raised for:
- Missing EXIF (image may have been stripped or generated)
- Software editing tags (e.g., Photoshop, GIMP)
- Timestamp mismatches (`DateTime` ≠ `DateTimeOriginal`)

#### Other Features
- **Hex Signature Viewer** — inspect the raw file signature bytes
- **Anomaly Detection** — automated list of forensic findings with severity ratings (Critical / High / Medium / Low)

---

### Module 02 — PCAP Network Analysis

Upload and analyse real `.pcap` or `.pcapng` network capture files.

- **Capture Statistics** — total packets, unique IPs, protocols, timespan
- **Protocol Distribution** — visual bar chart of TCP / UDP / Other traffic
- **IDS/IPS Alert Stream** — automated intrusion detection alerts for:
  - Suspicious DNS queries (C2 beaconing indicators)
  - Outbound HTTP POST requests (data exfiltration indicators)
  - High-volume outbound transfers
  - Port scanning patterns
- **Packet Timeline** — canvas-rendered timeline of network activity
- **Network Connection Map** — visual canvas map of IP connections
- **IOC Table** — Indicators of Compromise with type, value, and verdict
- **Attack Chain Reconstruction** — step-by-step narrative of the detected attack sequence

---

### Module 03 — Forensic Report

Automatically cross-correlates findings from both Image Forensics and PCAP Analysis modules to generate a structured investigative report.

- **Summary Cards** — Critical / High severity counts and total IOC count
- **Exportable Report** — download as `.txt` or styled `.html`
- **Cross-Module Correlation** — links image tampering events with suspicious network activity

---

## 🐍 Python Utilities

Three supporting Python scripts are included for generating test evidence and performing standalone analysis.

### `generate_evidence.py`
Creates a complete set of test forensic evidence files:

| File Generated | Type | Description |
|---|---|---|
| `evidence/evidence_A.png` | LSB Stego Image | Contains hidden message in R-channel LSBs |
| `evidence/evidence_B.jpg` | Tampered Image | Spliced block inserted after JPEG compression |
| `evidence/evidence_C.jpg` | Clean Image | Control sample with no tampering |
| `evidence/capture.pcap` | Network Capture | Simulated C2 beaconing + data exfiltration traffic |

**Requirements:** `Pillow`, `numpy`, `scapy`

```bash
pip install pillow numpy scapy
python generate_evidence.py
```

---

### `image_forensics.py`
Standalone image forensics module with three analysis functions:

```python
from image_forensics import analyse_image

results = analyse_image("path/to/image.jpg")
# Returns: { "ela": {...}, "exif": {...}, "lsb": {...} }
```

**Functions:**
- `run_ela(image_path)` — Error Level Analysis
- `extract_exif(image_path)` — EXIF metadata extraction
- `detect_lsb(image_path)` — LSB steganography detection
- `analyse_image(image_path)` — Runs all three and returns combined results

**Requirements:** `Pillow`, `numpy`

---

### `pcap_analyzer.py`
Standalone PCAP network forensics module:

```python
from pcap_analyzer import analyse_pcap

results = analyse_pcap("path/to/capture.pcap")
# Returns: { "alerts": [...], "dns_queries": [...], "verdict": "HIGH RISK" }
```

**Features:**
- Protocol breakdown (TCP / UDP / Other)
- DNS query extraction & suspicious domain flagging
- HTTP request analysis (method, host, body preview)
- Outbound data volume tracking (exfiltration indicator)
- Automated alert generation

**Requirements:** `scapy`

---

## 🛠️ Tech Stack

### Browser Platform (Zero Dependencies)

| Layer | Technology |
|---|---|
| UI Structure | HTML5, CSS3 (Grid, Flexbox, CSS Variables, animations) |
| Fonts | Google Fonts: Orbitron, Share Tech Mono, Rajdhani |
| Image Analysis | HTML5 Canvas API (`getImageData`, `putImageData`) |
| File Ingestion | FileReader API (`readAsDataURL`, `readAsArrayBuffer`) |
| Binary Decoding | `DataView`, `Uint8Array`, `Uint8ClampedArray` |
| File Downloads | `Blob` API, `URL.createObjectURL()` |

### Python Utilities

| Library | Purpose |
|---|---|
| `Pillow` | Image open, save, ELA difference, EXIF extraction |
| `numpy` | Pixel array manipulation for ELA and LSB analysis |
| `scapy` | PCAP file parsing and packet generation |

---

## 🚀 Getting Started

### Option 1 — Browser Only (Recommended)
No installation needed. Just open the HTML file:

```
forensiq_platform (2).html  →  Open in Chrome / Firefox / Edge
```

### Option 2 — With Python Utilities

1. **Clone the repository:**
   ```bash
   git clone https://github.com/YOUR_USERNAME/forensiq-platform.git
   cd forensiq-platform
   ```

2. **Install Python dependencies:**
   ```bash
   pip install pillow numpy scapy
   ```

3. **Generate test evidence:**
   ```bash
   python generate_evidence.py
   ```

4. **Run standalone analysis (optional):**
   ```bash
   python image_forensics.py
   python pcap_analyzer.py
   ```

5. **Open the browser platform** and upload the generated files from `evidence/`

---

## 🧪 Generating Test Evidence

Run `generate_evidence.py` to create a ready-made investigation scenario:

```bash
python generate_evidence.py
```

```
╔══════════════════════════════════════╗
║   ForensIQ-Lite | Evidence Generator  ║
╚══════════════════════════════════════╝

[+] evidence_A.png → LSB stego image created (hidden: 'OPERATION_PHANTOM: server=192.168.1.200 port=4444')
[+] evidence_B.jpg → Tampered (spliced) image created
[+] evidence_C.jpg → Clean control image created
[+] capture.pcap   → Simulated network capture created (9 packets)

[✓] All evidence files created in /evidence/
```

Then upload these files into the browser platform to see all forensic features in action.

---

## 📤 Upload to GitHub

1. **Create a new repository** at [github.com/new](https://github.com/new)
   - Repository name: `forensiq-platform` (or your choice)
   - Set to **Public** or **Private**
   - ✅ Add a README is NOT needed (we already have one)

2. **Initialize and push from your project folder:**
   ```bash
   cd "c:\Users\adich\Desktop\projects_new\cc&cf\cc&cf_project"
   git init
   git add .
   git commit -m "Initial commit: ForensIQ Digital Forensics Platform"
   git branch -M main
   git remote add origin https://github.com/YOUR_USERNAME/forensiq-platform.git
   git push -u origin main
   ```

3. **Enable GitHub Pages** (to host the HTML platform online):
   - Go to **Settings → Pages**
   - Source: `main` branch, `/ (root)` folder
   - Your platform will be live at `https://YOUR_USERNAME.github.io/forensiq-platform/`

> **Note:** GitHub Pages will serve the HTML file as a live website — anyone with the link can use ForensIQ directly from their browser.

---

## 👩‍💻 Authors

**Yashwitha & Sneha**  
*A Project on Cyber Crime & Cyber Forensics*

---

## 📄 License

This project is submitted as an academic project for educational purposes.

---

<div align="center">
  <sub>Built with ❤️ for Cyber Crime & Cyber Forensics · ForensIQ v2.4.1</sub>
</div>
