"""
ForensIQ-Lite | Image Forensics Module
Performs: ELA, EXIF Extraction, LSB Detection
"""

import os
import numpy as np
from PIL import Image, ImageChops, ImageEnhance

OUTPUT_DIR = "output"
os.makedirs(OUTPUT_DIR, exist_ok=True)


# ─────────────────────────────────────────────
# 1. ERROR LEVEL ANALYSIS (ELA)
# ─────────────────────────────────────────────
def run_ela(image_path, quality=90, save_output=True):
    """
    ELA detects image tampering by re-saving at a known quality
    and measuring pixel-level differences. Spliced regions show
    higher error levels (brighter areas in ELA output).
    """
    filename = os.path.basename(image_path)
    img = Image.open(image_path).convert('RGB')

    temp_path = os.path.join(OUTPUT_DIR, "_ela_temp.jpg")
    img.save(temp_path, 'JPEG', quality=quality)
    temp_img = Image.open(temp_path).convert('RGB')

    ela_img = ImageChops.difference(img, temp_img)

    # Scale brightness so differences are visible
    extrema = ela_img.getextrema()
    max_diff = max([ex[1] for ex in extrema]) or 1
    ela_img = ImageEnhance.Brightness(ela_img).enhance(255.0 / max_diff)

    os.remove(temp_path)

    # Compute average ELA level (higher = more anomalous)
    ela_array = np.array(ela_img)
    avg_ela = round(float(np.mean(ela_array)), 2)
    max_ela = int(np.max(ela_array))

    # Save ELA output image
    ela_output_path = None
    if save_output:
        ela_output_path = os.path.join(OUTPUT_DIR, f"ela_{filename.split('.')[0]}.png")
        ela_img.save(ela_output_path)

    verdict = "ANOMALY DETECTED" if avg_ela > 12 else "CLEAN"

    return {
        "tool": "Error Level Analysis (ELA)",
        "file": filename,
        "avg_ela_level": avg_ela,
        "max_ela_level": max_ela,
        "verdict": verdict,
        "ela_image_saved": ela_output_path,
        "interpretation": (
            "High ELA values in specific regions indicate the image may have been "
            "edited or content was spliced in from another source."
            if verdict == "ANOMALY DETECTED"
            else "ELA levels are uniform — no signs of splicing or tampering."
        )
    }


# ─────────────────────────────────────────────
# 2. EXIF METADATA EXTRACTION
# ─────────────────────────────────────────────
def extract_exif(image_path):
    """
    Extract EXIF metadata. Missing or inconsistent EXIF
    (e.g., no camera model, future timestamps) can indicate tampering.
    """
    filename = os.path.basename(image_path)
    img = Image.open(image_path)

    try:
        from PIL.ExifTags import TAGS
        raw_exif = img._getexif()
        if raw_exif:
            exif = {TAGS.get(k, str(k)): str(v) for k, v in raw_exif.items()}
            interesting = {k: v for k, v in exif.items() if k in [
                'Make', 'Model', 'DateTime', 'DateTimeOriginal',
                'Software', 'Artist', 'GPSInfo', 'Copyright',
                'ExifImageWidth', 'ExifImageHeight'
            ]}
        else:
            interesting = {}
    except Exception:
        interesting = {}

    has_exif = len(interesting) > 0
    flags = []
    if not has_exif:
        flags.append("No EXIF data — image may have been stripped or is synthetically generated")
    if 'Software' in interesting:
        flags.append(f"Edited with software: {interesting['Software']}")
    if 'DateTime' in interesting and 'DateTimeOriginal' in interesting:
        if interesting['DateTime'] != interesting['DateTimeOriginal']:
            flags.append("Timestamp mismatch — DateTimeOriginal ≠ DateTime (possible re-save)")

    return {
        "tool": "EXIF Metadata Extraction",
        "file": filename,
        "exif_present": has_exif,
        "fields_found": interesting,
        "forensic_flags": flags if flags else ["No suspicious metadata flags"],
        "verdict": "SUSPICIOUS" if flags and any("stripped" in f or "mismatch" in f for f in flags) else "REVIEW"
    }


# ─────────────────────────────────────────────
# 3. LSB STEGANOGRAPHY DETECTION
# ─────────────────────────────────────────────
def detect_lsb(image_path):
    """
    Analyse LSB (Least Significant Bit) patterns in R/G/B channels.
    Natural images have ~50% random LSBs. A suspiciously even 50%
    distribution or decodable ASCII text indicates hidden data.
    """
    filename = os.path.basename(image_path)
    img = Image.open(image_path).convert('RGB')
    pixels = np.array(img)

    lsb_r = pixels[:, :, 0] & 1
    lsb_g = pixels[:, :, 1] & 1
    lsb_b = pixels[:, :, 2] & 1

    r_ratio = round(float(np.mean(lsb_r)), 4)
    g_ratio = round(float(np.mean(lsb_g)), 4)
    b_ratio = round(float(np.mean(lsb_b)), 4)

    # Extract first ~200 chars from R-channel LSBs
    flat_bits = ''.join(map(str, lsb_r.flatten()[:1600]))
    chars = []
    for i in range(0, len(flat_bits) - 7, 8):
        byte = int(flat_bits[i:i + 8], 2)
        if byte == 0:
            break
        if 32 <= byte <= 126:
            chars.append(chr(byte))
        else:
            chars = []
            break
    extracted = ''.join(chars).strip()

    # Suspicion: R-channel ratio very close to 0.5 AND readable text found
    suspicious = abs(r_ratio - 0.5) < 0.03 and len(extracted) > 4

    return {
        "tool": "LSB Steganography Detection",
        "file": filename,
        "lsb_ratios": {"R": r_ratio, "G": g_ratio, "B": b_ratio},
        "hidden_text_found": bool(extracted),
        "extracted_text": extracted if extracted else "None",
        "verdict": "HIDDEN DATA DETECTED" if suspicious else "CLEAN",
        "interpretation": (
            f"LSB pattern in R-channel is suspiciously uniform (ratio={r_ratio}), "
            f"and decodable text was found: '{extracted}'"
            if suspicious
            else "LSB distribution appears natural — no steganography detected."
        )
    }


# ─────────────────────────────────────────────
# ANALYSE ALL IMAGES
# ─────────────────────────────────────────────
def analyse_image(image_path):
    print(f"\n  → Analysing: {os.path.basename(image_path)}")
    ela = run_ela(image_path)
    exif = extract_exif(image_path)
    lsb = detect_lsb(image_path)
    return {"path": image_path, "ela": ela, "exif": exif, "lsb": lsb}
