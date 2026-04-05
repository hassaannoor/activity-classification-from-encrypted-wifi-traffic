"""MAC → vendor lookup.

Resolution order (offline-friendly):
  1. artifacts/manuf.txt   (Wireshark-format manuf file, user-provided)
  2. system Wireshark manuf paths (/usr/share/wireshark/manuf, etc.)
  3. small embedded fallback dict for common vendors

Locally-administered (random) and multicast MACs are detected from the
first octet's bits and labeled directly without DB lookup.

To grab the full Wireshark database (~2 MB) into the cache:

    python -m pipeline.oui --download
"""

from __future__ import annotations
import argparse
import threading
from pathlib import Path

ARTIFACTS_MANUF = Path(__file__).resolve().parent.parent / "artifacts" / "manuf.txt"
MANUF_URL = "https://www.wireshark.org/download/automated/data/manuf"

SYSTEM_MANUF_PATHS = [
    "/usr/share/wireshark/manuf",
    "/usr/local/share/wireshark/manuf",
    "/opt/homebrew/share/wireshark/manuf",
    "/Applications/Wireshark.app/Contents/Resources/share/wireshark/manuf",
]

# Small embedded fallback. Keys are upper-case OUI prefixes "XX:YY:ZZ".
# Hand-curated to cover common WiFi APs and consumer devices most likely
# to show up in monitor-mode captures. Run --download for full coverage.
_EMBEDDED: dict[str, str] = {
    # TP-Link
    "14:CC:20": "TP-Link", "34:1E:6B": "TP-Link", "50:C7:BF": "TP-Link",
    "60:E3:27": "TP-Link", "B0:48:7A": "TP-Link", "C0:25:E9": "TP-Link",
    "C4:6E:1F": "TP-Link", "D8:0D:17": "TP-Link", "E8:DE:27": "TP-Link",
    "F4:F2:6D": "TP-Link", "30:B5:C2": "TP-Link", "AC:84:C6": "TP-Link",
    # Netgear
    "00:0F:B5": "Netgear", "00:1B:2F": "Netgear", "00:24:B2": "Netgear",
    "04:A1:51": "Netgear", "28:C6:8E": "Netgear", "9C:3D:CF": "Netgear",
    "A0:21:B7": "Netgear", "C0:3F:0E": "Netgear", "B0:7F:B9": "Netgear",
    # Linksys / Cisco
    "00:00:0C": "Cisco", "00:01:42": "Cisco", "00:0F:23": "Cisco",
    "64:F6:9D": "Cisco", "00:13:10": "Linksys", "00:14:BF": "Linksys",
    # Ubiquiti
    "00:15:6D": "Ubiquiti", "04:18:D6": "Ubiquiti", "24:5A:4C": "Ubiquiti",
    "44:D9:E7": "Ubiquiti", "68:72:51": "Ubiquiti", "78:8A:20": "Ubiquiti",
    "80:2A:A8": "Ubiquiti", "84:C9:B2": "Ubiquiti", "DC:9F:DB": "Ubiquiti",
    "E0:63:DA": "Ubiquiti", "F0:9F:C2": "Ubiquiti", "FC:EC:DA": "Ubiquiti",
    # Asus
    "00:0E:A6": "Asus", "00:11:D8": "Asus", "00:17:31": "Asus",
    "00:1F:C6": "Asus", "10:7B:44": "Asus", "10:BF:48": "Asus",
    "AC:9E:17": "Asus", "B0:6E:BF": "Asus", "F8:32:E4": "Asus",
    # D-Link
    "00:13:46": "D-Link", "00:15:E9": "D-Link", "00:17:9A": "D-Link",
    "00:1B:11": "D-Link", "00:24:01": "D-Link", "C8:BE:19": "D-Link",
    # Apple (small slice; hundreds total)
    "00:03:93": "Apple", "00:0A:27": "Apple", "00:0A:95": "Apple",
    "00:14:51": "Apple", "00:16:CB": "Apple", "00:17:F2": "Apple",
    "00:19:E3": "Apple", "00:1B:63": "Apple", "00:1E:52": "Apple",
    "00:21:E9": "Apple", "00:23:12": "Apple", "00:23:DF": "Apple",
    "00:25:00": "Apple", "00:26:08": "Apple", "00:26:4A": "Apple",
    "00:26:B0": "Apple", "00:50:E4": "Apple", "28:CF:E9": "Apple",
    "3C:15:C2": "Apple", "60:F8:1D": "Apple", "78:31:C1": "Apple",
    "88:1F:A1": "Apple", "8C:85:90": "Apple", "A4:5E:60": "Apple",
    "BC:52:B7": "Apple", "BC:67:1C": "Apple", "DC:2B:2A": "Apple",
    "F0:18:98": "Apple", "F4:0F:24": "Apple",
    # Samsung
    "00:07:AB": "Samsung", "00:0D:E5": "Samsung", "00:12:FB": "Samsung",
    "00:1A:8A": "Samsung", "00:1B:98": "Samsung", "78:1F:DB": "Samsung",
    "8C:77:12": "Samsung", "B4:79:A7": "Samsung", "E8:50:8B": "Samsung",
    # Google / Pixel / Nest
    "04:31:8B": "Google", "1C:F2:9A": "Google", "3C:5A:B4": "Google",
    "54:60:09": "Google", "6C:AD:F8": "Google", "70:3A:CB": "Google",
    "94:EB:CD": "Google", "A4:77:33": "Google", "F4:F5:D8": "Google",
    "F8:8F:CA": "Google",
    # Amazon
    "0C:47:C9": "Amazon", "10:AE:60": "Amazon", "44:65:0D": "Amazon",
    "68:54:FD": "Amazon", "F0:27:2D": "Amazon", "FC:65:DE": "Amazon",
    # Microsoft / Surface / Xbox
    "00:50:F2": "Microsoft", "28:18:78": "Microsoft", "60:45:BD": "Microsoft",
    "98:5F:D3": "Microsoft", "C8:3F:26": "Microsoft",
    # Intel (NICs)
    "00:0E:35": "Intel", "00:13:02": "Intel", "00:1F:3C": "Intel",
    "8C:70:5A": "Intel", "B4:B6:76": "Intel", "E0:9D:31": "Intel",
    # Broadcom
    "00:05:B5": "Broadcom", "00:10:18": "Broadcom",
    # Realtek
    "00:E0:4C": "Realtek", "52:54:00": "Realtek/QEMU",
    # Xiaomi
    "28:6C:07": "Xiaomi", "4C:49:E3": "Xiaomi", "64:CC:2E": "Xiaomi",
    "78:11:DC": "Xiaomi", "8C:53:C3": "Xiaomi", "F8:A4:5F": "Xiaomi",
    # Huawei
    "00:18:82": "Huawei", "00:25:9E": "Huawei", "28:6E:D4": "Huawei",
    "70:54:F5": "Huawei", "B4:CD:27": "Huawei",
    # Sonos / Roku / Belkin / Wyze
    "00:0E:58": "Sonos", "00:25:8B": "Sonos", "B8:E9:37": "Sonos",
    "B0:A7:37": "Roku", "CC:6D:A0": "Roku", "D8:31:34": "Roku",
    "00:11:50": "Belkin", "EC:1A:59": "Belkin",
    # MikroTik
    "00:0C:42": "MikroTik", "4C:5E:0C": "MikroTik", "6C:3B:6B": "MikroTik",
}


_db: dict[str, str] | None = None
_db_source: str = ""
_lock = threading.Lock()


def _parse_manuf(text: str) -> dict[str, str]:
    """Index /24 OUIs to short vendor names. Wireshark's manuf format
    has columns separated by tabs but pads with whitespace, so each
    field needs to be stripped before use."""
    db: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = [c.strip() for c in line.split("\t") if c.strip()]
        if len(parts) < 2:
            continue
        prefix = parts[0].split("/")[0].upper().replace("-", ":")
        octets = prefix.split(":")
        if len(octets) < 3:
            continue
        oui = ":".join(o.strip() for o in octets[:3])
        # Prefer the long-name column (parts[2]) when present; fall back to short
        short = parts[2] if len(parts) >= 3 else parts[1]
        db.setdefault(oui, short)
    return db


def _candidate_paths() -> list[Path]:
    paths = [ARTIFACTS_MANUF] + [Path(p) for p in SYSTEM_MANUF_PATHS]
    return [p for p in paths if p.exists() and p.stat().st_size > 1024]


def _load() -> dict[str, str]:
    global _db, _db_source
    with _lock:
        if _db is not None:
            return _db
        for path in _candidate_paths():
            try:
                _db = _parse_manuf(path.read_text(errors="ignore"))
                _db_source = str(path)
                print(f"[oui] loaded {len(_db)} entries from {path}")
                return _db
            except OSError as e:
                print(f"[oui] failed to read {path}: {e}")
        _db = dict(_EMBEDDED)
        _db_source = "embedded"
        print(f"[oui] using embedded fallback ({len(_db)} entries). "
              f"Run `python -m pipeline.oui --download` for full coverage.")
        return _db


def lookup(mac: str | None) -> str:
    if not mac:
        return ""
    mac = mac.upper().replace("-", ":")
    octets = mac.split(":")
    if not octets:
        return "Unknown"
    try:
        first = int(octets[0], 16)
    except ValueError:
        return "Unknown"
    if first & 0x01:
        return "Multicast"
    if first & 0x02:
        return "Random"
    if len(octets) < 3:
        return "Unknown"
    return _load().get(":".join(octets[:3]), "Unknown")


def db_source() -> str:
    _load()
    return _db_source


def _download(dest: Path) -> None:
    import urllib.request
    dest.parent.mkdir(parents=True, exist_ok=True)
    print(f"[oui] downloading {MANUF_URL} → {dest}")
    urllib.request.urlretrieve(MANUF_URL, dest)
    print(f"[oui] saved {dest.stat().st_size:,} bytes")


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--download", action="store_true",
                   help=f"Fetch the Wireshark manuf file → {ARTIFACTS_MANUF}")
    g.add_argument("--from-file", type=Path,
                   help="Copy a local manuf file into the cache location")
    g.add_argument("--test", help="Look up a MAC and print the vendor")
    args = p.parse_args()

    if args.download:
        _download(ARTIFACTS_MANUF)
    elif args.from_file:
        ARTIFACTS_MANUF.parent.mkdir(parents=True, exist_ok=True)
        ARTIFACTS_MANUF.write_text(args.from_file.read_text(errors="ignore"))
        print(f"[oui] copied {args.from_file} → {ARTIFACTS_MANUF}")
    elif args.test:
        print(f"{args.test} → {lookup(args.test)}  (db: {db_source()})")


if __name__ == "__main__":
    main()
