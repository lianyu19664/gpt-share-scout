"""Generate deterministic C2SP static CT fixture tiles and X.509 certificates."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import struct

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.x509.oid import NameOID, ObjectIdentifier

ROOT = Path(__file__).with_name("ct_tiles")
DATA = ROOT / "tile" / "data"
for path in (ROOT, DATA):
    path.mkdir(parents=True, exist_ok=True)
for path in (DATA / "000", DATA / "001.p" / "4", ROOT / "log_list.json", ROOT / "checkpoint"):
    if path.is_file():
        path.unlink()

# Fixed Ed25519 key makes certificate signatures deterministic.
key = ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33)))
public = key.public_key()
valid_from = datetime(2026, 1, 1, tzinfo=timezone.utc)
valid_to = datetime(2030, 1, 1, tzinfo=timezone.utc)
expired_from = datetime(2019, 1, 1, tzinfo=timezone.utc)
expired_to = datetime(2020, 1, 1, tzinfo=timezone.utc)


def make_cert(name: str, sans: list[str] | None = None, *, expired=False, poison=False, serial=1) -> bytes:
    sans = sans or [name]
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(public)
        .serial_number(serial)
        .not_valid_before(expired_from if expired else valid_from)
        .not_valid_after(expired_to if expired else valid_to)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(v) for v in sans]), critical=False)
    )
    if poison:
        builder = builder.add_extension(
            x509.UnrecognizedExtension(ObjectIdentifier("1.3.6.1.4.1.11129.2.4.3"), b"\x05\x00"),
            critical=False,
        )
    return builder.sign(key, algorithm=None).public_bytes(serialization.Encoding.DER)


issuer_key_hash = hashlib.sha256(
    public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
).digest()
timestamp_ms = int(datetime(2026, 11, 18, tzinfo=timezone.utc).timestamp() * 1000)


def tile_leaf(cert_der: bytes, *, precert: bool = False, timestamp: int = timestamp_ms) -> bytes:
    """Encode one exact C2SP static-ct-api TileLeaf entry."""
    cert = x509.load_der_x509_certificate(cert_der)
    output = bytearray(struct.pack(">QH", timestamp, 1 if precert else 0))
    if precert:
        output.extend(issuer_key_hash)
        tbs = cert.tbs_certificate_bytes
        output.extend(len(tbs).to_bytes(3, "big"))
        output.extend(tbs)
    else:
        output.extend(len(cert_der).to_bytes(3, "big"))
        output.extend(cert_der)
    # CTExtensions and chain-fingerprint list are empty in this fixture.
    output.extend((0).to_bytes(2, "big"))
    if precert:
        output.extend(len(cert_der).to_bytes(3, "big"))
        output.extend(cert_der)
    output.extend((0).to_bytes(2, "big"))
    return bytes(output)


entries: list[bytes] = []
# The first records exercise the pruning pipeline. Precertificate records use
# the exact entry type and poison extension from the static CT wire format.
entries.extend([
    tile_leaf(make_cert("active-target.com", ["active-target.com", "www.active-target.com"], serial=1)),
    tile_leaf(make_cert("expired.example.com", ["expired.example.com"], expired=True, serial=2)),
    tile_leaf(make_cert("precert.example.com", ["precert.example.com"], poison=True, serial=3), precert=True),
    tile_leaf(make_cert("poison.example.com", ["poison.example.com"], poison=True, serial=4), precert=True),
    tile_leaf(make_cert("*.wildcard.example.com", ["*.wildcard.example.com"], serial=5)),
    tile_leaf(make_cert("cloud.amazonaws.com", ["cloud.amazonaws.com"], serial=6)),
    tile_leaf(make_cert("foo.sedoparking.com", ["foo.sedoparking.com"], serial=7)),
    tile_leaf(make_cert("foo.dan.com", ["foo.dan.com"], serial=8)),
    tile_leaf(make_cert("foo.bodis.com", ["foo.bodis.com"], serial=9)),
    tile_leaf(make_cert("xn--bcher-kva.example", ["xn--bcher-kva.example"], serial=10)),
    tile_leaf(make_cert("dead-apex.com", ["dead-apex.com"], serial=11)),
    tile_leaf(make_cert("private-ip.com", ["private-ip.com"], serial=12)),
    tile_leaf(make_cert("cgnat-ip.com", ["cgnat-ip.com"], serial=13)),
])
for i in range(1, 26):
    entries.append(tile_leaf(make_cert(f"tenant{i}.saas-platform.io", [f"tenant{i}.saas-platform.io"], serial=100 + i)))
# Fill the full tile to exactly 256 entries with valid ordinary names.
while len(entries) < 256:
    i = len(entries) + 1
    entries.append(tile_leaf(make_cert(f"filler{i}.example.com", [f"filler{i}.example.com"], serial=1000 + i)))
# Put four more SaaS records into a partial tail tile.
partial = [
    tile_leaf(make_cert(f"tenant{i}.saas-platform.io", [f"tenant{i}.saas-platform.io"], serial=200 + i))
    for i in range(26, 30)
]


def write_tile(path: Path, values: list[bytes]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as file:
        for value in values:
            file.write(value)


write_tile(DATA / "000", entries)
write_tile(DATA / "001.p" / "4", partial)
(ROOT / "checkpoint").write_text("260\n" + "00" * 32 + "\n", encoding="ascii")

# Chrome CT v3 schema. tiled_logs is a sibling of logs directly under each operator.
operators = []
for name, slug in (("Google", "google"), ("Let's Encrypt", "le"), ("Geomys", "geomys")):
    operators.append({
        "name": name,
        "tiled_logs": [{
            "description": f"Fixture {name} log",
            "log_id": f"{slug}-fixture",
            "url": f"https://fixture.invalid/{slug}/",
            "monitoring_url": f"http://127.0.0.1:0/{slug}/",
            "state": {"usable": {"timestamp": "2026-01-01T00:00:00Z"}},
            "temporal_interval": {"start": "2026-01-01T00:00:00Z", "end": "2027-01-01T00:00:00Z"},
            "tile_index": 256,
        }],
        "logs": [],
    })
(ROOT / "log_list.json").write_text(json.dumps({"operators": operators}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(f"wrote {len(entries)} full entries and {len(partial)} partial entries")
