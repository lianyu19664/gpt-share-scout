from gzip import GzipFile
from pathlib import Path

lines = [
    "$ORIGIN example.com.",
    "$TTL 300",
    "@  IN SOA ns1.example.com. hostmaster.example.com. 2026111801 3600 600 86400 300",
    "@  IN NS ns1.example.com.",
    "@  IN NS ns2.example.com.",
]
records = [
    ("active-target.com.", "ns1.active-target.com."),
    ("multi-sub.com.", "ns1.multi-sub.com."),
    ("private-ip.com.", "ns1.private-ip.com."),
    ("cgnat-ip.com.", "ns1.cgnat-ip.com."),
    ("wildcard.example.com.", "ns1.wildcard.example.com."),
    ("dead-apex.com.", "ns1.dead-apex.com."),
    ("cloud-default.com.", "ns1.cloud-default.com."),
    ("parked-sedo.com.", "ns.sedoparking.com."),
    ("parked-dan.com.", "ns.dan.com."),
    ("parked-bodis.com.", "ns.bodis.com."),
    ("xn--bcher-kva.example.", "ns1.example."),
]
for name, ns in records:
    lines.append(f"{name} 300 IN NS {ns}")
    lines.append(f"{name} 300 IN SOA {ns} hostmaster.{name} 1 3600 600 86400 300")
lines.extend([
    "active-target.com. 300 IN A 203.0.113.10",
    "multi-sub.com. 300 IN A 203.0.113.11",
    "private-ip.com. 300 IN A 10.0.0.4",
    "cgnat-ip.com. 300 IN A 100.64.0.4",
    "*.wildcard.example.com. 300 IN A 203.0.113.12",
    "www.wildcard.example.com. 300 IN CNAME *.wildcard.example.com.",
])
idx = 1
while len(lines) < 500:
    apex = f"sample{idx}.example.com."
    ns = f"ns1.sample{idx}.example.com."
    lines.append(f"{apex} 300 IN NS {ns}")
    if len(lines) < 500:
        lines.append(f"{apex} 300 IN SOA {ns} hostmaster.example.com. {idx} 3600 600 86400 300")
    if len(lines) < 500:
        lines.append(f"www.sample{idx}.example.com. 300 IN A 198.51.100.{(idx % 240) + 1}")
    idx += 1
out = Path(__file__).with_name("sample.zone.gz")
with out.open("wb") as raw:
    with GzipFile(filename="sample.zone", mode="wb", fileobj=raw, mtime=0) as gz:
        gz.write(("\n".join(lines) + "\n").encode())
print(f"wrote {out} with {len(lines)} records")
