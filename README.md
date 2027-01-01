# mini-dig

A single-file C11 DNS/DNSSEC query, audit, and propagation-watching CLI built directly on POSIX sockets with zero external dependencies.

Instead of stitching together multiple `dig` calls to check authoritative consistency, DNSSEC signatures, parent `DS` records, and mail hygiene, `mini-dig` runs them from one standalone binary.

> **Note:** CLI output messages are currently in Turkish.

## Features

- **Raw DNS wire protocol (RFC 1035):** Builds and parses DNS packets byte-by-byte with compression pointer (`0xC0`) decoding, jump-loop protection, EDNS0 (`DO` bit), and automatic TCP fallback on truncation (`TC=1`).
- **One-command `audit`:** Checks NS/SOA serial and `A` record consistency across all authoritative nameservers, `RRSIG` lifetime, `DNSKEY` roles, parent-zone uncached `DS` records, resolver `ad`/`SERVFAIL` status, `www`, `SPF`, `DMARC`, `MX` (including Null MX `0 .`), and `CAA`.
- **Built-in SHA-256 `DS` verification:** Implements FIPS 180-4 SHA-256 in pure C (deriving initial values and round constants at runtime without `-lm`) to cryptographically verify digest type `2` `DS` records against `DNSKEY` records per RFC 4034. Other digest types fall back to key tag and algorithm matching.
- **Adaptive `RRSIG` expiry threshold:** Warns when remaining lifetime drops below 25% of the signature's total validity window (capped at 72 hours for lifetimes of 24 hours or longer), avoiding false positives on short-lived signatures.
- **Machine-readable JSON:** `--json` (or `+json`) output for `audit`, ready for `jq` and automation scripts.
- **Uncached `watch` mode:** Discovers and polls parent-zone nameservers directly for `DS` propagation, or authoritative nameservers for record changes, exiting `0` as soon as a `DS` record appears or the target record changes.
- **Packet inspection (`+hex`):** Prints hex and ASCII dumps of both outgoing and incoming raw DNS packets.

## Build & Install

Requires a POSIX environment (Linux, BSD, etc.) and a C11 compiler. No external libraries are needed.

```sh
gcc -Wall -Wextra -Wpedantic -std=c11 -O2 main.c -o mini-dig
```

Optional user-local install:

```sh
install -Dm755 mini-dig ~/.local/bin/mini-dig
```

## Usage

```text
mini-dig [@server] [+dnssec] [+short] [+hex] <domain> [TYPE]
mini-dig [@server] audit [--json] <domain>
mini-dig [@server] watch <TYPE> <domain> [seconds]
```

- **Default resolver:** `1.1.1.1` (port `53`)
- **Default query type:** `A`
- **Supported types:** `A`, `NS`, `CNAME`, `SOA`, `MX`, `TXT`, `AAAA`, `DS`, `RRSIG`, `DNSKEY`, `CAA`
- **Watch interval:** defaults to `30` seconds (clamped between `5` and `3600`)

### Examples

```sh
# Full DNS & DNSSEC audit
./mini-dig audit yontha.tr

# JSON output piped to jq
./mini-dig audit --json yontha.tr | jq '.dnssec.ds'

# Watch parent zone for DS propagation and send a desktop notification
./mini-dig watch DS example.com 60 && notify-send "DS record is live!"

# Direct DNSSEC query with raw packet hex dump
./mini-dig @1.1.1.1 +dnssec +hex yontha.tr A

# Short output for scripting
./mini-dig @1.1.1.1 +short TXT example.com
```

### Sample Output

```text
$ ./mini-dig audit yontha.tr
=== yontha.tr DNS & DNSSEC Denetimi ===

[NS & SOA Tutarliligi]
  ns1.netlen.com.tr         17 ms   SOA: 2026123102   A sayisi: 4
  ns4.netlen.com.tr         50 ms   SOA: 2026123102   A sayisi: 4
  ns3.netlen.com.tr         21 ms   SOA: 2026123102   A sayisi: 4
  ns2.netlen.com.tr         13 ms   SOA: 2026123102   A sayisi: 4
  [OK] Tum NS sunuculari ayni SOA serisini donuyor (2026123102).
  [OK] Tum NS sunuculari ayni A kayitlarini donuyor.

[DNSSEC]
  [OK] Yetkili NS imzali (RRSIG A, alg: ECDSAP256SHA256, tag: 2512)
  [OK] RRSIG gecerli: 12 gun 14 saat kaldi (bitis: 2027-01-14 00:00 UTC)
  [OK] DNSKEY bulundu (tag: 2512, KSK/CSK, alg: ECDSAP256SHA256)
  [OK] Ust bolge (tr, ns44.ns.tr) DS SHA-256 dogrulandi (tag: 2512, alg: ECDSAP256SHA256)
  [OK] Resolver (1.1.1.1) uctan uca dogruladi ('ad' bayragi acik).

[Kayitlar & E-posta/Sertifika Hijyeni]
  A      : 185.199.108.153, 185.199.109.153, 185.199.110.153, 185.199.111.153
  AAAA   : (yok)
  WWW    : [OK] CNAME -> yontha.github.io.
  SPF    : [OK] "v=spf1 -all" (policy: reject, dogrudan lookup: 0/10)
  DMARC  : [OK] "v=DMARC1; p=reject; sp=reject;" (p=reject)
  MX     : [BILGI] Tanimli degil (opsiyonel: Null MX 0 .)
  CAA    : [BILGI] Tanimli degil (opsiyonel)

Sonuc: 0 hata, 0 uyari, 0 beklemede.
```

## Exit Codes (`audit`)

| Code | Meaning |
| --- | --- |
| `0` | Clean (no errors, warnings, or pending checks) |
| `1` | Warnings or pending checks (no errors) |
| `2` | Errors detected (or memory allocation failure) |

## Limitations

- SPF lookup counting tracks direct mechanisms inside the domain's own `v=spf1` record and does not recursively expand `include:` targets.
- Cryptographic `DS` verification currently covers SHA-256 (digest type `2`).
- DNS response parsing caps stored records at `128` (`MAX_RECORDS`) and packet size at `8192` bytes (`MAX_PKT`).

## License

[MIT](LICENSE)
