# Day 64: X.509 Certificate Chain Validator & ASN.1 DER Parser

Welcome to Day 64 of the Computer Networks From Scratch track! In today's lab, we construct an ASN.1 DER Tag-Length-Value (TLV) binary decoder and an end-to-end X.509 Public Key Infrastructure (PKI) certificate chain validator from scratch in pure Python.

---

## 1. What Are We Building & Why Does It Matter?

When your web browser or TLS client connects to an HTTPS server, how does it know that the server's public key actually belongs to the domain you intended to visit, rather than an imposter or active Man-in-the-Middle (MITM) proxy?

The global internet relies on **X.509 Public Key Infrastructure (PKI)**. In this trust model:
1. Pre-installed Root Certificate Authorities (CAs) serve as trust anchors.
2. Root CAs issue intermediate CAs, which in turn sign Leaf (End-Entity) certificates for specific domain names.
3. Every certificate is encoded in the strict binary **ASN.1 DER (Distinguished Encoding Rules)** format.
4. Clients must validate the entire chain of trust: verifying digital signatures at each level, enforcing `is_ca` basic constraints, checking temporal validity (`notBefore` and `notAfter`), and matching the requested hostname against Subject Alternative Names (SANs).

In this lab, we build a binary DER parser and an RFC 5280-compliant certificate chain validation engine that rigorously enforces these security checks.

---

## 2. Python Concepts for Beginners

Let's review the fundamental Python features utilized in our parser and validator:

### 1. Object-Oriented Dataclasses
Python's `@dataclass` decorator eliminates boilerplate `__init__` and `__repr__` methods, making hierarchical data models readable and maintainable:
```python
from dataclasses import dataclass, field
from typing import List

@dataclass
class Asn1Tlv:
    tag: int
    length: int
    value: bytes
    children: List["Asn1Tlv"] = field(default_factory=list)
```

### 2. Variable-Length Binary Parsing
ASN.1 DER encodes lengths dynamically: lengths $\le 127$ occupy 1 byte, while lengths $> 127$ use the initial byte's lower 7 bits to designate how many subsequent bytes hold the big-endian length integer:
```python
first = data[offset]
if (first & 0x80) == 0:
    # Short form (single byte)
    length = first
else:
    # Long form: extract number of bytes and parse integer
    num_bytes = first & 0x7F
    length = int.from_bytes(data[offset:offset + num_bytes], byteorder="big")
```

### 3. Case-Insensitive Suffix Matching for Wildcards
To support wildcard DNS names (e.g. `*.service.zerogap.internal`), we use string operations to verify that exactly one domain label matches the asterisk:
```python
if name.startswith("*."):
    suffix = name[2:]
    is_match = target.endswith(suffix) and target.count(".") == suffix.count(".") + 1
```

---

## 3. Step-by-Step Code Walkthrough

Our lab script `x509_asn1_der_certificate_validator.py` consists of several coordinated components:

1. **`parse_asn1_der(data, offset)`**: Recursively reads tag, parses variable-length length headers, extracts payloads, and recursively decodes child TLVs if the tag indicates a constructed sequence (`0x30`) or set (`0x31`).
2. **`encode_der_tlv(tag, value)`**: Helper function that packs bytes into standard DER format with correct short- or long-form length prefixes.
3. **`X509Certificate`**: Represents an X.509 certificate containing serial number, subject CN, issuer CN, validity timestamps, CA flag, SAN list, public key, and cryptographic signature.
4. **`X509ChainValidator`**:
   - `validate_hostname(cert, hostname)`: Enforces exact matches and RFC 6125 wildcard matching on Subject Alternative Names.
   - `validate_chain(chain, target_hostname, current_time)`: Iterates up the chain from leaf to intermediate and root, checking for temporal expiration, issuer-to-subject linkages, CA basic constraints, and digital signatures.
5. **`main()`**: Constructs a full 3-tier PKI testbed, verifies successful validation, and runs negative test suites catching hostname mismatches, expired certificates, and bogus non-CA issuers.

---

## 4. How to Run & Expected Output

Run the script from your terminal using Python 3:

```bash
python 02-computer-networks-from-scratch/code/day-64/x509_asn1_der_certificate_validator.py
```

Expected terminal output:
```text
[+] Testing ASN.1 DER TLV Parsing...
[*] ASN.1 DER TLV round-trip parsed successfully: Tag=19, Len=17
[+] Valid certificate chain and wildcard SANs verified successfully!
[+] Caught hostname mismatch: HOSTNAME MISMATCH: Cert SANs ['api.zerogap.internal', '*.service.zerogap.internal'] do not match target 'attacker.com'
[+] Caught expired cert: CERT EXPIRED: 'api.zerogap.internal' expired at 1795493000.0
[+] Caught CA basic constraint violation: BASIC CONSTRAINTS VIOLATION: Parent 'api.zerogap.internal' is not a CA!
[*] All X.509 ASN.1 DER and PKI chain validation test assertions passed!
```

---

## 5. Common Python Errors & Troubleshooting

1. **`ValueError: Unexpected end of data reading length`**:
   - *Cause*: Corrupt binary buffer where length field points beyond the end of the byte array.
   - *Fix*: Validate buffer boundaries before attempting slice access.
2. **`ValueError: HOSTNAME MISMATCH`**:
   - *Cause*: The requested server hostname is not present in the certificate's SAN extension.
   - *Fix*: Ensure all domain aliases, apex domains, and subdomains are explicitly listed in the SAN list during certificate generation.
3. **`ValueError: BASIC CONSTRAINTS VIOLATION`**:
   - *Cause*: An intermediate certificate was generated without `is_ca = True` (`basicConstraints: CA:TRUE`).
   - *Fix*: Only certificates explicitly designated as CAs may issue child certificates in a valid trust chain.

---

## 6. Beginner Exercises & Challenges

1. **Challenge 1: Path Length Constraint Checker**: Add a `path_len_constraint` attribute to `X509Certificate` and enforce that intermediate CAs cannot exceed their allowed delegation depth.
2. **Challenge 2: GeneralizedTime Parser**: Implement decoding for ASN.1 `UTCTime` (`YYMMDDHHMMSSZ`) and `GeneralizedTime` (`YYYYMMDDHHMMSSZ`) formats into Python `datetime` objects.
3. **Challenge 3: Key Usage Extension Validator**: Add a `key_usage` bitmask (e.g. `digitalSignature`, `keyCertSign`, `cRLSign`) and verify that leaf certificates are barred from signing other certificates even if `is_ca` is forged.
