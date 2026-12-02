# Day 87: BGP Path Attributes: `ORIGIN`, `AS_PATH`, `NEXT_HOP`, `LOCAL_PREF` & `MED`

BGP achieves global internet expressiveness without flooding link graphs by attaching self-describing **Path Attributes** directly onto every `UPDATE` route advertisement (RFC 4271 Section 5). Unlike rigid fixed fields, BGP Path Attributes use an extensible **Flags-Type-Length-Value (FTLV)** binary encoding partitioned into **four strict categories** governing whether unknown extensions trigger session resets (`NOTIFICATION`) or propagate transparently across intermediate ASes (`Partial` bit). Mastering `ORIGIN` (`IGP < EGP < INCOMPLETE`), `AS_PATH` (`AS_SEQUENCE` vs `AS_SET` prepending), `NEXT_HOP` rewriting rules, **`LOCAL_PREF`** (outbound preference), **`MED`** (inbound exit hinting), and **BGP Communities (`NO_EXPORT`)** gives network engineers deterministic control over global traffic flows.

---

## 1. Taxonomy of BGP Path Attributes & `UPDATE` Packet Binary Layout

Every BGP-4 `UPDATE` message bundles **Withdrawn Routes**, shared **Path Attributes** (creating high wire compression across thousands of prefixes sharing the same attributes!), and matching **NLRI** IP prefixes:

```text
+---------------------------------------------------------------------------------------------------+
|                            BGP-4 UPDATE Message Wire Anatomy (RFC 4271)                           |
+---------------------------------------------------------------------------------------------------+
| [ 19-Byte BGP Header (Type = 2: UPDATE) ]                                                         |
| [ Withdrawn Routes Length (2 Bytes) ] + [ Variable Withdrawn Prefixes (LenByte + PrefixOctets) ]  |
| [ Total Path Attribute Length (2B)  ] + [ Path Attribute #1 (FTLV) ] + [ Path Attribute #2 ] ...  |
| [ Variable NLRI Prefixes sharing these exact Path Attributes! (LenByte + PrefixOctets) ]          |
+---------------------------------------------------------------------------------------------------+
| Path Attribute Flags Byte (Bit 7 MSB -> Bit 0 LSB):                                               |
|  - Bit 7 (0x80): Optional (0 = Well-Known MUST be understood; 1 = Optional)                       |
|  - Bit 6 (0x40): Transitive (For Optional: 1 = Pass across ASes even if unknown; 0 = Drop at AS)  |
|  - Bit 5 (0x20): Partial (1 = Intermediate AS didn't understand Optional Transitive attr!)        |
|  - Bit 4 (0x10): Extended Length (0 = 1-byte Length; 1 = 2-byte Length when val > 255 bytes!)     |
+---------------------------------------------------------------------------------------------------+
```

### The Four RFC 4271 Path Attribute Classes

| Classification | Flag Bits (`O, T`) | Examples (`Type Code`) | Unknown Handling |
| :--- | :---: | :--- | :--- |
| **Well-Known Mandatory** | `O=0, T=1` | `ORIGIN (1)`, `AS_PATH (2)`, `NEXT_HOP (3)` | **MUST** be in every non-empty UPDATE (or `NOTIFICATION` reset!) |
| **Well-Known Discretionary** | `O=0, T=1` | `LOCAL_PREF (5)`, `ATOMIC_AGGREGATE (6)` | Recognized by all BGP speakers; omitted on eBGP (`LOCAL_PREF`) |
| **Optional Transitive** | `O=1, T=1` | `AGGREGATOR (7)`, `COMMUNITIES (8)` | Unknown speaker **forwards downstream AND sets Partial `P=1`**! |
| **Optional Non-Transitive** | `O=1, T=0` | `MULTI_EXIT_DISC / MED (4)`, `ORIGINATOR_ID (9)` | Unknown speaker **silently drops**; **NEVER crosses AS boundary**! |

---

## 2. Systems C Data Structures: Attribute Bitfields & Segment Layouts

### A. Path Attribute Header (`FTLV`) & `AS_PATH` Segment Format (`<arpa/inet.h>`)

Notice how `flags & 0x10` dynamically switches the Length field from `uint8_t` (3-byte header) to `uint16_t` (4-byte header) for massive `AS_PATH` or `COMMUNITIES` payloads exceeding `255` bytes:

```c
#include <stdint.h>

#define BGP_ATTR_FLAG_OPTIONAL   0x80U  /* 1 = Optional, 0 = Well-Known */
#define BGP_ATTR_FLAG_TRANSITIVE 0x40U  /* 1 = Transitive across AS boundaries */
#define BGP_ATTR_FLAG_PARTIAL    0x20U  /* 1 = Passed untouched by non-supporting AS */
#define BGP_ATTR_FLAG_EXTLEN     0x10U  /* 1 = 16-bit Length instead of 8-bit */

enum bgp_attr_code {
    BGP_ATTR_ORIGIN           = 1,  /* Val: 0=IGP, 1=EGP, 2=INCOMPLETE */
    BGP_ATTR_AS_PATH          = 2,  /* Sequence/Set of 2-byte or 4-byte ASNs */
    BGP_ATTR_NEXT_HOP         = 3,  /* 4-byte IPv4 Next-Hop Address */
    BGP_ATTR_MED              = 4,  /* 4-byte Multi-Exit Discriminator (Optional Non-Transitive) */
    BGP_ATTR_LOCAL_PREF       = 5,  /* 4-byte Local Preference (iBGP only! Default=100) */
    BGP_ATTR_ATOMIC_AGGREGATE = 6,  /* 0-byte marker warning route was aggregated */
    BGP_ATTR_AGGREGATOR       = 7,  /* 6/8-byte ASN + RouterID performing summarization */
    BGP_ATTR_COMMUNITIES      = 8   /* Array of 32-bit tags (ASN:Val, e.g. 0xFFFFFF01 = NO_EXPORT) */
};

/* Standard 1-Byte Length Path Attribute Header (when !(flags & EXT_LEN)) */
struct bgp_attr_hdr8 {
    uint8_t flags;
    uint8_t type_code;
    uint8_t length;
} __attribute__((packed));

/* Extended 2-Byte Length Path Attribute Header (when flags & EXT_LEN) */
struct bgp_attr_hdr16 {
    uint8_t  flags;
    uint8_t  type_code;
    uint16_t length;    /* Big-Endian 16-bit byte length */
} __attribute__((packed));

/* AS_PATH Segment Header (RFC 4271 Section 4.3) */
#define AS_SET      1   /* Unordered set of ASNs (counted as length 1 during best-path!) */
#define AS_SEQUENCE 2   /* Ordered path list of ASNs traversed */

struct bgp_as_segment_hdr {
    uint8_t seg_type;   /* 1 = AS_SET, 2 = AS_SEQUENCE */
    uint8_t seg_count;  /* Number of 32-bit (or 16-bit) ASNs in segment (NOT bytes!) */
    /* Followed by seg_count x uint32_t (under RFC 6793 Cap 65) or uint16_t ASNs */
} __attribute__((packed));
```

### B. Standard Well-Known BGP Communities (RFC 1997) & Large Communities (RFC 8092)

Standard RFC 1997 Communities fit strictly inside 32 bits (`[16-bit ASN][16-bit Value]`), which cannot encode modern 32-bit ASNs (`4200000100`). **RFC 8092 Large BGP Communities (`Type Code 32`, `Optional + Transitive`)** expands tags to **12 bytes (`96 bits`)**:

```c
/* 12-Byte RFC 8092 Large BGP Community Entry (Type Code 32) */
struct bgp_large_community {
    uint32_t global_admin_asn;  /* 32-bit ASN defining the policy meaning */
    uint32_t local_data_part1;  /* Action class (e.g. 1 = Set LocalPref, 2 = Prepend) */
    uint32_t local_data_part2;  /* Target parameter (e.g. target ASN or prepend count) */
} __attribute__((packed));
```

| Community 32-Bit Hex | Symbolic Name | Propagation Rule Enforced by Compliant Peers |
| :--- | :--- | :--- |
| **`0xFFFFFF01`** | `NO_EXPORT` | Advertise to internal iBGP & Confederation peers; **DO NOT export to real eBGP!** |
| **`0xFFFFFF02`** | `NO_ADVERTISE` | **DO NOT re-advertise to ANY peer** (neither iBGP nor eBGP!) |
| **`0xFFFFFF03`** | `NO_EXPORT_SUBCONFED` | Do not advertise outside local Member-AS within a Confederation |

Additionally, **`ATOMIC_AGGREGATE` (`Type 6`, length `0`)** is a Well-Known Discretionary warning flag attached whenever a BGP speaker performs lossy CIDR route summarization (`10.1.0.0/24` + `10.1.1.0/24` $\to$ `10.1.0.0/23`) *without* preserving constituent ASNs in an `AS_SET`: downstream speakers are strictly forbidden from de-aggregating that prefix to restore lost specificity, while **`AGGREGATOR` (`Type 7`, 8 bytes)** records the `(ASN, BGP_ID)` of the router that performed aggregation.

---

## 3. Mathematical Formalization: `AS_PATH` Algebra, `LOCAL_PREF` vs. `MED` & Aggregation Entropy

### A. Effective Length of `AS_PATH` (`AS_SEQUENCE` vs. `AS_SET`)
A route's `AS_PATH` contains a sequence of segments $S_1, S_2, \dots, S_m$. While an `AS_SEQUENCE` contributes each constituent ASN to path length, an unordered **`AS_SET`** created during CIDR aggregation (`aggregate-address summary-only as-set`) counts as **exactly `1` hop** regardless of how many distinct customer ASNs are packed inside it:
$$L_{\text{effective}}(\text{AS\_PATH}) = \sum_{j=1}^m \begin{cases} |S_j| & \text{if } \text{Type}(S_j) == \text{AS\_SEQUENCE} \\ 1 & \text{if } \text{Type}(S_j) == \text{AS\_SET} \end{cases}$$
To steer **inbound** traffic away from a secondary link toward an enterprise multi-homed to `AS 3356` and `AS 174`, operators execute **`AS_PATH` Prepending** on egress to `AS 174`: prepending own ASN $k$ times increases $L_{\text{effective}}$ by $k$, mathematically making that link strictly longer globally unless upstream peers override `LOCAL_PREF`!

### B. `LOCAL_PREF` Outbound Dominance vs. `MED` Inbound Hinting
1. **`LOCAL_PREF` (Highest wins, default $100$)**: Strictly scoped inside a single AS (`iBGP` only; stripped on `eBGP` export!). Controls **OUTBOUND traffic leaving the local AS**. Evaluated *before* `AS_PATH` length (`LOCAL_PREF = 200` with 6 AS hops strictly beats `LOCAL_PREF = 100` with 1 AS hop!).
2. **`MED` (Lowest wins, default $0$)**: Optional Non-Transitive attribute sent across `eBGP` links to a **single neighbor AS** when two ASes share multiple parallel interconnects (e.g., New York POP + Frankfurt POP). By RFC 4271 default, **BGP only compares MEDs between routes sharing the exact same first neighboring ASN (`AS_PATH[0]`)** unless `bgp always-compare-med` is enabled!

### C. Packet Wire Compression Efficiency in Multi-Prefix `UPDATE`s
Suppose $K$ prefixes share identical Path Attributes of total byte length $A$, and each NLRI consumes $\bar{p}$ bytes (e.g., $4$ bytes for a `/24`: `0x18` + 3 octets). Packing $K$ prefixes in one `UPDATE` compresses wire overhead ratio $\eta$ by:
$$\text{Bytes}_{\text{packed}}(K) = 23 + A + K \cdot \bar{p}, \qquad \eta = \frac{K(23 + A + \bar{p})}{23 + A + K \cdot \bar{p}} \xrightarrow{K \gg 1} \frac{A}{\bar{p}} \approx 10\times\text{–}30\times \text{ reduction!}$$

---

## 4. Compilable Systems C Implementation: Path Attribute FTLV Encoder & `AS_PATH` Length Evaluator

The following compilable C program constructs raw BGP-4 Path Attributes (`ORIGIN`, `AS_PATH` with both `AS_SEQUENCE` and `AS_SET`, `NEXT_HOP`, `MED`, and `COMMUNITIES` with `Optional + Transitive` flags), computes effective `AS_PATH` hop count, and validates `Partial` bit propagation for unknown Optional Transitive attributes:

```c
/*
 * bgp_attr_codec.c - BGP Path Attribute FTLV Serializer & AS_SET Length Calculator
 * Compile: gcc -O2 -Wall -Wextra -pthread bgp_attr_codec.c -o bgp_attr_codec
 */

#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define FLAG_OPT   0x80U
#define FLAG_TRANS 0x40U
#define FLAG_PART  0x20U

struct attr8 {
    uint8_t flags;
    uint8_t code;
    uint8_t len;
} __attribute__((packed));

static size_t effective_as_len(const uint8_t *seg_stream, size_t stream_len) {
    size_t total = 0, idx = 0;
    while (idx + 2 <= stream_len) {
        uint8_t stype = seg_stream[idx];
        uint8_t count = seg_stream[idx + 1];
        idx += 2;
        if (stype == 2) total += count; /* AS_SEQUENCE counts every ASN */
        else if (stype == 1) total += 1; /* AS_SET counts strictly as 1 hop! */
        idx += (size_t)count * 4;
    }
    return total;
}

int main(void) {
    /* Encode AS_PATH: AS_SEQUENCE[65100, 3356] + AS_SET{64512, 64513, 64514} */
    uint8_t as_stream[2 + 8 + 2 + 12];
    size_t pos = 0;

    as_stream[pos++] = 2; /* AS_SEQUENCE */
    as_stream[pos++] = 2;
    uint32_t seq[2] = {htonl(65100), htonl(3356)};
    memcpy(as_stream + pos, seq, sizeof(seq));
    pos += sizeof(seq);

    as_stream[pos++] = 1; /* AS_SET */
    as_stream[pos++] = 3;
    uint32_t aset[3] = {htonl(64512), htonl(64513), htonl(64514)};
    memcpy(as_stream + pos, aset, sizeof(aset));
    pos += sizeof(aset);

    printf("AS_PATH Wire Stream (%zu bytes): Seq(2) + Set(3) -> Effective Length = %zu hops\n",
           pos, effective_as_len(as_stream, pos));

    /* Test Unknown Optional Transitive Attribute Propagation -> Must set PARTIAL bit 0x20! */
    struct attr8 unknown_opt = {FLAG_OPT | FLAG_TRANS, 250, 4};
    printf("Before unknown AS propagation: flags=0x%02X (Optional=%d, Trans=%d, Partial=%d)\n",
           unknown_opt.flags, !!(unknown_opt.flags & FLAG_OPT),
           !!(unknown_opt.flags & FLAG_TRANS), !!(unknown_opt.flags & FLAG_PART));

    if ((unknown_opt.flags & FLAG_OPT) && (unknown_opt.flags & FLAG_TRANS)) {
        unknown_opt.flags |= FLAG_PART;
    }
    printf("After forwarding downstream:   flags=0x%02X (Partial Bit=1!)\n", unknown_opt.flags);
    return 0;
}
```

---

## 5. Production War Story: The Malformed Attribute BGP Session Reset Cascade & `AS_PATH` Prepend Leak

### Incident 1: Global BGP Session Flap Over Unknown Attribute Flags (`RFC 7606`)
In 2009 and 2010, multiple regional networks dropped off the global internet simultaneously when an experimental router vendor emitted a **non-transitive optional attribute with invalid flags (`Transitive=0, Partial=1`)** or truncated `AGGREGATOR` bytes inside an `UPDATE` message. Under rigid RFC 4271 rules, **any intermediate router encountering malformed path attribute flags fired an immediate `NOTIFICATION` packet tearing down the entire BGP TCP session**—forcing 950,000 routes to flap globally! When backup neighbors re-transmitted that poisoned prefix, they too crashed in an endless internet-wide wave!
- **Remediation**: IETF ratified **RFC 7606 (Revised Error Handling for BGP UPDATE Messages)** introducing **`treat-as-withdraw`** and **`attribute-discard`**—dropping strictly the single malformed prefix cleanly while preserving the healthy BGP TCP session intact!

### Incident 2: Missing `NO_EXPORT` Community & Multi-Homed `AS_PATH` Prepend Overload
A retail bank connected to two ISPs intended only to use ISP-B as cold standby by prepending its own ASN `8 times` (`65200 65200 ... 65200`) toward ISP-B while tagging routes `NO_EXPORT`—wait, the junior engineer attached a custom community `65200:999` expecting ISP-A to lower `LOCAL_PREF` below peers, yet ISP-A didn't recognize `65200:999` and stripped nothing! Worse, ISP-B had a customer peering agreement overriding `LOCAL_PREF = 300` for direct customer routes regardless of the 8-hop prepend—pulling **100% of global inbound traffic across the slow standby ISP-B link**!
- **Remediation**: Used **longer-prefix `/24` vs aggregate `/23` de-aggregation** where lawful alongside explicit documented upstream ISP Traffic Engineering Communities (confirmed via Looking Glass verification!).
