# The core: `api-0.6.0-vectors.json`

Every call the component test makes, with the result KeyVault API 0.6.0
prescribes. A runner for any language or device reads this file, makes
each call through its binding, and compares byte for byte. This document
is the whole contract for doing that; no Java needs to be read.

The expected values are not KeyVault's output. The Java runner computes
each one from the specification and independent oracles (see the
top-level README), and writes the file only if the released Java
implementation agrees with every case.

## Format `keyvault-cmp-core/1`

One JSON object:

```json
{
"format": "keyvault-cmp-core/1",
"api": "0.6.0",
"generated_by": "free text",
"seeds": [ {seed}, ... ],
"cases": [ {case}, ... ]
}
```

Each seed and each case is on a line of its own, so a regenerated file
diffs line by line. A runner must check `format` and `api` and refuse
anything else.

### Seed

```json
{"id": "carol", "mnemonic": "zoo zoo … vote", "passphrase": "TREZOR", "seed": "dd48c1…", "source": "…"}
```

| Field | Type | Meaning |
|---|---|---|
| `id` | string | Referenced by `case.seed` |
| `mnemonic` | string or null | BIP-39 English mnemonic, words separated by one space |
| `passphrase` | string or null | BIP-39 passphrase; `""` for none. Null when `mnemonic` is null |
| `seed` | hex | The binary seed (16–64 bytes) |
| `source` | string | Where the seed value comes from |

Open the vault **from the mnemonic and passphrase** when `mnemonic` is not
null, so the BIP-39 step is tested too; otherwise from the binary `seed`.
`seed` is always the BIP-39 output, so a binding without BIP-39 may open
from it instead and still check everything else.

### Case

```json
{"seed": "alice", "alg": 0, "fn": 1, "option": 0, "path": [2147483692, 2147484885, 4102752873, 2147483648, 2147483648], "payload": null, "status": 0, "data": "03fa7851825be694a747ec9d93ea0b46be6f36a40af6ec3c5b2682d1dafe59dd12", "chain_code": "a3d6c110800d18ec443ad9a2309b0dcb16728b1ec2605aa2df08de5ecaa74570", "label": "nostr"}
```

That is Alice's Nostr key: `m/44'/1237'/mangle("alice@atlanta.com")'/0'/0'`,
the golden `fa7851…` with its `03` prefix.

| Field | Type | Meaning |
|---|---|---|
| `seed` | string | A seed `id` |
| `alg` | integer | `alg` code (section 3): 0 SECP256K1, 1 ED25519, 2 P256, 3 RSA, 4 ML_DSA, 5 ML_KEM |
| `fn` | integer | `fn` code (section 4); includes undefined codes such as 15 |
| `option` | integer | `option` (section 5), 0–255 |
| `path` | array of integers | Path indices as **unsigned 32-bit** values; hardened = bit 31 set (≥ 2147483648). May have fewer than five levels, or none |
| `payload` | hex or null | The payload bytes. `null` = no payload at all; `""` = a zero-length payload. They are different calls |
| `status` | integer | Expected status (section 7): 0 OK, 1 UNSUPPORTED_FUNCTION, 2 INVALID_PATH, 3 INVALID_PAYLOAD, 4 UNSUPPORTED_ALGORITHM, 5 CRYPTO_FAILURE |
| `data` | hex or null | Expected output bytes; null exactly when `status` is not 0 |
| `chain_code` | hex or null | Expected chain code; present only for `GET_PUBLIC_KEY` with status 0 |
| `label` | string | What the call is about (tree, role, vector). For reports only |

Hex is lowercase, without a prefix.

### Comparing

A case passes when the binding returns the same `status`, the same `data`
(both absent, or equal bytes) and the same `chain_code` (both absent, or
equal bytes). Every case must pass; report all failures, not only the
first.

Every operation is deterministic (BIP-340 with zero aux, RFC 6979 ECDSA,
Ed25519, ECDH), so signatures are compared byte for byte like keys.

A binding that cannot express a case (for example an `alg` code its enum
does not have) must say so explicitly per case, never skip silently.

## What is in it

| Part | Cases |
|---|---|
| The tree walk: Alice, every tree × role × alg × fn × option × payload shape, allowed and refused | most |
| Bob and Carol: the calls of the walk that run | 424 |
| SLIP-10 vectors 1 and 2, depth-5 row per curve, opened from the binary seed | 6 |
| NIP-06 vectors at `m/44'/1237'/0'/0/0` | 2 |
| Values from released versions: realm connector and channels, a Schnorr signature, SSH default | 6 |
| Invalid peer points (P-256, secp256k1 incl. SEC1 tag 0x05, X25519 u = 0): CRYPTO_FAILURE | 6 |
| Every SEC1 tag byte 00–ff on a valid point: secp256k1 33 bytes, P-256 33 and 65 bytes; only 02/03 (33) and 04 (65) run | 768 |

## Regenerating

```sh
cd ../java && mvn test -Dcore.write=true
```

The writer refuses to write if the Java implementation disagrees with the
oracles on any case. Without the flag, `CoreTest` checks that this file
is current (the generator makes exactly these cases) and that it agrees
with the oracles. Regeneration is reproducible: the same suite writes the
same bytes.
