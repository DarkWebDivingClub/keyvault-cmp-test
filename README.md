# keyvault-cmp-test

The **component test** of KeyVault API 0.6.0
(`keyvault/doc/api-0.6.0.md`). It tests KeyVault implementations as black
boxes, through their public API, against their released binary
deliverables, and checks every result against a source outside KeyVault.

`cmp` means *component*, not the Unix compare command. A component test
is one level in `net.h3/doc/wow/testing.md`: one module through its public
interface, against its deliverable taken **by version**, never a source
tree. It is to a library what a system test is to a service.

Planned and recorded in keymaster-wks Mission 54.

## What is tested

The API is language-neutral; each language binding of it is tested by a
runner:

| Binding | Used by | Runner | Candidate |
|---|---|---|---|
| Java API, `Bip32KeyVault` | KeyMaster desktop, Android | `java/` | `club.dwdc:club.dwdc.keyvault.core:0.6.1` |
| Java API, `RustKeyVault` (JNI) | Android, if the vault is swapped | `java/` | `club.dwdc:club.dwdc.keyvault.rust:0.6.0` (repo `keyvault-rs-jni`) |
| Rust API, `keyvault` crate | Prime app, Rust consumers | `rust/` | `keyvault = "=0.6.0"` from the registry `local` |
| Rust API on KeyOS | Passport Prime | device app | Mission 55 |

## Layout

```
core/    the cases and expected values as language-neutral data
java/    Maven runner: tree walk, independent oracles; generates core/
rust/    Cargo runner: replays core/ through the Rust API (54.2)
```

## Running

```sh
cd java && mvn test                       # every test, both Java-API factories: 219
cd java && mvn test -Dcore.write=true     # also regenerate core/ (see core/README.md)
cd rust && cargo test --release           # replay core/ through the Rust API
```

The Rust candidate comes from the Cargo registry named `local` (see
`~/crate-registry/README.md` on the development host, until the area has
an artifact registry); `rust/Cargo.lock` pins its checksum. The runner
reports `core: 10284 cases, 655 run, 0 differ` with `--nocapture`.

Every Java-runner test that takes a `KeyVaultFactory` runs once for
`java` (`Bip32KeyVault`) and once for `rust-jni` (`RustKeyVault`); the
oracles and the core writer use no factory and run once.

The Java candidates come from the Maven repository by coordinate (today
the local `~/.m2`). The `0.6.1` jars there were installed on 2026-12-06
from a clean worktree of the `v0.6.1` tag. (0.6.0 accepted a hybrid-encoded
P-256 peer key, which this suite now refuses; 0.6.1 is the first Java
release that passes it.)

## What the Java runner checks

| Test | What | Oracle |
|---|---|---|
| `RefSelfTest` | The suite's own reference code | Every published SLIP-10 row (3 curves), every BIP-340 row, both NIP-06 vectors, the cast's BIP-39 seeds, `mangle()` against the test cast |
| `TreeWalkTest` | ~9 500 calls: every tree × role × alg × fn × option × payload, allowed and refused | The status the specification prescribes (`SpecModel`), output lengths, chain code only on `GET_PUBLIC_KEY`, determinism |
| `DerivationOracleTest` | Every public key and chain code the walk produces | Reference SLIP-10; bitcoinj (a second BIP-32); SLIP-10 depth-5 rows; NIP-06; BIP-39 passphrase; values from released versions |
| `SchemeOracleTest` | Every signature and shared secret the walk produces | Exact bytes of the deterministic scheme; verified by the JDK (Ed25519, P-256), BIP-340 equation, bitcoinj with key recovery; the peer computes the same secret; invalid points |
| `NostrModuleTest` | `club.dwdc.keyvault.nostr` | Golden npub, nostr-java's Schnorr, NIP-44 conversation key from both sides |

No expected value is computed by KeyVault. Each is a published vector, a
value from an earlier released version, or computed by the suite's
reference code (itself checked against the vectors) and other libraries.
The published specifications are copied into
`java/src/test/resources/spec/` with their sources.

Bouncy Castle provides point arithmetic to both the Java KeyVault and the
oracles; the JDK's own providers (SunEC) do the verifying, X25519 and
P-256 ECDH, and bitcoinj is an independent BIP-32.

## Seeds

The characters are the test cast's (`keymaster-wks/wow/test-cast.md`):

| Character | Mnemonic | Passphrase | Seed source |
|---|---|---|---|
| Alice | `abandon` ×11 `about` | none | BIP-84 vectors |
| Bob | `legal winner thank year wave sausage worth useful legal winner thank yellow` | none | computed (PBKDF2) |
| Carol | `zoo` ×23 `vote` | `TREZOR` | Trezor BIP-39 vectors |

Alice gets every call, allowed and refused. Bob and Carol get the calls
that run: refusals do not depend on the seed. Alice and Bob agree keys
with each other, Carol with Alice. The published vectors use their own
seeds.

## Interpretations of the specification

Where `api-0.6.0.md` leaves a reading open, `SpecModel` states the reading
it takes, marked `INTERPRETATION`. All three agree with the released Java
implementation:

1. **`GET_PUBLIC_KEY` options.** It takes "the option of the scheme the key
   is for", so it accepts the implemented schemes of its `alg` only. A
   reserved scheme's key (Taproot, option 1) cannot be read in 0.6.0:
   every call on the `m/86'/0'` row returns `UNSUPPORTED_ALGORITHM`.
2. **Empty payloads.** `GET_PUBLIC_KEY`'s "empty" payload may be null or
   zero bytes. For `SIGN` and `KEY_AGREEMENT` a null payload is missing
   (`INVALID_PAYLOAD`); an Ed25519 message may be empty.
3. **X25519 small-order points.** A peer key that makes the shared secret
   all zero (u = 0) is an invalid point: `CRYPTO_FAILURE`, as the JDK's
   XDH refuses it.

## Problems

Anything this suite finds is filed as a bug in keymaster-wks `plan/bugs/`.
A failing test stays failing until the bug is fixed; it is never
disabled, and a wrong value is never pinned in `core/`.
