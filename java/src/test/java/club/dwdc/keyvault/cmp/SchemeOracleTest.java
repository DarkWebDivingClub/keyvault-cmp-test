package club.dwdc.keyvault.cmp;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

import club.dwdc.keyvault.core.Alg;
import club.dwdc.keyvault.core.KeyVault;
import club.dwdc.keyvault.core.VaultResult;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import static club.dwdc.keyvault.cmp.Spec.*;
import static org.junit.jupiter.api.Assertions.*;

/**
 * 54.1.4: every signature and every shared secret in the walk is the one
 * the scheme prescribes (all schemes here are deterministic), and is usable
 * by software other than the one that made it.
 */
class SchemeOracleTest {

    private static final HexFormat HEX = HexFormat.of();

    static Iterable<KeyVaultFactory> factories() {
        return Factories.all();
    }

    /** Every SIGN result: the expected bytes, verified independently, low-S where ECDSA. */
    @ParameterizedTest(name = "{0}")
    @MethodSource("factories")
    void everySignature(KeyVaultFactory f) {
        Vaults vaults = new Vaults(f);
        List<String> wrong = new ArrayList<>();
        int checked = 0;
        for (Case c : CaseGenerator.all()) {
            if (c.fn() != FN_SIGN || SpecModel.status(c.alg(), c.fn(), c.option(), c.payload(), c.path()) != OK) {
                continue;
            }
            Cast.Seed s = CaseGenerator.seed(c.seed());
            VaultResult r = vaults.run(c);
            byte[] pub = Curves.publicKey(c.alg(), RefSlip10.derive(s.seed(), c.alg(), c.path()).key());
            Oracle.Expected e = Oracle.expect(s.seed(), c.alg(), c.fn(), c.option(), c.payload(), c.path());
            String why = null;
            if (!Arrays.equals(e.data(), r.data())) {
                why = "bytes differ from the scheme's deterministic signature";
            } else if (!verifies(c, pub, r.data())) {
                why = "independent verifier rejects it";
            } else if ((c.alg() == P256 || c.option() == OPT_SECP256K1_ECDSA && c.alg() == SECP256K1)
                    && !Schemes.lowS(c.alg(), r.data())) {
                why = "high S";
            }
            if (why != null) {
                wrong.add(why + "  <- " + c);
            }
            checked++;
        }
        assertTrue(checked > 100, "only " + checked);
        assertTrue(wrong.isEmpty(), wrong.size() + " of " + checked + " signatures wrong:\n  "
                + String.join("\n  ", wrong.subList(0, Math.min(20, wrong.size()))));
    }

    private static boolean verifies(Case c, byte[] pub, byte[] sig) {
        return switch (c.alg()) {
            case SECP256K1 -> c.option() == OPT_SECP256K1_ECDSA
                    ? Schemes.verifySecpRecover(pub, c.payload(), sig)
                    : RefBip340.verify(Arrays.copyOfRange(pub, 1, 33), c.payload(), sig);
            case ED25519 -> Schemes.verifyEd25519(pub, c.payload(), sig);
            case P256 -> Schemes.verifyP256(pub, c.payload(), sig);
            default -> false;
        };
    }

    /** Every KEY_AGREEMENT result: the expected secret, and the peer computes the same one. */
    @ParameterizedTest(name = "{0}")
    @MethodSource("factories")
    void everyKeyAgreement(KeyVaultFactory f) {
        Vaults vaults = new Vaults(f);
        List<String> wrong = new ArrayList<>();
        int checked = 0;
        for (Case c : CaseGenerator.all()) {
            if (c.fn() != FN_KEY_AGREEMENT
                    || SpecModel.status(c.alg(), c.fn(), c.option(), c.payload(), c.path()) != OK) {
                continue;
            }
            Cast.Seed me = CaseGenerator.seed(c.seed());
            Cast.Seed peer = Cast.peerOf(me);
            VaultResult r = vaults.run(c);
            Oracle.Expected e = Oracle.expect(me.seed(), c.alg(), c.fn(), c.option(), c.payload(), c.path());
            if (r.status() != e.status() || !Arrays.equals(e.data(), r.data())) {
                wrong.add("secret differs from the oracle  <- " + c);
                continue;
            }
            // The other side: the peer's vault, on the peer's agreement path, with my public key.
            byte[] myKey = RefSlip10.derive(me.seed(), c.alg(), c.path()).key();
            byte[] myPub = c.alg() == ED25519 ? Curves.x25519Public(myKey) : Curves.publicKey(c.alg(), myKey);
            VaultResult other = vaults.of(peer.id()).execute(Alg.fromCode(c.alg()), FN_KEY_AGREEMENT, 0, myPub,
                    CaseGenerator.peerPath(c.alg(), peer));
            if (other.status() != OK || !Arrays.equals(other.data(), r.data())) {
                wrong.add("peer computes a different secret  <- " + c);
            }
            checked++;
        }
        assertTrue(checked > 30, "only " + checked);
        assertTrue(wrong.isEmpty(), wrong.size() + " agreements wrong:\n  " + String.join("\n  ", wrong));
    }

    /** Section 5/7: an invalid peer point is CRYPTO_FAILURE, on every curve. */
    @ParameterizedTest(name = "{0}")
    @MethodSource("factories")
    void invalidPeerPoints(KeyVaultFactory f) {
        KeyVault v = f.fromMnemonic(Cast.ALICE.mnemonic(), "");
        int alice = mangle("alice@atlanta.com");
        int[] nostr = ours(NOSTR, alice, 0, 0, 0);
        int[] smime = ours(X509, alice, 0, X509_SMIME, 0);

        // P-256: a 65-byte point that is not on the curve (spec names this case).
        byte[] offCurve = Curves.NIST.getG().getEncoded(false).clone();
        offCurve[64] ^= 1;
        assertEquals(ERR_CRYPTO_FAILURE, v.execute(Alg.P256, FN_KEY_AGREEMENT, 0, offCurve, smime).status(),
                "P-256 off-curve point");
        byte[] badPrefix = Curves.NIST.getG().getEncoded(true).clone();
        badPrefix[0] = 5;
        assertEquals(ERR_CRYPTO_FAILURE, v.execute(Alg.P256, FN_KEY_AGREEMENT, 0, badPrefix, smime).status(),
                "P-256 bad prefix");

        // secp256k1: an x with no point on the curve (x = 5: 5^3 + 7 = 132 is a non-residue mod p).
        byte[] noPoint = new byte[32];
        noPoint[31] = 5;
        assertNull(Curves.secpAgree(new byte[]{1}, noPoint), "oracle: x = 5 has no point");
        assertEquals(ERR_CRYPTO_FAILURE, v.execute(Alg.SECP256K1, FN_KEY_AGREEMENT, 0, noPoint, nostr).status(),
                "secp256k1 x-only with no point");
        byte[] badPrefix33 = new byte[33];
        badPrefix33[0] = 4;
        assertEquals(ERR_CRYPTO_FAILURE, v.execute(Alg.SECP256K1, FN_KEY_AGREEMENT, 0, badPrefix33, nostr).status(),
                "secp256k1 33-byte with prefix 04");
    }

    /**
     * X25519 with a small-order peer point (u = 0) yields an all-zero secret.
     * The spec's CRYPTO_FAILURE covers "invalid point"; the JDK's XDH refuses
     * it. The expected result is the oracle's.
     */
    @ParameterizedTest(name = "{0}")
    @MethodSource("factories")
    void x25519SmallOrderPoint(KeyVaultFactory f) {
        KeyVault v = f.fromMnemonic(Cast.ALICE.mnemonic(), "");
        int[] enc = ours(OPENPGP, mangle("alice@atlanta.com"), 0, 2, 0);
        byte[] zero = new byte[32];
        Oracle.Expected e = Oracle.expect(Cast.ALICE.seed(), ED25519, FN_KEY_AGREEMENT, 0, zero, enc);
        VaultResult r = v.execute(Alg.ED25519, FN_KEY_AGREEMENT, 0, zero, enc);
        assertEquals(e.status(), r.status(), "X25519 with u = 0: oracle says " + e.status()
                + (r.data() == null ? "" : ", vault returned " + HEX.formatHex(r.data())));
    }
}
