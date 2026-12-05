package club.dwdc.keyvault.cmp;

import java.nio.charset.StandardCharsets;
import java.util.HexFormat;

import club.dwdc.keyvault.nostr.KeyVaultIdentity;
import nostr.base.PublicKey;
import nostr.crypto.schnorr.Schnorr;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import static club.dwdc.keyvault.cmp.Spec.*;
import static org.junit.jupiter.api.Assertions.*;

/**
 * {@code club.dwdc.keyvault.nostr}: the Nostr identity on top of the API.
 * Java-only (the Rust crate has its own nostr module, checked by the core).
 */
class NostrModuleTest {

    private static final HexFormat HEX = HexFormat.of();

    static Iterable<KeyVaultFactory> factories() {
        return Factories.all();
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("factories")
    void identityKeySignatureAndConversationKey(KeyVaultFactory f) throws Exception {
        KeyVaultIdentity alice = new KeyVaultIdentity(
                f.fromMnemonic(Cast.ALICE.mnemonic(), ""), Cast.ALICE.identity());
        KeyVaultIdentity bob = new KeyVaultIdentity(
                f.fromMnemonic(Cast.BOB.mnemonic(), ""), Cast.BOB.identity());

        byte[] aliceKey = RefSlip10.derive(Cast.ALICE.seed(), SECP256K1, ours(NOSTR, Cast.ALICE.identity(), 0, 0)).key();
        byte[] bobKey = RefSlip10.derive(Cast.BOB.seed(), SECP256K1, ours(NOSTR, Cast.BOB.identity(), 0, 0)).key();

        // Public key: the x-only key, the golden npub.
        assertEquals("fa7851825be694a747ec9d93ea0b46be6f36a40af6ec3c5b2682d1dafe59dd12",
                HEX.formatHex(alice.getPublicKey().getRawData()));
        assertEquals(HEX.formatHex(RefBip340.xOnly(bobKey)), HEX.formatHex(bob.getPublicKey().getRawData()));

        // Signature: BIP-340 with zero aux, verified by nostr-java's own Schnorr.
        byte[] hash = Spec.sha256("a nostr event id".getBytes(StandardCharsets.UTF_8));
        byte[] sig = alice.signPrehashed(hash);
        assertEquals(HEX.formatHex(Schemes.schnorr(aliceKey, hash)), HEX.formatHex(sig));
        assertTrue(Schnorr.verify(hash, alice.getPublicKey().getRawData(), sig));

        // NIP-44 conversation key: HKDF-Extract(salt "nip44-v2", shared x), the same from both sides.
        byte[] ab = alice.computeSharedSecret(new PublicKey(bob.getPublicKey().getRawData()));
        byte[] ba = bob.computeSharedSecret(new PublicKey(alice.getPublicKey().getRawData()));
        assertArrayEquals(ab, ba);
        javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
        mac.init(new javax.crypto.spec.SecretKeySpec("nip44-v2".getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        byte[] expected = mac.doFinal(Curves.secpAgree(aliceKey, RefBip340.xOnly(bobKey)));
        assertEquals(HEX.formatHex(expected), HEX.formatHex(ab));
    }
}
