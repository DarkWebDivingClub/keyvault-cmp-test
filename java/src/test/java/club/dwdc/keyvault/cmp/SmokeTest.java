package club.dwdc.keyvault.cmp;

import java.util.HexFormat;

import club.dwdc.keyvault.core.Alg;
import club.dwdc.keyvault.core.KeyVault;
import club.dwdc.keyvault.core.VaultResult;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import static club.dwdc.keyvault.cmp.Spec.*;
import static org.junit.jupiter.api.Assertions.assertEquals;

/** 54.1.1: the harness reaches the implementation. Alice's Nostr key is the golden value. */
class SmokeTest {

    static Iterable<KeyVaultFactory> factories() {
        return Factories.all();
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("factories")
    void aliceNostrKeyIsGolden(KeyVaultFactory f) {
        KeyVault vault = f.fromMnemonic(Cast.ALICE.mnemonic(), Cast.ALICE.passphrase());
        VaultResult r = vault.execute(Alg.SECP256K1, FN_GET_PUBLIC_KEY, 0, null,
                ours(NOSTR, "alice@atlanta.com", 0, 0));
        assertEquals(OK, r.status());
        assertEquals("03fa7851825be694a747ec9d93ea0b46be6f36a40af6ec3c5b2682d1dafe59dd12",
                HexFormat.of().formatHex(r.data()));
    }
}
