package club.dwdc.keyvault.cmp;

import club.dwdc.keyvault.core.KeyVault;

/**
 * The seam between the suite and an implementation under test. The suite
 * only ever sees the {@link KeyVault} interface; each implementation of the
 * API that is reachable from Java contributes one factory.
 */
public interface KeyVaultFactory {

    /** Short name, shown in test reports. */
    String name();

    /** A vault over the BIP-39 seed of {@code mnemonic} and {@code passphrase}. */
    KeyVault fromMnemonic(String mnemonic, String passphrase);

    /** A vault over a binary seed (16 to 64 bytes), for the published vectors. */
    KeyVault fromSeed(byte[] seed);
}
