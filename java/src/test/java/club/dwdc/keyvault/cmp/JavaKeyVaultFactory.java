package club.dwdc.keyvault.cmp;

import club.dwdc.keyvault.core.Bip32KeyVault;
import club.dwdc.keyvault.core.KeyVault;

/** The Java implementation, {@code club.dwdc.keyvault.core}. */
public final class JavaKeyVaultFactory implements KeyVaultFactory {

    @Override
    public String name() {
        return "java";
    }

    @Override
    public KeyVault fromMnemonic(String mnemonic, String passphrase) {
        return new Bip32KeyVault(mnemonic, passphrase);
    }

    @Override
    public KeyVault fromSeed(byte[] seed) {
        return new Bip32KeyVault(seed);
    }

    @Override
    public String toString() {
        return name();
    }
}
