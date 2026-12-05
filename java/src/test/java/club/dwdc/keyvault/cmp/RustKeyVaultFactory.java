package club.dwdc.keyvault.cmp;

import club.dwdc.keyvault.core.KeyVault;
import club.dwdc.keyvault.rust.RustKeyVault;

/**
 * The Rust implementation behind the Java API, {@code club.dwdc.keyvault.rust}
 * (keyvault-rs-jni): the vault Android would use if it swapped to Rust.
 * Vaults are not closed by the suite; the adapter's cleaner frees them.
 */
public final class RustKeyVaultFactory implements KeyVaultFactory {

    @Override
    public String name() {
        return "rust-jni";
    }

    @Override
    public KeyVault fromMnemonic(String mnemonic, String passphrase) {
        return new RustKeyVault(mnemonic, passphrase);
    }

    @Override
    public KeyVault fromSeed(byte[] seed) {
        return new RustKeyVault(seed);
    }

    @Override
    public String toString() {
        return name();
    }
}
