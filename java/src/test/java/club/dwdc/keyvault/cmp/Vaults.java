package club.dwdc.keyvault.cmp;

import java.util.HashMap;
import java.util.Map;

import club.dwdc.keyvault.core.Alg;
import club.dwdc.keyvault.core.KeyVault;
import club.dwdc.keyvault.core.VaultResult;

/** Opens each character's vault once per factory, and calls it by alg code. */
public final class Vaults {

    private final KeyVaultFactory factory;
    private final Map<String, KeyVault> open = new HashMap<>();

    public Vaults(KeyVaultFactory factory) {
        this.factory = factory;
    }

    public KeyVault of(String seedId) {
        return open.computeIfAbsent(seedId, id -> {
            Cast.Seed s = CaseGenerator.seed(id);
            return s.hasMnemonic() ? factory.fromMnemonic(s.mnemonic(), s.passphrase()) : factory.fromSeed(s.seed());
        });
    }

    public VaultResult run(Case c) {
        return of(c.seed()).execute(Alg.fromCode(c.alg()), c.fn(), c.option(),
                c.payload() == null ? null : c.payload().clone(), c.path().clone());
    }
}
