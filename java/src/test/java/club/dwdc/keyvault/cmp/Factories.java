package club.dwdc.keyvault.cmp;

import java.util.List;

/**
 * Every implementation the Java runner tests. Each test that takes a
 * {@link KeyVaultFactory} runs once per entry.
 */
public final class Factories {

    private Factories() {
    }

    public static List<KeyVaultFactory> all() {
        return List.of(new JavaKeyVaultFactory(), new RustKeyVaultFactory());
    }
}
