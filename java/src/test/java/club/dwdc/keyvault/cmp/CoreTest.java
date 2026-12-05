package club.dwdc.keyvault.cmp;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import club.dwdc.keyvault.core.VaultResult;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import static club.dwdc.keyvault.cmp.Spec.OK;
import static org.junit.jupiter.api.Assertions.*;

/**
 * 54.1.5: the core.
 *
 * <p>With {@code -Dcore.write=true} the core is (re)generated: every case
 * gets its expected result from the specification model and the oracles,
 * and the file is written only if the Java implementation agrees with
 * every one of them. Without the flag the core is only read: it must be
 * current (same cases as the generator), agree with the oracles, and every
 * implementation must reproduce it byte for byte.
 */
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class CoreTest {

    static Iterable<KeyVaultFactory> factories() {
        return Factories.all();
    }

    /** Expected result for a case, from the model and the oracles alone. */
    static Core.Entry expected(Case c) {
        Oracle.Expected e = Oracle.expect(CaseGenerator.seed(c.seed()).seed(),
                c.alg(), c.fn(), c.option(), c.payload(), c.path());
        return new Core.Entry(c, e.status(), e.data(), e.chainCode());
    }

    static String compare(Core.Entry want, VaultResult got) {
        if (got.status() != want.status()) {
            return "status " + got.status() + ", core says " + want.status();
        }
        if (!Arrays.equals(got.data(), want.data())) {
            return "data differs";
        }
        if (!Arrays.equals(got.chainCode(), want.chainCode())) {
            return "chain code differs";
        }
        return null;
    }

    @Test
    @Order(1)
    void writeWhenAsked() throws Exception {
        if (!Boolean.getBoolean("core.write")) {
            return;
        }
        List<Case> cases = CaseGenerator.core();
        Vaults java = new Vaults(new JavaKeyVaultFactory());
        List<Core.Entry> entries = new ArrayList<>();
        List<String> wrong = new ArrayList<>();
        for (Case c : cases) {
            Core.Entry e = expected(c);
            String problem = compare(e, java.run(c));
            if (problem != null) {
                wrong.add(problem + "  <- " + c);
            }
            entries.add(e);
        }
        assertTrue(wrong.isEmpty(), "not writing the core: the Java implementation disagrees with the oracles in "
                + wrong.size() + " cases:\n  " + String.join("\n  ", wrong.subList(0, Math.min(20, wrong.size()))));
        Path file = Core.path();
        Files.createDirectories(file.getParent());
        Core.write(file, Cast.all(), entries, "keyvault-cmp-test java runner; expected values from the "
                + "specification model and the oracles; club.dwdc:club.dwdc.keyvault.core:0.6.0 agrees with every one");
        System.out.println("wrote " + entries.size() + " cases to " + file.toAbsolutePath().normalize());
    }

    @Test
    @Order(2)
    void coreIsCurrentAndAgreesWithTheOracles() throws Exception {
        Core.Loaded core = Core.read(Core.path());
        assertEquals(Core.FORMAT, core.format());
        assertEquals(Core.API, core.api());
        List<Case> generated = CaseGenerator.core();
        assertEquals(generated.size(), core.entries().size(),
                "core is stale: the generator makes " + generated.size() + " cases; regenerate with -Dcore.write=true");
        for (int i = 0; i < generated.size(); i++) {
            Case g = generated.get(i);
            Core.Entry e = core.entries().get(i);
            Case c = e.c();
            assertTrue(g.seed().equals(c.seed()) && g.alg() == c.alg() && g.fn() == c.fn()
                            && g.option() == c.option() && Arrays.equals(g.payload(), c.payload())
                            && Arrays.equals(g.path(), c.path()),
                    "core is stale at case " + i + ": " + c + " vs generated " + g);
            Core.Entry want = expected(c);
            assertTrue(want.status() == e.status() && Arrays.equals(want.data(), e.data())
                    && Arrays.equals(want.chainCode(), e.chainCode()), "core disagrees with the oracle: " + c);
        }
        for (Cast.Seed s : Cast.all()) {
            assertTrue(core.seeds().stream().anyMatch(x -> x.id().equals(s.id()) && x.seedHex().equals(s.seedHex())),
                    "seed " + s.id() + " missing or different");
        }
        long ok = core.entries().stream().filter(e -> e.status() == OK).count();
        System.out.println("core: " + core.entries().size() + " cases, " + ok + " that run");
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("factories")
    @Order(3)
    void everyImplementationReproducesTheCore(KeyVaultFactory f) throws Exception {
        Core.Loaded core = Core.read(Core.path());
        Vaults vaults = new Vaults(f);
        List<String> wrong = new ArrayList<>();
        for (Core.Entry e : core.entries()) {
            String problem = compare(e, vaults.run(e.c()));
            if (problem != null) {
                wrong.add(problem + "  <- " + e.c());
            }
        }
        assertTrue(wrong.isEmpty(), f.name() + ": " + wrong.size() + " of " + core.entries().size()
                + " cases differ:\n  " + String.join("\n  ", wrong.subList(0, Math.min(25, wrong.size()))));
    }
}
