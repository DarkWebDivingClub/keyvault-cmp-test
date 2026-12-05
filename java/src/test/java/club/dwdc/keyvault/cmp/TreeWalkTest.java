package club.dwdc.keyvault.cmp;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import club.dwdc.keyvault.core.VaultResult;
import org.junit.jupiter.api.DynamicContainer;
import org.junit.jupiter.api.DynamicNode;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import static club.dwdc.keyvault.cmp.Spec.*;
import static org.junit.jupiter.api.Assertions.*;

/**
 * 54.1.2: every case of the walk gets the status the specification
 * prescribes, a result of the right shape, and the same result twice.
 * The bytes themselves are the oracle tests' business.
 */
class TreeWalkTest {

    @TestFactory
    Stream<DynamicNode> walk() {
        List<Case> cases = CaseGenerator.all();
        Map<String, List<Case>> groups = new LinkedHashMap<>();
        for (Case c : cases) {
            groups.computeIfAbsent(c.seed() + ": " + c.label(), k -> new ArrayList<>()).add(c);
        }
        return Factories.all().stream().map(f -> {
            Vaults vaults = new Vaults(f);
            return DynamicContainer.dynamicContainer(f.name(), groups.entrySet().stream().map(g ->
                    DynamicTest.dynamicTest(g.getKey() + " (" + g.getValue().size() + " calls)",
                            () -> checkAll(vaults, g.getValue()))));
        });
    }

    private static void checkAll(Vaults vaults, List<Case> cases) {
        List<String> failures = new ArrayList<>();
        for (Case c : cases) {
            String problem = check(vaults, c);
            if (problem != null) {
                failures.add(problem + "  <- " + c);
            }
        }
        if (!failures.isEmpty()) {
            fail(failures.size() + " of " + cases.size() + " calls wrong:\n  "
                    + String.join("\n  ", failures.subList(0, Math.min(25, failures.size()))));
        }
    }

    static String check(Vaults vaults, Case c) {
        int want = SpecModel.status(c.alg(), c.fn(), c.option(), c.payload(), c.path());
        VaultResult r = vaults.run(c);
        if (r.status() != want) {
            return "status " + r.status() + ", spec says " + want;
        }
        if (want != OK) {
            return r.data() == null && r.chainCode() == null ? null : "refusal carries data";
        }
        int len = expectedLength(c);
        if (r.data() == null || (len >= 0 && r.data().length != len)) {
            return "data length " + (r.data() == null ? "null" : r.data().length) + ", spec says " + len;
        }
        boolean wantsChainCode = c.fn() == FN_GET_PUBLIC_KEY;
        if (wantsChainCode != (r.chainCode() != null) || (wantsChainCode && r.chainCode().length != 32)) {
            return "chain code " + (r.chainCode() == null ? "missing" : r.chainCode().length + " bytes")
                    + " on fn " + c.fn();
        }
        VaultResult again = vaults.run(c);
        if (again.status() != r.status() || !Arrays.equals(again.data(), r.data())
                || !Arrays.equals(again.chainCode(), r.chainCode())) {
            return "not deterministic";
        }
        return null;
    }

    /** Output lengths, sections 4 and 5. */
    static int expectedLength(Case c) {
        return switch (c.fn()) {
            case FN_GET_PUBLIC_KEY -> switch (c.alg()) {
                case SECP256K1 -> 33;
                case ED25519 -> 32;
                case P256 -> 65;
                default -> -1;
            };
            case FN_SIGN -> c.alg() == SECP256K1 && c.option() == OPT_SECP256K1_ECDSA ? 65 : 64;
            case FN_KEY_AGREEMENT -> 32;
            default -> -1;
        };
    }

    /** The walk covers what the plan promises: every binding row, every refusal class. */
    @Test
    void coverage() {
        List<Case> cases = CaseGenerator.all();
        int[] byStatus = new int[6];
        for (Case c : cases) {
            byStatus[SpecModel.status(c.alg(), c.fn(), c.option(), c.payload(), c.path())]++;
        }
        for (int s = 0; s <= 4; s++) {
            assertTrue(byStatus[s] > 0, "no case with status " + s);
        }
        String[] mustRun = {"nostr", "nostr nip-06", "ssh", "openpgp encrypt", "x509 role 0", "x509 role 4",
                "x509 role 5", "mls sign", "realm connector", "realm channel ssh", "segwit", "ethereum",
                "wireguard", "bip-49"};
        for (String label : mustRun) {
            assertTrue(cases.stream().anyMatch(c -> c.label().equals(label)
                            && SpecModel.status(c.alg(), c.fn(), c.option(), c.payload(), c.path()) == OK),
                    "nothing runs on " + label);
        }
        System.out.printf("walk: %d calls; by status OK=%d UNSUPPORTED_FUNCTION=%d INVALID_PATH=%d "
                + "INVALID_PAYLOAD=%d UNSUPPORTED_ALGORITHM=%d%n", cases.size(),
                byStatus[0], byStatus[1], byStatus[2], byStatus[3], byStatus[4]);
    }
}
