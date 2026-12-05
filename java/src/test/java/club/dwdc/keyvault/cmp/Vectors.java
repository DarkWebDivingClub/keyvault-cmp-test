package club.dwdc.keyvault.cmp;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static club.dwdc.keyvault.cmp.Spec.*;

/** The published test vectors, parsed out of the copies in {@code src/test/resources/spec/}. */
public final class Vectors {

    private Vectors() {
    }

    /** One SLIP-10 row: curve, vector seed, path, and the published keys. */
    public record Slip10Row(String title, int alg, String seedHex, int[] path,
                            String chainCode, String priv, String pub) {
    }

    static String resource(String name) {
        try (InputStream in = Vectors.class.getResourceAsStream("/spec/" + name)) {
            if (in == null) {
                throw new IllegalStateException("missing resource spec/" + name);
            }
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Every row of the SLIP-10 test vectors for secp256k1, nist256p1 and ed25519 (curve25519 skipped). */
    public static List<Slip10Row> slip10() {
        List<Slip10Row> rows = new ArrayList<>();
        String title = null;
        Integer alg = null;
        String seed = null;
        String chain = null;
        String cc = null;
        String priv = null;
        for (String line : resource("slip-0010.md").split("\n")) {
            String t = line.strip();
            if (t.startsWith("### ")) {
                flush(rows, title, alg, seed, chain, cc, priv, null);
                chain = null;
                title = t.substring(4);
                alg = title.endsWith("secp256k1") ? Integer.valueOf(SECP256K1)
                        : title.endsWith("nist256p1") ? Integer.valueOf(P256)
                        : title.endsWith("ed25519") ? Integer.valueOf(ED25519) : null;
            } else if (t.startsWith("Seed (hex):")) {
                seed = t.substring("Seed (hex):".length()).strip();
            } else if (t.startsWith("* Chain ")) {
                chain = t.substring("* Chain ".length()).strip();
            } else if (t.startsWith("* chain code:")) {
                cc = t.substring("* chain code:".length()).strip();
            } else if (t.startsWith("* private:")) {
                priv = t.substring("* private:".length()).strip();
            } else if (t.startsWith("* public:")) {
                flush(rows, title, alg, seed, chain, cc, priv, t.substring("* public:".length()).strip());
                chain = null;
            }
        }
        return rows;
    }

    private static void flush(List<Slip10Row> rows, String title, Integer alg, String seed,
                              String chain, String cc, String priv, String pub) {
        if (alg == null || chain == null || pub == null) {
            return;
        }
        rows.add(new Slip10Row(title + " " + chain, alg, seed, parseChain(chain), cc, priv, pub));
    }

    private static final Pattern LEVEL = Pattern.compile("(\\d+)(')?");

    static int[] parseChain(String chain) {
        String[] parts = chain.replace("<sub>H</sub>", "'").split("/");
        int[] path = new int[parts.length - 1];
        for (int i = 1; i < parts.length; i++) {
            Matcher m = LEVEL.matcher(parts[i]);
            if (!m.matches()) {
                throw new IllegalArgumentException("bad level " + parts[i] + " in " + chain);
            }
            path[i - 1] = (int) Long.parseLong(m.group(1)) | (m.group(2) != null ? H : 0);
        }
        return path;
    }

    /** A BIP-340 vector row. */
    public record Bip340Row(int index, String secretKey, String publicKey, String aux, String message,
                            String signature, boolean valid) {
    }

    public static List<Bip340Row> bip340() {
        List<Bip340Row> rows = new ArrayList<>();
        String[] lines = resource("bip-0340-test-vectors.csv").split("\r?\n");
        for (int i = 1; i < lines.length; i++) {
            String[] f = lines[i].split(",", -1);
            if (f.length < 7) {
                continue;
            }
            rows.add(new Bip340Row(Integer.parseInt(f[0]), f[1], f[2], f[3], f[4], f[5],
                    f[6].equalsIgnoreCase("TRUE")));
        }
        return rows;
    }

    /** A NIP-06 vector: mnemonic, private key, x-only public key (path m/44'/1237'/0'/0/0). */
    public record Nip06(String mnemonic, String priv, String pub) {
    }

    public static List<Nip06> nip06() {
        List<Nip06> out = new ArrayList<>();
        String m = null;
        String priv = null;
        for (String line : resource("nip-06.md").split("\n")) {
            String t = line.strip().replace("\\", "");
            if (t.startsWith("mnemonic:")) {
                m = t.substring("mnemonic:".length()).strip();
            } else if (t.startsWith("private key (hex):")) {
                priv = t.substring("private key (hex):".length()).strip();
            } else if (t.startsWith("public key (hex):")) {
                out.add(new Nip06(m, priv, t.substring("public key (hex):".length()).strip()));
            }
        }
        return out;
    }
}
