package club.dwdc.keyvault.cmp;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static club.dwdc.keyvault.cmp.Spec.*;

/**
 * The tree walk: every path of interest × every alg × fn × option × a set
 * of payloads, for each character of the test cast. Deterministic: the same
 * list, in the same order, on every run.
 *
 * <p>Alice gets every combination, allowed and refused. Bob and Carol get
 * the combinations that run (refusals do not depend on the seed).
 */
public final class CaseGenerator {

    private CaseGenerator() {
    }

    /** The 32-byte digest every hash-signing case signs. */
    public static final byte[] DIGEST = Spec.sha256("keyvault-cmp-test digest".getBytes(StandardCharsets.UTF_8));
    /** The message every Ed25519 case signs. */
    public static final byte[] MESSAGE =
            "Hello, Alice. This is the KeyVault component test.".getBytes(StandardCharsets.UTF_8);

    static final int[] FNS = {FN_EXPORT, FN_GET_PUBLIC_KEY, FN_SIGN, FN_KEY_AGREEMENT, FN_DECAPSULATE,
            15, FN_MUSIG2_NONCE, FN_MUSIG2_SIGN};
    static final int[] OPTIONS = {0, 1, 2, 3};

    /** The paths walked for one character, by label, in a fixed order. */
    public static Map<String, int[]> paths(Cast.Seed s) {
        String id = s.identity();
        int who = mangle(id);
        Map<String, int[]> p = new LinkedHashMap<>();
        p.put("nostr", ours(NOSTR, who, 0, 0, 0));
        p.put("nostr index 1", ours(NOSTR, who, 0, 0, 1));
        p.put("nostr default identity", ours(NOSTR, 0, 0, 0, 0));
        p.put("nostr variant 2", ours(NOSTR, who, 2, 0, 0));
        p.put("nostr nip-06", standard(44, NOSTR, 0, 0, 0));
        p.put("nostr nip-06 change 1", standard(44, NOSTR, 0, 1, 0));
        p.put("ssh", ours(SSH, who, 0, 0, 0));
        p.put("openpgp certify", ours(OPENPGP, who, 0, 0, 0));
        p.put("openpgp sign", ours(OPENPGP, who, 0, 1, 0));
        p.put("openpgp encrypt", ours(OPENPGP, who, 0, 2, 0));
        for (int role = 0; role <= 6; role++) {
            p.put("x509 role " + role, ours(X509, who, 0, role, 0));
        }
        p.put("mls sign", ours(MLS, who, 0, 0, 0));
        p.put("mls hpke", ours(MLS, who, 0, 1, 0));
        p.put("wireguard", ours(WIREGUARD, who, 0, 0, 0));
        int[] connector = realmConnector(7, "xpub-of-" + id);
        p.put("realm connector", connector);
        p.put("realm channel ssh", serviceChannel(connector, "ssh", 0));
        p.put("realm channel nostr", serviceChannel(connector, "nostr", 3));
        p.put("taproot", standard(86, BITCOIN, 0, 0, 0));
        p.put("segwit", standard(84, BITCOIN, 0, 0, 0));
        p.put("bip-49", standard(49, BITCOIN, 0, 0, 0));
        p.put("bip-44 bitcoin", standard(44, BITCOIN, 0, 0, 0));
        p.put("bip-44 bitcoin hardened", new int[]{44 | H, H, H, H, H});
        p.put("ethereum", standard(44, ETHEREUM, 0, 0, 0));
        p.put("unknown purpose hardened", new int[]{1000 | H, 1 | H, who | H, H, H});
        int[] reserved = ours(NOSTR, who, 0, 0, 0);
        reserved[3] |= 1 << 16;
        p.put("nostr use' reserved bit", reserved);
        int[] soft5 = ours(SSH, who, 0, 0, 0);
        soft5[4] &= ~H;
        p.put("ssh cfg non-hardened", soft5);
        p.put("nostr non-hardened coin", new int[]{44 | H, NOSTR, who | H, H, H});
        p.put("six levels", new int[]{44 | H, OPENPGP | H, who | H, H, H, H});
        p.put("four levels", new int[]{44 | H, NOSTR | H, who | H, H});
        p.put("empty", new int[0]);
        return p;
    }

    /** Peer public keys for KEY_AGREEMENT: the peer's key on that alg's agreement path. */
    public static int[] peerPath(int alg, Cast.Seed peer) {
        return switch (alg) {
            case SECP256K1 -> ours(NOSTR, mangle(peer.identity()), 0, 0, 0);
            case ED25519 -> ours(OPENPGP, mangle(peer.identity()), 0, 2, 0);
            case P256 -> ours(X509, mangle(peer.identity()), 0, X509_SMIME, 0);
            default -> throw new IllegalArgumentException(algName(alg));
        };
    }

    /** Payloads for one (alg, fn): well-formed variants first, then a wrong length. */
    static List<byte[]> payloads(int alg, int fn, Cast.Seed peer) {
        List<byte[]> out = new ArrayList<>();
        switch (fn) {
            case FN_GET_PUBLIC_KEY -> {
                out.add(null);
                out.add(new byte[0]);
                out.add(new byte[]{0});
            }
            case FN_SIGN -> {
                if (alg == ED25519) {
                    out.add(MESSAGE);
                    out.add(new byte[0]);
                    out.add(null);
                } else {
                    out.add(DIGEST);
                    out.add(new byte[31]);
                }
            }
            case FN_KEY_AGREEMENT -> {
                switch (alg) {
                    case SECP256K1 -> {
                        byte[] c = peerKey(alg, peer);
                        out.add(java.util.Arrays.copyOfRange(c, 1, 33));
                        out.add(c);
                        out.add(new byte[31]);
                    }
                    case ED25519 -> {
                        out.add(peerKey(alg, peer));
                        out.add(new byte[33]);
                    }
                    case P256 -> {
                        byte[] u = peerKey(alg, peer);
                        out.add(Curves.NIST.getCurve().decodePoint(u).getEncoded(true));
                        out.add(u);
                        out.add(new byte[64]);
                    }
                    default -> out.add(DIGEST);
                }
            }
            default -> out.add(DIGEST);
        }
        return out;
    }

    /**
     * The peer's public key as a caller would send it: SECP256K1 compressed,
     * ED25519 the X25519 public key, P256 uncompressed. Computed by the
     * oracle from the peer's seed, never asked of the vault under test.
     */
    public static byte[] peerKey(int alg, Cast.Seed peer) {
        byte[] key = RefSlip10.derive(peer.seed(), alg, peerPath(alg, peer)).key();
        return alg == ED25519 ? Curves.x25519Public(key) : Curves.publicKey(alg, key);
    }

    /** All cases for all characters. */
    public static List<Case> all() {
        List<Case> cases = new ArrayList<>();
        for (Cast.Seed s : Cast.CHARACTERS) {
            cases.addAll(forSeed(s, s == Cast.ALICE));
        }
        return cases;
    }

    static List<Case> forSeed(Cast.Seed s, boolean includeRefusals) {
        List<Case> cases = new ArrayList<>();
        Cast.Seed peer = Cast.peerOf(s);
        for (var e : paths(s).entrySet()) {
            for (int alg : ALGS) {
                for (int fn : FNS) {
                    boolean reservedAlg = alg != SECP256K1 && alg != ED25519 && alg != P256;
                    List<byte[]> pls = reservedAlg ? List.of(DIGEST) : payloads(alg, fn, peer);
                    for (int option : OPTIONS) {
                        for (byte[] pl : pls) {
                            Case c = new Case(s.id(), alg, fn, option, pl, e.getValue(), e.getKey());
                            if (includeRefusals || SpecModel.status(alg, fn, option, pl, c.path()) == OK) {
                                cases.add(c);
                            }
                        }
                    }
                }
            }
        }
        return cases;
    }

    public static Cast.Seed seed(String id) {
        return switch (id) {
            case "alice" -> Cast.ALICE;
            case "bob" -> Cast.BOB;
            case "carol" -> Cast.CAROL;
            default -> throw new IllegalArgumentException(id);
        };
    }
}
