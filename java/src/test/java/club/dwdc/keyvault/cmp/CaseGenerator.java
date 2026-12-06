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
        for (Cast.Seed s : SEEDS) {
            if (s.id().equals(id)) {
                return s;
            }
        }
        throw new IllegalArgumentException(id);
    }

    private static final List<Cast.Seed> SEEDS = Cast.all();

    /**
     * Calls beyond the walk that the core also pins: the published vectors
     * through the API, the values released versions produced, and invalid
     * peer points.
     */
    public static List<Case> extras() {
        List<Case> out = new ArrayList<>();
        for (Vectors.Slip10Row row : Vectors.slip10()) {
            if (row.path().length == 5) {
                String id = row.seedHex().startsWith("0001") ? "slip10-tv1" : "slip10-tv2";
                out.add(new Case(id, row.alg(), FN_GET_PUBLIC_KEY, 0, null, row.path(), "slip-10 " + row.title()));
            }
        }
        for (int i = 1; i <= 2; i++) {
            out.add(new Case("nip06-" + i, SECP256K1, FN_GET_PUBLIC_KEY, 0, null, standard(44, NOSTR, 0, 0, 0),
                    "nip-06 vector " + i));
        }
        String loginXpub = "xpub6CUGRUonZSQ4TWtTMmzXdrXDtypWKiKrhko4egpiMZbpiaQL2jkwSB1icqYh2cfDfVxdx4df189oLKnC5fSwqPfgyP3hooxujYzAu3fDVmz";
        int[] connector = realmConnector(7, loginXpub);
        out.add(new Case("alice", SECP256K1, FN_GET_PUBLIC_KEY, 0, null, connector, "golden realm connector"));
        for (String type : new String[]{"ssh", "gpg", "nostr"}) {
            out.add(new Case("alice", SECP256K1, FN_GET_PUBLIC_KEY, 0, null, serviceChannel(connector, type, 0),
                    "golden realm channel " + type));
        }
        byte[] counting = new byte[32];
        for (int i = 0; i < 32; i++) {
            counting[i] = (byte) i;
        }
        int alice = mangle("alice@atlanta.com");
        out.add(new Case("alice", SECP256K1, FN_SIGN, OPT_SECP256K1_SCHNORR, counting,
                ours(NOSTR, alice, 0, 0, 0), "golden schnorr"));
        out.add(new Case("alice", ED25519, FN_GET_PUBLIC_KEY, 0, null, ours(SSH, 0, 0, 0, 0), "golden ssh default"));

        int[] smime = ours(X509, alice, 0, X509_SMIME, 0);
        byte[] offCurve = Curves.NIST.getG().getEncoded(false).clone();
        offCurve[64] ^= 1;
        out.add(new Case("alice", P256, FN_KEY_AGREEMENT, 0, offCurve, smime, "invalid point p-256 off curve"));
        byte[] badPrefix = Curves.NIST.getG().getEncoded(true).clone();
        badPrefix[0] = 5;
        out.add(new Case("alice", P256, FN_KEY_AGREEMENT, 0, badPrefix, smime, "invalid point p-256 prefix"));
        byte[] noPoint = new byte[32];
        noPoint[31] = 5;
        out.add(new Case("alice", SECP256K1, FN_KEY_AGREEMENT, 0, noPoint, ours(NOSTR, alice, 0, 0, 0),
                "invalid point secp256k1 x-only"));
        byte[] prefix04 = new byte[33];
        prefix04[0] = 4;
        out.add(new Case("alice", SECP256K1, FN_KEY_AGREEMENT, 0, prefix04, ours(NOSTR, alice, 0, 0, 0),
                "invalid point secp256k1 prefix"));
        out.add(new Case("alice", ED25519, FN_KEY_AGREEMENT, 0, new byte[32], ours(OPENPGP, alice, 0, 2, 0),
                "invalid point x25519 u=0"));
        // SEC1 tag 0x05 ("compact" in some libraries) is not an encoding the API accepts.
        byte[] compact = Curves.SECP.getG().getEncoded(true).clone();
        compact[0] = 5;
        out.add(new Case("alice", SECP256K1, FN_KEY_AGREEMENT, 0, compact, ours(NOSTR, alice, 0, 0, 0),
                "invalid point secp256k1 tag 05"));
        // Every tag byte on a valid point: only 02/03 (33 bytes) and 04 (65,
        // P-256 only) are encodings the API takes. Catches the compact (05)
        // and hybrid (06/07) forms some libraries accept, and any other.
        byte[] secpG = Curves.SECP.getG().getEncoded(true);
        byte[] nistG33 = Curves.NIST.getG().getEncoded(true);
        byte[] nistG65 = Curves.NIST.getG().getEncoded(false);
        for (int tag = 0; tag < 256; tag++) {
            String t = String.format("%02x", tag);
            out.add(new Case("alice", SECP256K1, FN_KEY_AGREEMENT, 0, retag(secpG, tag), ours(NOSTR, alice, 0, 0, 0),
                    "peer tag " + t + " secp256k1 33"));
            out.add(new Case("alice", P256, FN_KEY_AGREEMENT, 0, retag(nistG33, tag), smime,
                    "peer tag " + t + " p-256 33"));
            out.add(new Case("alice", P256, FN_KEY_AGREEMENT, 0, retag(nistG65, tag), smime,
                    "peer tag " + t + " p-256 65"));
        }
        return out;
    }

    /** Everything the core holds: the walk, then the extras. */
    public static List<Case> core() {
        List<Case> out = new ArrayList<>(all());
        out.addAll(extras());
        return out;
    }

    private static byte[] retag(byte[] point, int tag) {
        byte[] p = point.clone();
        p[0] = (byte) tag;
        return p;
    }
}
