package club.dwdc.keyvault.cmp;

import static club.dwdc.keyvault.cmp.Spec.*;

/**
 * The status API 0.6.0 prescribes for a call, from the specification alone:
 * the check order of section 7, the options of section 5 and the binding
 * check of section 6. {@link #OK} means "the operation runs"; whether it
 * then fails (an invalid peer point) is the oracle's business.
 *
 * <p>Where the specification leaves a reading open, the interpretation is
 * stated in a comment marked INTERPRETATION and listed in the README.
 */
public final class SpecModel {

    private SpecModel() {
    }

    public static int status(int alg, int fn, int option, byte[] payload, int[] path) {
        // Section 7, in order.
        if (path.length < 5) {
            return ERR_INVALID_PATH;
        }
        if (alg != SECP256K1 && alg != ED25519 && alg != P256) {
            return ERR_UNSUPPORTED_ALGORITHM;
        }
        if (fn == FN_EXPORT) {
            return allHardened(path) ? ERR_UNSUPPORTED_ALGORITHM : ERR_INVALID_PATH;
        }
        if (fn != FN_GET_PUBLIC_KEY && fn != FN_SIGN && fn != FN_KEY_AGREEMENT) {
            return ERR_UNSUPPORTED_FUNCTION;
        }
        if (!optionImplemented(alg, fn, option)) {
            return ERR_UNSUPPORTED_ALGORITHM;
        }
        if (!binding(alg, fn, option, path)) {
            return ERR_INVALID_PATH;
        }
        if (alg == ED25519 && !allHardened(path)) {
            return ERR_INVALID_PATH;
        }
        if (!payloadLengthOk(alg, fn, payload)) {
            return ERR_INVALID_PAYLOAD;
        }
        return OK;
    }

    /**
     * Section 5: the options enumerated per (alg, fn), without the reserved
     * ones (Taproot, Tor blinding).
     *
     * <p>INTERPRETATION: GET_PUBLIC_KEY "takes the option of the scheme the
     * key is for", so it accepts exactly the implemented schemes of its alg;
     * a reserved scheme's key (Taproot, option 1) cannot be read in 0.6.0.
     */
    static boolean optionImplemented(int alg, int fn, int option) {
        return switch (alg) {
            case SECP256K1 -> fn == FN_KEY_AGREEMENT
                    ? option == OPT_DEFAULT
                    : option == OPT_SECP256K1_SCHNORR || option == OPT_SECP256K1_ECDSA;
            case ED25519, P256 -> option == OPT_DEFAULT;
            default -> false;
        };
    }

    /**
     * Section 5, payload layouts.
     *
     * <p>INTERPRETATION: GET_PUBLIC_KEY's "empty" payload may be given as
     * null or as zero bytes. For SIGN and KEY_AGREEMENT a null payload is a
     * missing payload (INVALID_PAYLOAD); an Ed25519 message may be empty.
     */
    static boolean payloadLengthOk(int alg, int fn, byte[] payload) {
        int len = payload == null ? -1 : payload.length;
        return switch (fn) {
            case FN_GET_PUBLIC_KEY -> len <= 0;
            case FN_SIGN -> alg == ED25519 ? len >= 0 : len == 32;
            case FN_KEY_AGREEMENT -> switch (alg) {
                case SECP256K1 -> len == 32 || len == 33;
                case ED25519 -> len == 32;
                case P256 -> len == 33 || len == 65;
                default -> false;
            };
            default -> false;
        };
    }

    // ── Section 6: binding check ─────────────────────────────────────────

    private static final int[] SIGN_ONLY = {FN_GET_PUBLIC_KEY, FN_SIGN};
    private static final int[] SIGN_AND_AGREE = {FN_GET_PUBLIC_KEY, FN_SIGN, FN_KEY_AGREEMENT};
    private static final int[] AGREE_ONLY = {FN_GET_PUBLIC_KEY, FN_KEY_AGREEMENT};

    private enum Shape { OURS, NOSTR, X509, STANDARD }

    private record Row(int purpose, int level2, int[][] pairs, int[] fns, Shape shape) {
        boolean matches(int[] path) {
            return path[0] == (purpose | H) && path[1] == (level2 | H);
        }
    }

    private static final Row[] ROWS = {
            new Row(44, NOSTR, new int[][]{{SECP256K1, 0}}, SIGN_AND_AGREE, Shape.NOSTR),
            new Row(44, SSH, new int[][]{{ED25519, 0}, {P256, 0}}, SIGN_ONLY, Shape.OURS),
            new Row(44, OPENPGP, new int[][]{{ED25519, 0}}, SIGN_AND_AGREE, Shape.OURS),
            new Row(44, X509, new int[][]{{P256, 0}}, null, Shape.X509),
            new Row(44, MLS, new int[][]{{ED25519, 0}, {P256, 0}}, SIGN_AND_AGREE, Shape.OURS),
            new Row(KM_PURPOSE, KM_SCHEME, new int[][]{{SECP256K1, 0}}, SIGN_AND_AGREE, Shape.OURS),
            new Row(86, 0, new int[][]{{SECP256K1, OPT_SECP256K1_TAPROOT}}, SIGN_ONLY, Shape.STANDARD),
            new Row(84, 0, new int[][]{{SECP256K1, OPT_SECP256K1_ECDSA}}, SIGN_ONLY, Shape.STANDARD),
    };

    /** Whether the path matches a row of the binding table (a "known prefix"). */
    public static boolean knownPrefix(int[] path) {
        for (Row row : ROWS) {
            if (path.length >= 2 && row.matches(path)) {
                return true;
            }
        }
        return false;
    }

    static boolean binding(int alg, int fn, int option, int[] path) {
        for (Row row : ROWS) {
            if (!row.matches(path)) {
                continue;
            }
            boolean pairOk = false;
            for (int[] pair : row.pairs) {
                pairOk |= pair[0] == alg && pair[1] == option;
            }
            if (!pairOk) {
                return false;
            }
            return switch (row.shape) {
                case STANDARD -> contains(row.fns, fn);
                case OURS -> contains(row.fns, fn) && oursUse(path, option);
                case NOSTR -> contains(row.fns, fn) && (nip06(path) || oursUse(path, option));
                case X509 -> oursUse(path, option) && contains(x509Fns(path[3] & 0xFF), fn);
            };
        }
        return true; // unknown prefix: the caller's choice
    }

    /** Our trees: first five levels hardened, use' bits 30-16 zero, variant = option. */
    private static boolean oursUse(int[] path, int option) {
        for (int i = 0; i < 5; i++) {
            if ((path[i] & H) == 0) {
                return false;
            }
        }
        int use = path[3] & 0x7FFF_FFFF;
        return (use >>> 16) == 0 && ((use >>> 8) & 0xFF) == option;
    }

    /** NIP-06: {@code m/44'/1237'/account'/0/i}, levels 4 and 5 non-hardened, change 0. */
    private static boolean nip06(int[] path) {
        return path.length == 5 && (path[2] & H) != 0 && path[3] == 0 && (path[4] & H) == 0;
    }

    private static int[] x509Fns(int role) {
        return switch (role) {
            case X509_CA, X509_TLS_SERVER, X509_TLS_CLIENT, X509_CODE_SIGNING -> SIGN_ONLY;
            case X509_SMIME -> SIGN_AND_AGREE;
            case X509_SMIME_ENCRYPT -> AGREE_ONLY;
            default -> new int[0];
        };
    }

    private static boolean contains(int[] set, int v) {
        for (int x : set) {
            if (x == v) {
                return true;
            }
        }
        return false;
    }
}
