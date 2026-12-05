package club.dwdc.keyvault.cmp;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * KeyVault API 0.6.0 ({@code keyvault/doc/api-0.6.0.md}) written down from
 * the specification, independently of any implementation: the frozen codes,
 * the path fields and the trees. The suite never asks an implementation for
 * these, so a renumbering or a changed path rule shows up as a failure.
 */
public final class Spec {

    private Spec() {
    }

    public static final int H = 0x8000_0000;

    // Section 2/3: alg codes (frozen).
    public static final int SECP256K1 = 0;
    public static final int ED25519 = 1;
    public static final int P256 = 2;
    public static final int RSA = 3;
    public static final int ML_DSA = 4;
    public static final int ML_KEM = 5;
    public static final int[] ALGS = {SECP256K1, ED25519, P256, RSA, ML_DSA, ML_KEM};

    // Section 4: fn codes (frozen).
    public static final int FN_EXPORT = 0;
    public static final int FN_GET_PUBLIC_KEY = 1;
    public static final int FN_SIGN = 2;
    public static final int FN_KEY_AGREEMENT = 3;
    public static final int FN_DECAPSULATE = 4;
    public static final int FN_MUSIG2_NONCE = 16;
    public static final int FN_MUSIG2_SIGN = 17;

    // Section 5: options.
    public static final int OPT_DEFAULT = 0;
    public static final int OPT_SECP256K1_SCHNORR = 0;
    public static final int OPT_SECP256K1_TAPROOT = 1;
    public static final int OPT_SECP256K1_ECDSA = 2;
    public static final int OPT_ED25519_TOR_BLINDED = 1;

    // Section 7: status codes (frozen).
    public static final int OK = 0;
    public static final int ERR_UNSUPPORTED_FUNCTION = 1;
    public static final int ERR_INVALID_PATH = 2;
    public static final int ERR_INVALID_PAYLOAD = 3;
    public static final int ERR_UNSUPPORTED_ALGORITHM = 4;
    public static final int ERR_CRYPTO_FAILURE = 5;

    // Section 6: coin types on the 44' trees.
    public static final int BITCOIN = 0;
    public static final int NOSTR = 1237;
    public static final int SSH = 1238;
    public static final int OPENPGP = 1239;
    public static final int X509 = 1240;
    public static final int WIREGUARD = 1241;
    public static final int MLS = 1242;
    public static final int ETHEREUM = 60;

    // X.509 roles (use' bits 7-0).
    public static final int X509_CA = 0;
    public static final int X509_TLS_SERVER = 1;
    public static final int X509_TLS_CLIENT = 2;
    public static final int X509_CODE_SIGNING = 3;
    public static final int X509_SMIME = 4;
    public static final int X509_SMIME_ENCRYPT = 5;

    /** Section 6, level 3: first 4 bytes of SHA-256(UTF-8 id), {@code & 0x7FFFFFFF}. */
    public static int mangle(String id) {
        byte[] h = sha256(id.getBytes(StandardCharsets.UTF_8));
        int v = ((h[0] & 0xFF) << 24) | ((h[1] & 0xFF) << 16) | ((h[2] & 0xFF) << 8) | (h[3] & 0xFF);
        return v & 0x7FFF_FFFF;
    }

    /** The realm tree's purpose, {@code mangle("keymaster")}; the spec states 0x53C20D30. */
    public static final int KM_PURPOSE = mangle("keymaster");
    /** The realm tree's level 2: scheme version 1. */
    public static final int KM_SCHEME = 1;

    /** Level 4, {@code use'}: bits 30-16 reserved 0, 15-8 variant, 7-0 role. */
    public static int use(int variant, int role) {
        return ((variant & 0xFF) << 8) | (role & 0xFF);
    }

    /** Level 5, {@code cfg'}: bits 30-24 csprng, 23-0 index. */
    public static int cfg(int csprng, int index) {
        return ((csprng & 0x7F) << 24) | (index & 0x00FF_FFFF);
    }

    /** {@code m/44'/coin'/who'/use(variant, role)'/cfg(0, index)'}: our own trees. */
    public static int[] ours(int coin, int who, int variant, int role, int index) {
        return new int[]{44 | H, coin | H, who | H, use(variant, role) | H, cfg(0, index) | H};
    }

    public static int[] ours(int coin, String identity, int variant, int role) {
        return ours(coin, mangle(identity), variant, role, 0);
    }

    /** The realm connector key: {@code m/mangle("keymaster")'/1'/realmId'/use(0,0)'/mangle(loginXpub)'}. */
    public static int[] realmConnector(int realmId, String loginXpub) {
        return new int[]{KM_PURPOSE | H, KM_SCHEME | H, realmId | H, use(0, 0) | H, mangle(loginXpub) | H};
    }

    /** A service channel below a connector: {@code /mangle(type)/seq}, both non-hardened. */
    public static int[] serviceChannel(int[] connector, String type, int seq) {
        int[] p = java.util.Arrays.copyOf(connector, connector.length + 2);
        p[connector.length] = mangle(type);
        p[connector.length + 1] = seq;
        return p;
    }

    /** A standard five-level tree with non-hardened change and index: {@code m/purpose'/coin'/account'/change/index}. */
    public static int[] standard(int purpose, int coin, int account, int change, int index) {
        return new int[]{purpose | H, coin | H, account | H, change, index};
    }

    public static boolean allHardened(int[] path) {
        for (int i : path) {
            if ((i & H) == 0) {
                return false;
            }
        }
        return true;
    }

    public static String pathString(int[] path) {
        StringBuilder sb = new StringBuilder("m");
        for (int i : path) {
            sb.append('/').append(i & 0x7FFF_FFFF);
            if ((i & H) != 0) {
                sb.append('\'');
            }
        }
        return sb.toString();
    }

    public static String algName(int alg) {
        return switch (alg) {
            case SECP256K1 -> "SECP256K1";
            case ED25519 -> "ED25519";
            case P256 -> "P256";
            case RSA -> "RSA";
            case ML_DSA -> "ML_DSA";
            case ML_KEM -> "ML_KEM";
            default -> "alg" + alg;
        };
    }

    static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
