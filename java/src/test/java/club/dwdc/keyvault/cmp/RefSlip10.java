package club.dwdc.keyvault.cmp;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import static club.dwdc.keyvault.cmp.Spec.*;

/**
 * SLIP-10 written from {@code slip-0010.md}, for the oracles. It shares no
 * code with any KeyVault implementation and is itself checked against every
 * published SLIP-10 row ({@code RefSelfTest}).
 */
public final class RefSlip10 {

    private RefSlip10() {
    }

    public record Node(byte[] key, byte[] chainCode) {
    }

    public static String label(int alg) {
        return switch (alg) {
            case SECP256K1 -> "Bitcoin seed";
            case ED25519 -> "ed25519 seed";
            case P256 -> "Nist256p1 seed";
            default -> throw new IllegalArgumentException("no SLIP-10 root for " + algName(alg));
        };
    }

    /** The node at {@code path} under the root of {@code alg}. */
    public static Node derive(byte[] seed, int alg, int[] path) {
        BigInteger n = alg == ED25519 ? null : Curves.order(alg);
        byte[] labelBytes = label(alg).getBytes(StandardCharsets.US_ASCII);

        // Master key generation; Weierstrass curves retry while IL is 0 or >= n.
        byte[] i = hmac(labelBytes, seed);
        while (n != null && !validScalar(Arrays.copyOf(i, 32), n)) {
            i = hmac(labelBytes, i);
        }
        Node node = split(i);

        for (int index : path) {
            node = child(alg, n, node, index);
        }
        return node;
    }

    private static Node child(int alg, BigInteger n, Node parent, int index) {
        boolean hardened = (index & H) != 0;
        ByteBuffer data = ByteBuffer.allocate(37);
        if (hardened) {
            data.put((byte) 0).put(parent.key);
        } else if (n == null) {
            throw new IllegalArgumentException("ed25519 has no non-hardened derivation");
        } else {
            data.put(Curves.compressed(alg, parent.key));
        }
        data.putInt(index);
        byte[] i = hmac(parent.chainCode, data.array());
        if (n == null) {
            return split(i);
        }
        BigInteger k = new BigInteger(1, parent.key);
        while (true) {
            BigInteger il = new BigInteger(1, Arrays.copyOf(i, 32));
            BigInteger child = il.add(k).mod(n);
            if (il.compareTo(n) < 0 && child.signum() != 0) {
                return new Node(fixed32(child), Arrays.copyOfRange(i, 32, 64));
            }
            ByteBuffer retry = ByteBuffer.allocate(37);
            retry.put((byte) 1).put(i, 32, 32).putInt(index);
            i = hmac(parent.chainCode, retry.array());
        }
    }

    private static boolean validScalar(byte[] il, BigInteger n) {
        BigInteger v = new BigInteger(1, il);
        return v.signum() != 0 && v.compareTo(n) < 0;
    }

    private static Node split(byte[] i) {
        return new Node(Arrays.copyOf(i, 32), Arrays.copyOfRange(i, 32, 64));
    }

    static byte[] fixed32(BigInteger v) {
        byte[] b = v.toByteArray();
        byte[] out = new byte[32];
        int len = Math.min(b.length, 32);
        System.arraycopy(b, b.length - len, out, 32 - len, len);
        return out;
    }

    static byte[] hmac(byte[] key, byte[] data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA512");
            mac.init(new SecretKeySpec(key, "HmacSHA512"));
            return mac.doFinal(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
