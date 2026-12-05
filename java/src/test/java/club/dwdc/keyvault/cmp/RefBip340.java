package club.dwdc.keyvault.cmp;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

import org.bouncycastle.math.ec.ECPoint;

/**
 * BIP-340 Schnorr signing and verification, written from the BIP for the
 * oracles and checked against {@code bip-0340-test-vectors.csv}
 * ({@code RefSelfTest}).
 */
public final class RefBip340 {

    private RefBip340() {
    }

    private static final BigInteger N = Curves.SECP.getN();
    private static final BigInteger P = Curves.SECP.getCurve().getField().getCharacteristic();
    private static final ECPoint G = Curves.SECP.getG();

    public static byte[] sign(byte[] secretKey, byte[] msg, byte[] aux) {
        BigInteger d0 = new BigInteger(1, secretKey);
        if (d0.signum() == 0 || d0.compareTo(N) >= 0) {
            throw new IllegalArgumentException("secret key out of range");
        }
        ECPoint p = G.multiply(d0).normalize();
        BigInteger d = hasEvenY(p) ? d0 : N.subtract(d0);
        byte[] px = bytes(p.getAffineXCoord().toBigInteger());
        byte[] t = xor(bytes(d), taggedHash("BIP0340/aux", aux));
        BigInteger k0 = new BigInteger(1, taggedHash("BIP0340/nonce", concat(t, px, msg))).mod(N);
        if (k0.signum() == 0) {
            throw new IllegalStateException("k' = 0");
        }
        ECPoint r = G.multiply(k0).normalize();
        BigInteger k = hasEvenY(r) ? k0 : N.subtract(k0);
        byte[] rx = bytes(r.getAffineXCoord().toBigInteger());
        BigInteger e = new BigInteger(1, taggedHash("BIP0340/challenge", concat(rx, px, msg))).mod(N);
        return concat(rx, bytes(k.add(e.multiply(d)).mod(N)));
    }

    public static boolean verify(byte[] pubX, byte[] msg, byte[] sig) {
        if (pubX.length != 32 || sig.length != 64) {
            return false;
        }
        ECPoint p = liftX(new BigInteger(1, pubX));
        if (p == null) {
            return false;
        }
        BigInteger r = new BigInteger(1, Arrays.copyOf(sig, 32));
        BigInteger s = new BigInteger(1, Arrays.copyOfRange(sig, 32, 64));
        if (r.compareTo(P) >= 0 || s.compareTo(N) >= 0) {
            return false;
        }
        BigInteger e = new BigInteger(1, taggedHash("BIP0340/challenge",
                concat(Arrays.copyOf(sig, 32), pubX, msg))).mod(N);
        ECPoint rr = G.multiply(s).add(p.multiply(N.subtract(e))).normalize();
        return !rr.isInfinity() && hasEvenY(rr) && rr.getAffineXCoord().toBigInteger().equals(r);
    }

    /** The x-only public key of a secret key. */
    public static byte[] xOnly(byte[] secretKey) {
        return bytes(G.multiply(new BigInteger(1, secretKey)).normalize().getAffineXCoord().toBigInteger());
    }

    static ECPoint liftX(BigInteger x) {
        if (x.compareTo(P) >= 0) {
            return null;
        }
        BigInteger c = x.modPow(BigInteger.valueOf(3), P).add(BigInteger.valueOf(7)).mod(P);
        BigInteger y = c.modPow(P.add(BigInteger.ONE).shiftRight(2), P);
        if (!y.modPow(BigInteger.TWO, P).equals(c)) {
            return null;
        }
        if (y.testBit(0)) {
            y = P.subtract(y);
        }
        return Curves.SECP.getCurve().createPoint(x, y).normalize();
    }

    private static boolean hasEvenY(ECPoint p) {
        return !p.getAffineYCoord().toBigInteger().testBit(0);
    }

    static byte[] taggedHash(String tag, byte[] data) {
        try {
            MessageDigest sha = MessageDigest.getInstance("SHA-256");
            byte[] t = sha.digest(tag.getBytes(StandardCharsets.UTF_8));
            sha.update(t);
            sha.update(t);
            return sha.digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] bytes(BigInteger v) {
        return RefSlip10.fixed32(v);
    }

    private static byte[] xor(byte[] a, byte[] b) {
        byte[] out = new byte[a.length];
        for (int i = 0; i < a.length; i++) {
            out[i] = (byte) (a[i] ^ b[i]);
        }
        return out;
    }

    static byte[] concat(byte[]... parts) {
        int len = 0;
        for (byte[] p : parts) {
            len += p.length;
        }
        byte[] out = new byte[len];
        int off = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, out, off, p.length);
            off += p.length;
        }
        return out;
    }
}
