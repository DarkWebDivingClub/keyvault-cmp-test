package club.dwdc.keyvault.cmp;

import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPrivateKeySpec;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.NamedParameterSpec;
import java.security.spec.XECPrivateKeySpec;
import java.security.spec.XECPublicKeySpec;
import java.util.Arrays;
import javax.crypto.KeyAgreement;

import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.math.ec.ECPoint;

import static club.dwdc.keyvault.cmp.Spec.*;

/**
 * Curve arithmetic for the oracles. Point arithmetic is Bouncy Castle's;
 * X25519, P-256 ECDH and the verifiers in {@code Schemes} use the JDK's
 * own providers (SunEC), which KeyVault does not use.
 */
public final class Curves {

    private Curves() {
    }

    static final X9ECParameters SECP = CustomNamedCurves.getByName("secp256k1");
    static final X9ECParameters NIST = CustomNamedCurves.getByName("secp256r1");

    static X9ECParameters params(int alg) {
        return switch (alg) {
            case SECP256K1 -> SECP;
            case P256 -> NIST;
            default -> throw new IllegalArgumentException(algName(alg));
        };
    }

    static BigInteger order(int alg) {
        return params(alg).getN();
    }

    static ECPoint point(int alg, byte[] key) {
        return params(alg).getG().multiply(new BigInteger(1, key)).normalize();
    }

    static byte[] compressed(int alg, byte[] key) {
        return point(alg, key).getEncoded(true);
    }

    /** Section 4: SECP256K1 33-byte compressed, ED25519 32 bytes, P256 65-byte uncompressed. */
    public static byte[] publicKey(int alg, byte[] key) {
        return switch (alg) {
            case SECP256K1 -> point(alg, key).getEncoded(true);
            case P256 -> point(alg, key).getEncoded(false);
            case ED25519 -> new Ed25519PrivateKeyParameters(key, 0).generatePublicKey().getEncoded();
            default -> throw new IllegalArgumentException(algName(alg));
        };
    }

    /** Section 3: the X25519 private scalar is SHA-512 of the Ed25519 seed, first 32 bytes (clamped by X25519). */
    public static byte[] x25519Scalar(byte[] edKey) {
        try {
            return Arrays.copyOf(MessageDigest.getInstance("SHA-512").digest(edKey), 32);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** X25519 public key of an Ed25519 seed, by the JDK's XDH. */
    public static byte[] x25519Public(byte[] edKey) {
        try {
            KeyFactory kf = KeyFactory.getInstance("XDH");
            var priv = kf.generatePrivate(new XECPrivateKeySpec(NamedParameterSpec.X25519, x25519Scalar(edKey)));
            // u = X25519(k, 9): agree with the base point.
            byte[] nine = new byte[32];
            nine[0] = 9;
            return x25519(priv, nine);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** X25519(scalar of edKey, peer u), or null if the JDK refuses (e.g. a small-order point). */
    public static byte[] x25519Agree(byte[] edKey, byte[] peerU) {
        try {
            KeyFactory kf = KeyFactory.getInstance("XDH");
            return x25519(kf.generatePrivate(new XECPrivateKeySpec(NamedParameterSpec.X25519, x25519Scalar(edKey))),
                    peerU);
        } catch (GeneralSecurityException e) {
            return null;
        }
    }

    private static byte[] x25519(java.security.PrivateKey priv, byte[] peerU) throws GeneralSecurityException {
        byte[] le = peerU.clone();
        le[31] &= 0x7F;
        byte[] be = new byte[32];
        for (int i = 0; i < 32; i++) {
            be[i] = le[31 - i];
        }
        KeyFactory kf = KeyFactory.getInstance("XDH");
        var pub = kf.generatePublic(new XECPublicKeySpec(NamedParameterSpec.X25519, new BigInteger(1, be)));
        KeyAgreement ka = KeyAgreement.getInstance("XDH");
        ka.init(priv);
        ka.doPhase(pub, true);
        return ka.generateSecret();
    }

    /** P-256 ECDH by the JDK, x-coordinate; null if the peer point is not on the curve. */
    /**
     * API 0.6.0 section 5: a peer key is SEC1 compressed (33 bytes, tag 02 or
     * 03) or uncompressed (65 bytes, tag 04). Checked here, not left to Bouncy
     * Castle's decodePoint, which also takes X9.62 hybrid (06, 07).
     */
    static boolean sec1TagOk(byte[] peer) {
        return (peer.length == 33 && (peer[0] == 2 || peer[0] == 3))
                || (peer.length == 65 && peer[0] == 4);
    }

    public static byte[] p256Agree(byte[] key, byte[] peer) {
        if (!sec1TagOk(peer)) {
            return null;
        }
        ECPoint q;
        try {
            q = NIST.getCurve().decodePoint(peer).normalize();
        } catch (RuntimeException e) {
            return null;
        }
        try {
            AlgorithmParameters ap = AlgorithmParameters.getInstance("EC");
            ap.init(new ECGenParameterSpec("secp256r1"));
            ECParameterSpec spec = ap.getParameterSpec(ECParameterSpec.class);
            KeyFactory kf = KeyFactory.getInstance("EC");
            var priv = kf.generatePrivate(new ECPrivateKeySpec(new BigInteger(1, key), spec));
            var pub = kf.generatePublic(new ECPublicKeySpec(new java.security.spec.ECPoint(
                    q.getAffineXCoord().toBigInteger(), q.getAffineYCoord().toBigInteger()), spec));
            KeyAgreement ka = KeyAgreement.getInstance("ECDH");
            ka.init(priv);
            ka.doPhase(pub, true);
            return ka.generateSecret();
        } catch (GeneralSecurityException e) {
            return null;
        }
    }

    /** secp256k1 ECDH, x-coordinate. Peer: 32 bytes x-only (even y) or 33 compressed; null if invalid. */
    public static byte[] secpAgree(byte[] key, byte[] peer) {
        byte[] enc = peer;
        if (peer.length == 32) {
            enc = new byte[33];
            enc[0] = 2;
            System.arraycopy(peer, 0, enc, 1, 32);
        }
        if (!sec1TagOk(enc)) {
            return null;
        }
        try {
            ECPoint q = SECP.getCurve().decodePoint(enc);
            ECPoint s = q.multiply(new BigInteger(1, key)).normalize();
            if (s.isInfinity()) {
                return null;
            }
            return RefSlip10.fixed32(s.getAffineXCoord().toBigInteger());
        } catch (RuntimeException e) {
            return null;
        }
    }
}
