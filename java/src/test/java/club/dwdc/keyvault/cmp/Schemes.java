package club.dwdc.keyvault.cmp;

import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.EdECPoint;
import java.security.spec.EdECPublicKeySpec;
import java.security.spec.NamedParameterSpec;
import java.util.Arrays;

import org.bitcoinj.base.Sha256Hash;
import org.bitcoinj.crypto.ECKey;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.signers.ECDSASigner;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.bouncycastle.crypto.signers.HMacDSAKCalculator;
import org.bouncycastle.math.ec.ECPoint;

/**
 * Signature schemes for the oracles: producing the expected signature from
 * a private key (deterministic schemes only), and verifying a signature
 * with a library other than the one that made it.
 */
public final class Schemes {

    private Schemes() {
    }

    // ── Expected signatures ──────────────────────────────────────────────

    /** BIP-340 with zero aux (section 5: the software vault signs deterministically). */
    public static byte[] schnorr(byte[] key, byte[] hash) {
        return RefBip340.sign(key, hash, new byte[32]);
    }

    /** secp256k1 ECDSA by bitcoinj (RFC 6979, low-S), as {@code r ‖ s ‖ v}. */
    public static byte[] ecdsaSecp(byte[] key, byte[] hash) {
        ECKey k = ECKey.fromPrivate(key);
        Sha256Hash h = Sha256Hash.wrap(hash);
        ECKey.ECDSASignature sig = k.sign(h);
        byte v = k.findRecoveryId(h, sig);
        return RefBip340.concat(RefSlip10.fixed32(sig.r), RefSlip10.fixed32(sig.s), new byte[]{v});
    }

    /** P-256 ECDSA by Bouncy Castle with RFC 6979 nonces, low-S, as {@code r ‖ s}. */
    public static byte[] ecdsaP256(byte[] key, byte[] hash) {
        var x9 = Curves.NIST;
        ECDomainParameters dom = new ECDomainParameters(x9.getCurve(), x9.getG(), x9.getN(), x9.getH());
        ECDSASigner signer = new ECDSASigner(new HMacDSAKCalculator(new SHA256Digest()));
        signer.init(true, new ECPrivateKeyParameters(new BigInteger(1, key), dom));
        BigInteger[] rs = signer.generateSignature(hash);
        BigInteger s = rs[1];
        if (s.compareTo(x9.getN().shiftRight(1)) > 0) {
            s = x9.getN().subtract(s);
        }
        return RefBip340.concat(RefSlip10.fixed32(rs[0]), RefSlip10.fixed32(s));
    }

    /** Ed25519 by Bouncy Castle (RFC 8032 is deterministic). */
    public static byte[] ed25519(byte[] key, byte[] msg) {
        Ed25519Signer signer = new Ed25519Signer();
        signer.init(true, new Ed25519PrivateKeyParameters(key, 0));
        signer.update(msg, 0, msg.length);
        return signer.generateSignature();
    }

    // ── Independent verification ─────────────────────────────────────────

    /** Ed25519 verify by the JDK (SunEC). */
    public static boolean verifyEd25519(byte[] pub, byte[] msg, byte[] sig) {
        try {
            byte[] le = pub.clone();
            boolean xOdd = (le[31] & 0x80) != 0;
            le[31] &= 0x7F;
            byte[] be = new byte[32];
            for (int i = 0; i < 32; i++) {
                be[i] = le[31 - i];
            }
            var key = KeyFactory.getInstance("Ed25519").generatePublic(
                    new EdECPublicKeySpec(NamedParameterSpec.ED25519, new EdECPoint(xOdd, new BigInteger(1, be))));
            Signature v = Signature.getInstance("Ed25519");
            v.initVerify(key);
            v.update(msg);
            return v.verify(sig);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    /** P-256 ECDSA verify by the JDK, over the 32-byte hash as given. */
    public static boolean verifyP256(byte[] pubUncompressed, byte[] hash, byte[] rs) {
        try {
            AlgorithmParameters ap = AlgorithmParameters.getInstance("EC");
            ap.init(new ECGenParameterSpec("secp256r1"));
            ECParameterSpec spec = ap.getParameterSpec(ECParameterSpec.class);
            ECPoint q = Curves.NIST.getCurve().decodePoint(pubUncompressed).normalize();
            var key = KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(
                    new java.security.spec.ECPoint(q.getAffineXCoord().toBigInteger(), q.getAffineYCoord().toBigInteger()),
                    spec));
            Signature v = Signature.getInstance("NONEwithECDSA");
            v.initVerify(key);
            v.update(hash);
            return v.verify(der(rs));
        } catch (GeneralSecurityException | java.io.IOException e) {
            return false;
        }
    }

    /** secp256k1 ECDSA: bitcoinj verifies {@code r ‖ s}, and {@code v} recovers the public key. */
    public static boolean verifySecpRecover(byte[] pubCompressed, byte[] hash, byte[] rsv) {
        if (rsv.length != 65) {
            return false;
        }
        var sig = new ECKey.ECDSASignature(new BigInteger(1, Arrays.copyOf(rsv, 32)),
                new BigInteger(1, Arrays.copyOfRange(rsv, 32, 64)));
        Sha256Hash h = Sha256Hash.wrap(hash);
        if (!ECKey.verify(hash, sig, pubCompressed)) {
            return false;
        }
        ECKey recovered = ECKey.recoverFromSignature(rsv[64], sig, h, true);
        return recovered != null && Arrays.equals(recovered.getPubKey(), pubCompressed);
    }

    /** Whether {@code s} is in the lower half of the curve order. */
    public static boolean lowS(int alg, byte[] sig) {
        BigInteger s = new BigInteger(1, Arrays.copyOfRange(sig, 32, 64));
        return s.compareTo(Curves.order(alg).shiftRight(1)) <= 0;
    }

    private static byte[] der(byte[] rs) throws java.io.IOException {
        ASN1EncodableVector v = new ASN1EncodableVector();
        v.add(new ASN1Integer(new BigInteger(1, Arrays.copyOf(rs, 32))));
        v.add(new ASN1Integer(new BigInteger(1, Arrays.copyOfRange(rs, 32, 64))));
        return new DERSequence(v).getEncoded();
    }
}
