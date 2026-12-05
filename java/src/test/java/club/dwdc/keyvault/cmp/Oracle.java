package club.dwdc.keyvault.cmp;

import static club.dwdc.keyvault.cmp.Spec.*;

/**
 * The result API 0.6.0 prescribes for a call, computed without KeyVault:
 * the status from {@link SpecModel}, and for a call that runs, the bytes
 * from the reference derivation ({@link RefSlip10}) and the scheme oracles
 * ({@link Curves}, {@link Schemes}).
 */
public final class Oracle {

    private Oracle() {
    }

    public record Expected(int status, byte[] data, byte[] chainCode) {
    }

    public static Expected expect(byte[] seed, int alg, int fn, int option, byte[] payload, int[] path) {
        int status = SpecModel.status(alg, fn, option, payload, path);
        if (status != OK) {
            return new Expected(status, null, null);
        }
        RefSlip10.Node node = RefSlip10.derive(seed, alg, path);
        byte[] key = node.key();
        return switch (fn) {
            case FN_GET_PUBLIC_KEY -> new Expected(OK, Curves.publicKey(alg, key), node.chainCode());
            case FN_SIGN -> new Expected(OK, sign(alg, option, key, payload), null);
            case FN_KEY_AGREEMENT -> {
                byte[] secret = agree(alg, key, payload);
                yield secret == null
                        ? new Expected(ERR_CRYPTO_FAILURE, null, null)
                        : new Expected(OK, secret, null);
            }
            default -> throw new IllegalStateException("model let fn " + fn + " through");
        };
    }

    static byte[] sign(int alg, int option, byte[] key, byte[] payload) {
        return switch (alg) {
            case SECP256K1 -> option == OPT_SECP256K1_ECDSA
                    ? Schemes.ecdsaSecp(key, payload)
                    : Schemes.schnorr(key, payload);
            case ED25519 -> Schemes.ed25519(key, payload);
            case P256 -> Schemes.ecdsaP256(key, payload);
            default -> throw new IllegalArgumentException(algName(alg));
        };
    }

    static byte[] agree(int alg, byte[] key, byte[] peer) {
        return switch (alg) {
            case SECP256K1 -> Curves.secpAgree(key, peer);
            case ED25519 -> Curves.x25519Agree(key, peer);
            case P256 -> Curves.p256Agree(key, peer);
            default -> throw new IllegalArgumentException(algName(alg));
        };
    }
}
