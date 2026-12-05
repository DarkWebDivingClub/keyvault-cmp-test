package club.dwdc.keyvault.cmp;

import java.util.HexFormat;

/**
 * One call of the API: which seed, and the five parameters of
 * {@code execute(alg, fn, option, payload, path)}. {@code payload} null
 * means "no payload". {@code label} says what the call is about.
 */
public record Case(String seed, int alg, int fn, int option, byte[] payload, int[] path, String label) {

    @Override
    public String toString() {
        return label + " " + seed + " " + Spec.algName(alg) + " fn" + fn + " opt" + option + " "
                + Spec.pathString(path) + " payload="
                + (payload == null ? "null" : payload.length + "B:" + HexFormat.of().formatHex(payload, 0, Math.min(4, payload.length)));
    }
}
