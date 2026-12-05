package club.dwdc.keyvault.cmp;

import java.util.HexFormat;
import java.util.List;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;

/**
 * Seeds. The characters are the test cast's ({@code keymaster-wks/wow/test-cast.md});
 * the vectors are the published specifications' own seeds.
 */
public final class Cast {

    private Cast() {
    }

    /**
     * A seed: either a BIP-39 mnemonic (plus passphrase) or a raw binary seed.
     * {@code seedHex} is the expected binary seed, from the published source
     * where there is one.
     */
    public record Seed(String id, String mnemonic, String passphrase, String seedHex,
                       String identity, String source) {

        public byte[] seed() {
            return HexFormat.of().parseHex(seedHex);
        }

        public boolean hasMnemonic() {
            return mnemonic != null;
        }
    }

    public static final Seed ALICE = new Seed("alice",
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", "",
            "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc1"
                    + "9a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4",
            "alice@atlanta.com", "BIP-84 test vectors");

    public static final Seed BOB = new Seed("bob",
            "legal winner thank year wave sausage worth useful legal winner thank yellow", "",
            "878386efb78845b3355bd15ea4d39ef97d179cb712b77d5c12b6be415fffeffe"
                    + "5f377ba02bf3f8544ab800b955e51fbff09828f682052a20faa6addbbddfb096",
            "bob@biloxi.com", "computed (PBKDF2); Trezor publishes this mnemonic only with TREZOR");

    public static final Seed CAROL = new Seed("carol",
            "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote",
            "TREZOR",
            "dd48c104698c30cfe2b6142103248622fb7bb0ff692eebb00089b32d22484e16"
                    + "13912f0a5b694407be899ffd31ed3992c456cdf60f5d4564b8ba3f05a69890ad",
            "carol@chicago.com", "Trezor BIP-39 test vectors");

    /** The characters, in a fixed order. */
    public static final List<Seed> CHARACTERS = List.of(ALICE, BOB, CAROL);

    /** The published vectors' own seeds, opened from the binary seed (SLIP-10) or the mnemonic (NIP-06). */
    public static final Seed SLIP10_TV1 = new Seed("slip10-tv1", null, null,
            "000102030405060708090a0b0c0d0e0f", null, "SLIP-10 test vector 1");
    public static final Seed SLIP10_TV2 = new Seed("slip10-tv2", null, null,
            "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a2"
                    + "9f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542", null, "SLIP-10 test vector 2");

    /** Every seed the core uses, characters first. */
    public static List<Seed> all() {
        List<Seed> out = new java.util.ArrayList<>(CHARACTERS);
        out.add(SLIP10_TV1);
        out.add(SLIP10_TV2);
        int i = 1;
        for (Vectors.Nip06 v : Vectors.nip06()) {
            out.add(new Seed("nip06-" + i++, v.mnemonic(), "",
                    java.util.HexFormat.of().formatHex(bip39Seed(v.mnemonic(), "")), null, "NIP-06 test vector"));
        }
        return out;
    }

    /** Who each character agrees keys with. */
    public static Seed peerOf(Seed s) {
        return s == ALICE ? BOB : ALICE;
    }

    /** BIP-39 mnemonic to seed, from the BIP: PBKDF2-HMAC-SHA512, 2048 rounds, salt "mnemonic" + passphrase. */
    public static byte[] bip39Seed(String mnemonic, String passphrase) {
        try {
            PBEKeySpec spec = new PBEKeySpec(mnemonic.toCharArray(),
                    ("mnemonic" + passphrase).getBytes(StandardCharsets.UTF_8), 2048, 512);
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512").generateSecret(spec).getEncoded();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
