package club.dwdc.keyvault.cmp;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

import club.dwdc.keyvault.core.Alg;
import club.dwdc.keyvault.core.KeyVault;
import club.dwdc.keyvault.core.VaultResult;
import org.bitcoinj.base.BitcoinNetwork;
import org.bitcoinj.crypto.ChildNumber;
import org.bitcoinj.crypto.DeterministicKey;
import org.bitcoinj.crypto.HDKeyDerivation;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import static club.dwdc.keyvault.cmp.Spec.*;
import static org.junit.jupiter.api.Assertions.*;

/**
 * 54.1.3: every key the vault hands out is the key the specifications say,
 * checked against sources outside KeyVault — the published vectors, a
 * second BIP-32 implementation (bitcoinj), and values produced by earlier
 * released versions.
 */
class DerivationOracleTest {

    private static final HexFormat HEX = HexFormat.of();

    static Iterable<KeyVaultFactory> factories() {
        return Factories.all();
    }

    private static byte[] pub(KeyVault v, int alg, int option, int[] path) {
        VaultResult r = v.execute(Alg.fromCode(alg), FN_GET_PUBLIC_KEY, option, null, path);
        assertEquals(OK, r.status(), algName(alg) + " " + pathString(path));
        return r.data();
    }

    /** Every public key and chain code in the walk equals the reference SLIP-10 derivation. */
    @ParameterizedTest(name = "{0}")
    @MethodSource("factories")
    void everyWalkedKeyEqualsTheReference(KeyVaultFactory f) {
        Vaults vaults = new Vaults(f);
        List<String> wrong = new ArrayList<>();
        int checked = 0;
        for (Case c : CaseGenerator.all()) {
            if (c.fn() != FN_GET_PUBLIC_KEY) {
                continue;
            }
            Oracle.Expected e = Oracle.expect(CaseGenerator.seed(c.seed()).seed(),
                    c.alg(), c.fn(), c.option(), c.payload(), c.path());
            if (e.status() != OK) {
                continue;
            }
            VaultResult r = vaults.run(c);
            checked++;
            if (!Arrays.equals(e.data(), r.data()) || !Arrays.equals(e.chainCode(), r.chainCode())) {
                wrong.add(c.toString());
            }
        }
        assertTrue(checked > 100, "only " + checked + " keys checked");
        assertTrue(wrong.isEmpty(), wrong.size() + " keys differ:\n  " + String.join("\n  ", wrong));
    }

    /** A second, independent BIP-32: bitcoinj derives every secp256k1 key of the walk too. */
    @ParameterizedTest(name = "{0}")
    @MethodSource("factories")
    void everySecp256k1KeyEqualsBitcoinj(KeyVaultFactory f) {
        Vaults vaults = new Vaults(f);
        int checked = 0;
        for (Case c : CaseGenerator.all()) {
            if (c.fn() != FN_GET_PUBLIC_KEY || c.alg() != SECP256K1
                    || SpecModel.status(c.alg(), c.fn(), c.option(), c.payload(), c.path()) != OK) {
                continue;
            }
            DeterministicKey k = bitcoinj(CaseGenerator.seed(c.seed()).seed(), c.path());
            VaultResult r = vaults.run(c);
            assertEquals(HEX.formatHex(k.getPubKey()), HEX.formatHex(r.data()), c.toString());
            assertEquals(HEX.formatHex(k.getChainCode()), HEX.formatHex(r.chainCode()), c.toString());
            checked++;
        }
        assertTrue(checked > 50, "only " + checked);
    }

    static DeterministicKey bitcoinj(byte[] seed, int[] path) {
        DeterministicKey k = HDKeyDerivation.createMasterPrivateKey(seed);
        for (int i : path) {
            k = HDKeyDerivation.deriveChildKey(k, new ChildNumber(i));
        }
        return k;
    }

    /**
     * The published SLIP-10 vectors, through execute(). The API refuses paths
     * shorter than five levels, so only each chain's depth-5 row is reachable;
     * the shorter rows check the reference ({@code RefSelfTest}).
     */
    @ParameterizedTest(name = "{0}")
    @MethodSource("factories")
    void slip10DepthFiveRows(KeyVaultFactory f) {
        int checked = 0;
        for (Vectors.Slip10Row row : Vectors.slip10()) {
            if (row.path().length != 5) {
                continue;
            }
            KeyVault v = f.fromSeed(HEX.parseHex(row.seedHex()));
            VaultResult r = v.execute(Alg.fromCode(row.alg()), FN_GET_PUBLIC_KEY, 0, null, row.path());
            assertEquals(OK, r.status(), row.title());
            byte[] published = HEX.parseHex(row.pub());
            byte[] expected = switch (row.alg()) {
                case ED25519 -> Arrays.copyOfRange(published, 1, 33);   // SLIP-10 prints 00 ‖ key
                case P256 -> Curves.NIST.getCurve().decodePoint(published).getEncoded(false);
                default -> published;
            };
            assertEquals(HEX.formatHex(expected), HEX.formatHex(r.data()), row.title());
            assertEquals(row.chainCode(), HEX.formatHex(r.chainCode()), row.title() + " chain code");
            checked++;
        }
        assertEquals(6, checked, "two vectors × three curves have a depth-5 row");
    }

    /** NIP-06, both published vectors, at m/44'/1237'/0'/0/0. */
    @ParameterizedTest(name = "{0}")
    @MethodSource("factories")
    void nip06(KeyVaultFactory f) {
        for (Vectors.Nip06 v : Vectors.nip06()) {
            byte[] p = pub(f.fromMnemonic(v.mnemonic(), ""), SECP256K1, 0, standard(44, NOSTR, 0, 0, 0));
            assertEquals(v.pub(), HEX.formatHex(Arrays.copyOfRange(p, 1, 33)), v.mnemonic());
        }
    }

    /**
     * BIP-39 passphrase: each character's vault, opened from the mnemonic,
     * matches bitcoinj fed the published seed bytes. Carol's passphrase
     * ("TREZOR") is the case that matters.
     */
    @ParameterizedTest(name = "{0}")
    @MethodSource("factories")
    void mnemonicAndPassphraseGiveThePublishedSeed(KeyVaultFactory f) {
        int[] path = ours(NOSTR, mangle(Cast.CAROL.identity()), 0, 0, 0);
        for (Cast.Seed s : Cast.CHARACTERS) {
            DeterministicKey k = bitcoinj(s.seed(), path);
            assertEquals(HEX.formatHex(k.getPubKey()),
                    HEX.formatHex(pub(f.fromMnemonic(s.mnemonic(), s.passphrase()), SECP256K1, 0, path)), s.id());
        }
        KeyVault withoutPassphrase = f.fromMnemonic(Cast.CAROL.mnemonic(), "");
        assertNotEquals(HEX.formatHex(bitcoinj(Cast.CAROL.seed(), path).getPubKey()),
                HEX.formatHex(pub(withoutPassphrase, SECP256K1, 0, path)), "passphrase ignored");
    }

    /**
     * Continuity: values produced by released versions — keyvault's
     * GoldenPathTest (0.6.0 release) and keymaster's UnchangedKeysGoldenTest
     * (keymaster 0.8.1 / keyvault 0.5.0 jars, unchanged since). All Alice.
     */
    @ParameterizedTest(name = "{0}")
    @MethodSource("factories")
    void releasedGoldenValues(KeyVaultFactory f) {
        KeyVault v = f.fromMnemonic(Cast.ALICE.mnemonic(), "");
        int alice = mangle("alice@atlanta.com");

        assertEquals("02c62c24ff183cdbb83d8ebf0e37a634c8c6d6e11cfb5256ac8c129e2f8f899e80",
                HEX.formatHex(pub(v, SECP256K1, 0, ours(NOSTR, 0, 0, 0, 0))));
        assertEquals("e03d1d391def9a1da4a04d31dab798b551d58bd0e2fe885c0afa8f74f853462c",
                HEX.formatHex(pub(v, ED25519, 0, ours(SSH, 0, 0, 0, 0))));
        assertEquals("2b8c399b778b33224e5077bbdf47965547816e5fe0c4d34aa776830a74bc5ab3",
                HEX.formatHex(pub(v, ED25519, 0, ours(SSH, alice, 0, 0, 0))));
        assertEquals("ed8ed5a4c6208544a5973a169b69ed9f7b0c0c119fdde109640056b3e4118970",
                HEX.formatHex(pub(v, ED25519, 0, ours(OPENPGP, alice, 0, 0, 0))));
        assertEquals("75d03b1e63bbf41409d996516bfe632d61bd7df90bba997f64c5cb9513ca0a96",
                HEX.formatHex(pub(v, ED25519, 0, ours(OPENPGP, alice, 0, 1, 0))));
        assertEquals("c6921ad0a88c81de4edc43ea654451c6b3a8239e501e1f04f46e707af0261163",
                HEX.formatHex(pub(v, ED25519, 0, ours(MLS, alice, 0, 0, 0))));
        assertEquals("04c668dd0ec2699cd16e97b2a8a0dc6631b078309c1263757621234186e93db4d7"
                        + "70dbaa62e4036255300087d5c43e872cd6fb242a9f87a80786643da9067a53f6",
                HEX.formatHex(pub(v, P256, 0, ours(X509, alice, 0, X509_TLS_CLIENT, 0))));

        int[] nostrAlice = ours(NOSTR, alice, 0, 0, 0);
        assertEquals("03fa7851825be694a747ec9d93ea0b46be6f36a40af6ec3c5b2682d1dafe59dd12",
                HEX.formatHex(pub(v, SECP256K1, 0, nostrAlice)));
        VaultResult ecdh = v.execute(Alg.SECP256K1, FN_KEY_AGREEMENT, 0,
                pub(v, SECP256K1, 0, ours(NOSTR, mangle("bob@biloxi.com"), 0, 0, 0)), nostrAlice);
        assertEquals("019578d1c12e0cc60bd3ddb0f1e7ce0562101885908c8085d1c6f71d38c70f17", HEX.formatHex(ecdh.data()));
        byte[] hash = new byte[32];
        for (int i = 0; i < 32; i++) {
            hash[i] = (byte) i;
        }
        assertEquals("287eb6a99ccccd05cdb175fe95f18de20e684dfcd33752515398f3734cb08923"
                        + "bdd1b67efdad443ab2288ecf984f66316422f1ae3adbf68f1f8c30eeaddfced4",
                HEX.formatHex(v.execute(Alg.SECP256K1, FN_SIGN, OPT_SECP256K1_SCHNORR, hash, nostrAlice).data()));

        String loginXpub = "xpub6CUGRUonZSQ4TWtTMmzXdrXDtypWKiKrhko4egpiMZbpiaQL2jkwSB1icqYh2cfDfVxdx4df189oLKnC5fSwqPfgyP3hooxujYzAu3fDVmz";
        int[] connector = realmConnector(7, loginXpub);
        VaultResult c = v.execute(Alg.SECP256K1, FN_GET_PUBLIC_KEY, 0, null, connector);
        assertEquals("xpub661MyMwAqRbcGuJ9eAsE2X786RKwgVpp9rhaCFaGUmrEqkE88i3ggV6HiMYs6veJpfd8YT7XkZP5No4Bb4dLpFrxxXkvWehhSiXWBNUcqHb",
                HDKeyDerivation.createMasterPubKeyFromBytes(c.data(), c.chainCode()).serializePubB58(BitcoinNetwork.MAINNET));
        assertEquals("02fa295c84c4d2ecb8d27d28aabcb044ac07652a36bd93d37fdd7720522b57fa43",
                HEX.formatHex(pub(v, SECP256K1, 0, serviceChannel(connector, "ssh", 0))));
        assertEquals("02d85e68ef7468b131cfda4ff205a35b37f6fbd7b2dd57b0bd238ec5d7f8b69b2e",
                HEX.formatHex(pub(v, SECP256K1, 0, serviceChannel(connector, "gpg", 0))));
        assertEquals("028ee241282ba171336195d0bd697f6243a82cf96ca43b4b0df8aca3006c2764fa",
                HEX.formatHex(pub(v, SECP256K1, 0, serviceChannel(connector, "nostr", 0))));
    }

    /** GoldenPathTest's private keys, which the API cannot show, check the reference instead. */
    @org.junit.jupiter.api.Test
    void releasedGoldenPrivateKeysMatchTheReference() {
        byte[] seed = Cast.ALICE.seed();
        int alice = mangle("alice@atlanta.com");
        assertEquals("4f2d32ade6250539bb989a7cffd1d5ec882d16864f502632b6d4f087591f0ee1",
                HEX.formatHex(RefSlip10.derive(seed, SECP256K1, ours(NOSTR, 0, 0, 0, 0)).key()));
        assertEquals("9138aa040b219a14ef56d98c7c587b9bb02a02015c870cf9c2dbfc333a295be0",
                HEX.formatHex(RefSlip10.derive(seed, SECP256K1, new int[]{44 | H, H, H, H, H}).key()));
        assertEquals("24ed19a7ca741bd91b3b16b2460565bf24b08820794b56e6f9bb6367a8806fee",
                HEX.formatHex(RefSlip10.derive(seed, SECP256K1, new int[]{44 | H, H, H, 1 | H, H}).key()));
        assertEquals("2fe7c48331ac7285d35c80c4abad4cfb7a2c08ae0ade7f9a2cd2f3b6f57a5f7f",
                HEX.formatHex(RefSlip10.derive(seed, ED25519, ours(SSH, 0, 0, 0, 0)).key()));
        assertEquals("adca5daa39ba09e4278c01c7a68a19c746f7333fd8fb3f665fb3ee145a1eb340",
                HEX.formatHex(RefSlip10.derive(seed, ED25519, ours(SSH, alice, 0, 0, 0)).key()));
        assertEquals("09642144a5976e197dda2a27934db36d1e0f916b86cdbeb906a02a4854647b08",
                HEX.formatHex(RefSlip10.derive(seed, P256, ours(X509, alice, 0, X509_TLS_CLIENT, 0)).key()));
    }
}
