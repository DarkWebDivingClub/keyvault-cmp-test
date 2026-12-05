package club.dwdc.keyvault.cmp;

import java.util.HexFormat;
import java.util.List;

import org.junit.jupiter.api.Test;

import static club.dwdc.keyvault.cmp.Spec.*;
import static org.junit.jupiter.api.Assertions.*;

/**
 * The oracles are only worth something if they are right. This checks the
 * suite's own reference code against the published vectors, before any
 * KeyVault result is compared with it. No KeyVault code is involved.
 */
class RefSelfTest {

    private static final HexFormat HEX = HexFormat.of();

    @Test
    void slip10EveryPublishedRow() {
        List<Vectors.Slip10Row> rows = Vectors.slip10();
        assertTrue(rows.size() >= 36, "parsed " + rows.size() + " SLIP-10 rows");
        for (Vectors.Slip10Row row : rows) {
            RefSlip10.Node n = RefSlip10.derive(HEX.parseHex(row.seedHex()), row.alg(), row.path());
            assertEquals(row.chainCode(), HEX.formatHex(n.chainCode()), row.title() + " chain code");
            assertEquals(row.priv(), HEX.formatHex(n.key()), row.title() + " private");
            // SLIP-10 publishes compressed points, and ed25519 public keys with a 00 prefix.
            byte[] pub = row.alg() == ED25519
                    ? RefBip340.concat(new byte[1], Curves.publicKey(ED25519, n.key()))
                    : Curves.compressed(row.alg(), n.key());
            assertEquals(row.pub(), HEX.formatHex(pub), row.title() + " public");
        }
    }

    @Test
    void bip340EverySigningRow() {
        int signed = 0;
        for (Vectors.Bip340Row r : Vectors.bip340()) {
            byte[] msg = HEX.parseHex(r.message());
            if (!r.secretKey().isEmpty()) {
                byte[] sig = RefBip340.sign(HEX.parseHex(r.secretKey()), msg, HEX.parseHex(r.aux()));
                assertEquals(r.signature().toLowerCase(), HEX.formatHex(sig), "BIP-340 vector " + r.index());
                assertEquals(r.publicKey().toLowerCase(), HEX.formatHex(RefBip340.xOnly(HEX.parseHex(r.secretKey()))));
                signed++;
            }
            boolean ok = RefBip340.verify(HEX.parseHex(r.publicKey()), msg, HEX.parseHex(r.signature()));
            assertEquals(r.valid(), ok, "BIP-340 verify vector " + r.index());
        }
        assertTrue(signed >= 4);
    }

    @Test
    void bip39CastSeeds() {
        for (Cast.Seed s : Cast.CHARACTERS) {
            assertEquals(s.seedHex(), HEX.formatHex(Cast.bip39Seed(s.mnemonic(), s.passphrase())), s.id());
        }
    }

    @Test
    void nip06PrivateKeys() {
        for (Vectors.Nip06 v : Vectors.nip06()) {
            byte[] seed = Cast.bip39Seed(v.mnemonic(), "");
            RefSlip10.Node n = RefSlip10.derive(seed, SECP256K1, standard(44, NOSTR, 0, 0, 0));
            assertEquals(v.priv(), HEX.formatHex(n.key()));
            assertEquals(v.pub(), HEX.formatHex(RefBip340.xOnly(n.key())));
        }
        assertEquals(2, Vectors.nip06().size());
    }

    @Test
    void mangleMatchesTheSpecAndTheCast() {
        assertEquals(0x53C20D30, KM_PURPOSE);
        assertEquals(1955269225, mangle("alice@atlanta.com"));
        assertEquals(652414221, mangle("alice@home.net"));
        assertEquals(177043592, mangle("alice@wonder.land"));
        assertEquals(488826281, mangle("bob@biloxi.com"));
        assertEquals(2026486145, mangle("carol@chicago.com"));
        assertEquals(829711497, mangle("eve@evil.com"));
    }
}
