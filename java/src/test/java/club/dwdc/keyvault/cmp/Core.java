package club.dwdc.keyvault.cmp;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * The core: every case with its expected result, as language-neutral JSON
 * ({@code core/api-0.6.0-vectors.json}, format in {@code core/README.md}).
 * Written one case per line, in generator order, so a regenerated file
 * diffs line by line.
 */
public final class Core {

    private Core() {
    }

    public static final String FORMAT = "keyvault-cmp-core/1";
    public static final String API = "0.6.0";
    public static final String FILE = "api-0.6.0-vectors.json";

    public record Entry(Case c, int status, byte[] data, byte[] chainCode) {
    }

    public static Path path() {
        return Path.of(System.getProperty("core.dir", "../core")).resolve(FILE);
    }

    private static final HexFormat HEX = HexFormat.of();

    public static void write(Path file, List<Cast.Seed> seeds, List<Entry> entries, String generatedBy)
            throws IOException {
        StringBuilder sb = new StringBuilder();
        sb.append("{\n");
        sb.append("\"format\": ").append(str(FORMAT)).append(",\n");
        sb.append("\"api\": ").append(str(API)).append(",\n");
        sb.append("\"generated_by\": ").append(str(generatedBy)).append(",\n");
        sb.append("\"seeds\": [\n");
        for (int i = 0; i < seeds.size(); i++) {
            Cast.Seed s = seeds.get(i);
            sb.append("{\"id\": ").append(str(s.id()))
                    .append(", \"mnemonic\": ").append(s.mnemonic() == null ? "null" : str(s.mnemonic()))
                    .append(", \"passphrase\": ").append(s.passphrase() == null ? "null" : str(s.passphrase()))
                    .append(", \"seed\": ").append(str(s.seedHex()))
                    .append(", \"source\": ").append(str(s.source()))
                    .append('}').append(i + 1 < seeds.size() ? ",\n" : "\n");
        }
        sb.append("],\n");
        sb.append("\"cases\": [\n");
        for (int i = 0; i < entries.size(); i++) {
            Entry e = entries.get(i);
            Case c = e.c();
            sb.append("{\"seed\": ").append(str(c.seed()))
                    .append(", \"alg\": ").append(c.alg())
                    .append(", \"fn\": ").append(c.fn())
                    .append(", \"option\": ").append(c.option())
                    .append(", \"path\": [");
            for (int j = 0; j < c.path().length; j++) {
                sb.append(j == 0 ? "" : ", ").append(Integer.toUnsignedLong(c.path()[j]));
            }
            sb.append("], \"payload\": ").append(hex(c.payload()))
                    .append(", \"status\": ").append(e.status())
                    .append(", \"data\": ").append(hex(e.data()))
                    .append(", \"chain_code\": ").append(hex(e.chainCode()))
                    .append(", \"label\": ").append(str(c.label()))
                    .append('}').append(i + 1 < entries.size() ? ",\n" : "\n");
        }
        sb.append("]\n}\n");
        Files.writeString(file, sb.toString(), StandardCharsets.UTF_8);
    }

    public record Loaded(String format, String api, String generatedBy, List<Cast.Seed> seeds, List<Entry> entries) {
    }

    public static Loaded read(Path file) throws IOException {
        JsonNode root = new ObjectMapper().readTree(file.toFile());
        List<Cast.Seed> seeds = new ArrayList<>();
        for (JsonNode s : root.get("seeds")) {
            seeds.add(new Cast.Seed(s.get("id").asText(), text(s.get("mnemonic")), text(s.get("passphrase")),
                    s.get("seed").asText(), null, s.get("source").asText()));
        }
        List<Entry> entries = new ArrayList<>();
        for (JsonNode n : root.get("cases")) {
            JsonNode p = n.get("path");
            int[] path = new int[p.size()];
            for (int i = 0; i < path.length; i++) {
                path[i] = (int) p.get(i).asLong();
            }
            Case c = new Case(n.get("seed").asText(), n.get("alg").asInt(), n.get("fn").asInt(),
                    n.get("option").asInt(), bytes(n.get("payload")), path, n.get("label").asText());
            entries.add(new Entry(c, n.get("status").asInt(), bytes(n.get("data")), bytes(n.get("chain_code"))));
        }
        return new Loaded(root.get("format").asText(), root.get("api").asText(),
                root.get("generated_by").asText(), seeds, entries);
    }

    private static String text(JsonNode n) {
        return n == null || n.isNull() ? null : n.asText();
    }

    private static byte[] bytes(JsonNode n) {
        return n == null || n.isNull() ? null : HEX.parseHex(n.asText());
    }

    private static String hex(byte[] b) {
        return b == null ? "null" : "\"" + HEX.formatHex(b) + "\"";
    }

    private static String str(String s) {
        StringBuilder sb = new StringBuilder("\"");
        for (char ch : s.toCharArray()) {
            switch (ch) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                default -> {
                    if (ch < 0x20) {
                        sb.append(String.format("\\u%04x", (int) ch));
                    } else {
                        sb.append(ch);
                    }
                }
            }
        }
        return sb.append('"').toString();
    }
}
