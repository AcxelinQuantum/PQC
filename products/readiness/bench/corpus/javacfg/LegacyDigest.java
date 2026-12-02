package cfg;

import java.io.InputStream;
import java.security.MessageDigest;
import java.util.Properties;

public class LegacyDigest {
    private final Properties props = new Properties();

    public LegacyDigest() throws Exception {
        try (InputStream in = getClass().getClassLoader().getResourceAsStream("crypto.properties")) {
            props.load(in);
        }
    }

    public byte[] fingerprint(byte[] data) throws Exception {
        String alg = props.getProperty("digest.legacy");
        MessageDigest md = MessageDigest.getInstance(alg);
        return md.digest(data);
    }
}
