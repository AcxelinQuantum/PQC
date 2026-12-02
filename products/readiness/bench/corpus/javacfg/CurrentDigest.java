package cfg;

import java.security.MessageDigest;
import java.util.Properties;

public class CurrentDigest {
    public static byte[] digest(Properties settings, byte[] data) throws Exception {
        return MessageDigest.getInstance(settings.getProperty("digest.current", "SHA-256")).digest(data);
    }
}
