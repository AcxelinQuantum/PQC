package cfg;

import java.security.MessageDigest;
import java.util.Properties;
import javax.crypto.Cipher;

public class Overrides {
    public Cipher sealer() throws Exception {
        return Cipher.getInstance(System.getProperty("seal.cipher", "AES/GCM/NoPadding"));
    }

    public MessageDigest unset(Properties props) throws Exception {
        String name = props.getProperty("digest.unset");
        return MessageDigest.getInstance(name);
    }

    public void banner(Properties props) {
        System.out.println("legacy digest: " + props.getProperty("digest.legacy"));
    }
}
