package cfg;

import javax.crypto.Cipher;
import org.springframework.core.env.Environment;

public class ArchiveCipher {
    private final Environment env;

    public ArchiveCipher(Environment env) {
        this.env = env;
    }

    public Cipher open() throws Exception {
        return Cipher.getInstance(env.getProperty("archive.cipher"));
    }
}
