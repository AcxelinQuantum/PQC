package cfg;

import javax.crypto.Cipher;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
public class TokenCrypto {
    @Value("${tokens.cipher}")
    private String cipherName;

    public Cipher cipher() throws Exception {
        return Cipher.getInstance(cipherName);
    }
}
