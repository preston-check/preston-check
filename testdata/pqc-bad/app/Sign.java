import java.security.*;
import javax.crypto.*;

public class Sign {
  public byte[] sign(byte[] data, PrivateKey key) throws Exception {
    Signature s = Signature.getInstance("SHA256withECDSA");
    s.initSign(key);
    s.update(data);
    return s.sign();
  }

  public SecretKey newDataKey() throws Exception {
    KeyGenerator kg = KeyGenerator.getInstance("AES");
    kg.init(128);
    return kg.generateKey();
  }

  public Cipher wrapper() throws Exception {
    return Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
  }
}
