import java.security.MessageDigest;

// Fixture for the P-393 test: arraycopy assembles the message from variable-length fields before hashing.
public class Message {
    static byte[] build(byte[] chain, byte[] recipient, byte[] amount) throws Exception {
        byte[] msg = new byte[chain.length + recipient.length + amount.length];
        System.arraycopy(chain, 0, msg, 0, chain.length);
        System.arraycopy(recipient, 0, msg, chain.length, recipient.length);
        System.arraycopy(amount, 0, msg, chain.length + recipient.length, amount.length);
        return MessageDigest.getInstance("SHA-256").digest(msg);
    }
}
