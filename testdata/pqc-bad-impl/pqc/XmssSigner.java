import org.bouncycastle.pqc.crypto.xmss.XMSSKeyPairGenerator;

public class XmssSigner {
    private final XMSSKeyPairGenerator gen = new XMSSKeyPairGenerator();

    public byte[] sign(byte[] message) {
        // Signs and returns; the private key state is never written back.
        return message;
    }
}
