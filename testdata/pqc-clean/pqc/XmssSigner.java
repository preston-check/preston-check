import org.bouncycastle.pqc.crypto.xmss.XMSSKeyPairGenerator;
import java.nio.file.*;

public class XmssSigner {
    private final XMSSKeyPairGenerator gen = new XMSSKeyPairGenerator();

    public synchronized byte[] sign(byte[] message, Path stateFile) throws Exception {
        byte[] advanced = advanceState(message);
        Path tmp = Files.createTempFile("xmss", ".state");
        Files.write(tmp, advanced);
        Files.move(tmp, stateFile, StandardCopyOption.ATOMIC_MOVE); // persist before releasing the signature
        return message;
    }

    private byte[] advanceState(byte[] m) { return m; }
}
