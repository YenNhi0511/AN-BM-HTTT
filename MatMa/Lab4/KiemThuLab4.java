// LAB 4 (Mat ma) - Trao doi khoa Diffie-Hellman va TCP Socket.
// Che do chay:
//   java -cp "../lib/*" -Dstdout.encoding=UTF-8 KiemThuLab4.java local    -> Bai 4.1 Alice/Bob/DESCS (qua thu muc data_lab4)
//   java -cp "../lib/*" -Dstdout.encoding=UTF-8 KiemThuLab4.java server   -> Bai 4.2 socket_Server (CLI)
//   java -cp "../lib/*" -Dstdout.encoding=UTF-8 KiemThuLab4.java client   -> Bai 4.2 socket_Client (CLI, doc stdin)
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.math.BigInteger;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.X509EncodedKeySpec;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.Base64;
import java.util.Scanner;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.interfaces.DHPublicKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class KiemThuLab4 {
    public static void main(String[] args) throws Exception {
        String mode = args.length > 0 ? args[0] : "local";
        HistoryDao.connect("127.0.0.1", 1433, "LAB4_DHSocket", "lab4_user", "LabUser@2026", !mode.equals("client"));
        switch (mode) {
            case "server" -> SocketServer.main(SocketProtocol.DEFAULT_PORT);
            case "client" -> SocketClient.main("127.0.0.1", SocketProtocol.DEFAULT_PORT);
            case "history" -> HistoryDao.print(30);
            default -> local();
        }
    }

    static void local() throws Exception {
        System.out.println("===== LAB 4 - DIFFIE-HELLMAN (Java " + System.getProperty("java.version") + ") =====");
        System.out.println("\n--- Vi du so nho (p = 23, g = 5, a = 6, b = 15) ---");
        BigInteger p = BigInteger.valueOf(23), g = BigInteger.valueOf(5), a = BigInteger.valueOf(6), b = BigInteger.valueOf(15);
        BigInteger A = g.modPow(a, p), B = g.modPow(b, p);
        System.out.println("A = 5^6 mod 23 = " + A + "; B = 5^15 mod 23 = " + B);
        System.out.println("Alice: K = B^a mod p = " + B.modPow(a, p) + "; Bob: K = A^b mod p = " + A.modPow(b, p));

        System.out.println("\n--- BAI 4.1 Alice - Bob (DH 2048 bit, trao khoa qua thu muc data_lab4) ---");
        Party bob = new Party("Bob");
        try { bob.generate(); } catch (Exception ex) {
            System.out.println("[Bob] Bob's Key Generate truoc Alice -> " + ex.getMessage());
            HistoryDao.tryInsert("Bob", "GENERATE_KEY", "FAIL");
        }
        Party alice = new Party("Alice");
        alice.generate();
        bob.generate();
        DHPublicKey ap = (DHPublicKey) alice.myKeys.getPublic();
        System.out.println("Tham so chung: p = " + ap.getParams().getP().bitLength() + " bit, g = " + ap.getParams().getG());
        System.out.println("A.pub = " + Files.size(LocalExchange.DIR.resolve("A.pub")) + " byte Base64, B.pub = " + Files.size(LocalExchange.DIR.resolve("B.pub")) + " byte Base64");
        alice.displayPeer();
        bob.displayPeer();
        alice.makeSecret();
        bob.makeSecret();
        System.out.println("Bi mat chung bang nhau (" + alice.secret.length + " byte): " + Arrays.equals(alice.secret, bob.secret));
        alice.encryptSecretKey();
        bob.encryptSecretKey();
        String keyA = LocalExchange.loadText("A.txt"), keyB = LocalExchange.loadText("B.txt");
        System.out.println("Khoa DES trong A.txt = " + keyA + " | B.txt = " + keyB + " | trung nhau: " + keyA.equals(keyB));
        try (var s = Files.list(LocalExchange.DIR)) { System.out.println("Thu muc " + LocalExchange.DIR + ": " + s.map(x -> x.getFileName().toString()).sorted().toList()); }

        System.out.println("\n--- frm_DESCS: Alice ma hoa, Bob giai ma ---");
        String plain = "Tin nhắn bí mật từ Alice gửi Bob - Trần Dương Yến Nhi 1150080069";
        String ct = CryptoUtil.encryptDes(plain, keyA);
        System.out.println("Open Alice's Key -> " + keyA);
        System.out.println("Plaintext : " + plain);
        System.out.println("Ciphertext: " + ct);
        HistoryDao.tryInsert("DESCS", "ENCRYPT", "SUCCESS");
        Path ctFile = LocalExchange.DIR.resolve("descs_ciphertext.txt");
        Files.writeString(ctFile, ct, StandardCharsets.UTF_8);
        String fromFile = Files.readString(ctFile, StandardCharsets.UTF_8).trim();
        System.out.println("Save to File / Open File -> " + ctFile.getFileName() + " (" + fromFile.length() + " ky tu)");
        String back = CryptoUtil.decryptDes(fromFile, keyB);
        System.out.println("Open Bob's Key -> " + keyB + " -> Decrypt: " + back + " | dung: " + plain.equals(back));
        HistoryDao.tryInsert("DESCS", "DECRYPT", "SUCCESS");
        char[] bad = keyB.toCharArray();
        bad[0] = bad[0] == '0' ? '1' : '0';
        try { String r = CryptoUtil.decryptDes(fromFile, new String(bad)); System.out.println("Sua 1 ky tu Key -> giai ma ra chuoi sai: " + plain.equals(r)); }
        catch (Exception ex) {
            System.out.println("Sua 1 ky tu Key (" + new String(bad) + ") -> Giai ma that bai: " + ex.getClass().getSimpleName());
            HistoryDao.tryInsert("DESCS", "DECRYPT", "FAIL");
        }
        System.out.println("\nLuu y: neu Alice Generate lai sau khi Bob da tao khoa:");
        alice.generate();
        alice.makeSecret();
        System.out.println("  van tay Alice moi = " + CryptoUtil.fingerprint(alice.secret) + " khac van tay Bob = " + CryptoUtil.fingerprint(bob.secret));
    }
}

/** Mo phong frm_Alice / frm_Bob (4 nut: Key Generate, Key Display, Make Secret Key, Encrypt Secret Key). */
final class Party {
    final String name;
    final String me, peer;
    KeyPair myKeys;
    PublicKey peerKey;
    byte[] secret;
    Party(String name) { this.name = name; me = name.substring(0, 1); peer = name.equals("Alice") ? "B" : "A"; }
    void generate() throws Exception {
        if (name.equals("Alice")) myKeys = CryptoUtil.generateDhKeyPair();
        else myKeys = CryptoUtil.generateDhKeyPair(LocalExchange.loadPublicKey("A.pub"));
        LocalExchange.savePublicKey(me + ".pub", myKeys.getPublic());
        secret = null;
        HistoryDao.tryInsert(name, "GENERATE_KEY", "SUCCESS");
        System.out.println("[" + name + "] " + name + "'s Key Generate -> luu " + me + ".pub");
    }
    void displayPeer() throws Exception {
        peerKey = LocalExchange.loadPublicKey(peer + ".pub");
        HistoryDao.tryInsert(name, "READ_" + peer + ".PUB", "SUCCESS");
        String b64 = CryptoUtil.toBase64(peerKey.getEncoded());
        System.out.println("[" + name + "] " + (peer.equals("A") ? "Alice" : "Bob") + "'s Key Display -> " + b64.substring(0, 48) + "... (" + b64.length() + " ky tu)");
    }
    void makeSecret() throws Exception {
        secret = CryptoUtil.sharedSecret(myKeys.getPrivate(), peerKey);
        HistoryDao.tryInsert(name, "MAKE_SECRET", "SUCCESS");
        System.out.println("[" + name + "] Make Secret Key -> van tay SHA-256 = " + CryptoUtil.fingerprint(secret));
    }
    void encryptSecretKey() throws Exception {
        String desKey = CryptoUtil.toHex(CryptoUtil.deriveDesKey(secret));
        LocalExchange.saveText(me + ".txt", desKey);
        HistoryDao.tryInsert(name, "SAVE_" + me + ".TXT", "SUCCESS");
        System.out.println("[" + name + "] Encrypt Secret Key -> Khoa DES = " + desKey + " -> luu " + me + ".txt");
    }
}

final class LocalExchange {
    static final Path DIR = Path.of("data_lab4");
    static void savePublicKey(String file, PublicKey key) throws Exception { Files.createDirectories(DIR); Files.writeString(DIR.resolve(file), CryptoUtil.toBase64(key.getEncoded()), StandardCharsets.UTF_8); }
    static PublicKey loadPublicKey(String file) throws Exception {
        Path f = DIR.resolve(file);
        if (!Files.exists(f)) throw new IllegalStateException("Chưa có tệp " + f.toAbsolutePath() + ". Hãy để bên kia bấm Key Generate trước.");
        return CryptoUtil.importPublicKey(CryptoUtil.fromBase64(Files.readString(f, StandardCharsets.UTF_8)));
    }
    static void saveText(String file, String text) throws Exception { Files.createDirectories(DIR); Files.writeString(DIR.resolve(file), text, StandardCharsets.UTF_8); }
    static String loadText(String file) throws Exception { return Files.readString(DIR.resolve(file), StandardCharsets.UTF_8).trim(); }
}

final class CryptoUtil {
    private static final SecureRandom RANDOM = new SecureRandom();
    static String toHex(byte[] d) { StringBuilder sb = new StringBuilder(); for (byte b : d) sb.append(String.format("%02X", b & 0xFF)); return sb.toString(); }
    static byte[] fromHex(String hex) {
        String s = hex.trim();
        if (s.isEmpty() || s.length() % 2 != 0 || !s.matches("[0-9A-Fa-f]+")) throw new IllegalArgumentException("Khóa HEX không hợp lệ.");
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) out[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        return out;
    }
    static String toBase64(byte[] d) { return Base64.getEncoder().encodeToString(d); }
    static byte[] fromBase64(String s) { return Base64.getDecoder().decode(s.trim()); }
    static KeyPair generateDhKeyPair() throws Exception { KeyPairGenerator g = KeyPairGenerator.getInstance("DH"); g.initialize(2048); return g.generateKeyPair(); }
    static KeyPair generateDhKeyPair(PublicKey peer) throws Exception { KeyPairGenerator g = KeyPairGenerator.getInstance("DH"); g.initialize(((DHPublicKey) peer).getParams()); return g.generateKeyPair(); }
    static PublicKey importPublicKey(byte[] x509) throws Exception { return KeyFactory.getInstance("DH").generatePublic(new X509EncodedKeySpec(x509)); }
    static byte[] sharedSecret(PrivateKey mine, PublicKey peer) throws Exception { KeyAgreement ka = KeyAgreement.getInstance("DH"); ka.init(mine); ka.doPhase(peer, true); return ka.generateSecret(); }
    static String fingerprint(byte[] secret) throws Exception { return toHex(MessageDigest.getInstance("SHA-256").digest(secret)).substring(0, 16); }
    static byte[] deriveDesKey(byte[] secret) throws Exception { MessageDigest sha = MessageDigest.getInstance("SHA-256"); sha.update("LAB4-DES".getBytes(StandardCharsets.US_ASCII)); return Arrays.copyOf(sha.digest(secret), 8); }
    static byte[] deriveAesKey(byte[] secret) throws Exception { MessageDigest sha = MessageDigest.getInstance("SHA-256"); sha.update("LAB4-AES".getBytes(StandardCharsets.US_ASCII)); return Arrays.copyOf(sha.digest(secret), 16); }
    static String encryptDes(String text, String keyHex) throws Exception {
        byte[] iv = new byte[8]; RANDOM.nextBytes(iv);
        Cipher c = Cipher.getInstance("DES/CBC/PKCS5Padding");
        c.init(Cipher.ENCRYPT_MODE, desKey(keyHex), new IvParameterSpec(iv));
        byte[] enc = c.doFinal(text.getBytes(StandardCharsets.UTF_8));
        byte[] out = new byte[8 + enc.length];
        System.arraycopy(iv, 0, out, 0, 8); System.arraycopy(enc, 0, out, 8, enc.length);
        return toBase64(out);
    }
    static String decryptDes(String encoded, String keyHex) throws Exception {
        byte[] all = fromBase64(encoded);
        if (all.length < 16) throw new IllegalArgumentException("Bản mã quá ngắn.");
        Cipher c = Cipher.getInstance("DES/CBC/PKCS5Padding");
        c.init(Cipher.DECRYPT_MODE, desKey(keyHex), new IvParameterSpec(Arrays.copyOf(all, 8)));
        return new String(c.doFinal(all, 8, all.length - 8), StandardCharsets.UTF_8);
    }
    private static SecretKeySpec desKey(String keyHex) {
        byte[] key = fromHex(keyHex);
        if (key.length != 8) throw new IllegalArgumentException("Khóa DES phải 8 byte = 16 ký tự HEX.");
        return new SecretKeySpec(key, "DES");
    }
    static String encryptAesGcm(String plain, byte[] k) throws Exception {
        byte[] iv = new byte[12]; RANDOM.nextBytes(iv);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(k, "AES"), new GCMParameterSpec(128, iv));
        byte[] enc = c.doFinal(plain.getBytes(StandardCharsets.UTF_8));
        byte[] out = new byte[12 + enc.length];
        System.arraycopy(iv, 0, out, 0, 12); System.arraycopy(enc, 0, out, 12, enc.length);
        return toBase64(out);
    }
    static String decryptAesGcm(String encoded, byte[] k) throws Exception {
        byte[] all = fromBase64(encoded);
        if (all.length < 28) throw new IllegalArgumentException("Bản mã không hợp lệ.");
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(k, "AES"), new GCMParameterSpec(128, all, 0, 12));
        return new String(c.doFinal(all, 12, all.length - 12), StandardCharsets.UTF_8);
    }
}

final class SocketProtocol {
    static final int DEFAULT_PORT = 12345;
    static final class Channel implements AutoCloseable {
        private final Socket socket; private final DataInputStream in; private final DataOutputStream out; private final byte[] key;
        String lastCiphertext;
        Channel(Socket s, DataInputStream i, DataOutputStream o, byte[] k) { socket = s; in = i; out = o; key = k; }
        synchronized String send(String m) throws Exception {
            if (m.getBytes(StandardCharsets.UTF_8).length > 16000) throw new IllegalArgumentException("Thông điệp quá dài (> 16 000 byte).");
            String c = CryptoUtil.encryptAesGcm(m, key); out.writeUTF(c); out.flush(); return c;
        }
        String receive() throws Exception { lastCiphertext = in.readUTF(); return CryptoUtil.decryptAesGcm(lastCiphertext, key); }
        String keyFingerprint() throws Exception { return CryptoUtil.fingerprint(key); }
        @Override public void close() throws java.io.IOException { socket.close(); }
    }
    static Channel server(Socket socket) throws Exception {
        DataInputStream in = new DataInputStream(socket.getInputStream());
        DataOutputStream out = new DataOutputStream(socket.getOutputStream());
        socket.setSoTimeout(15000);
        KeyPair kp = CryptoUtil.generateDhKeyPair();
        out.writeUTF(CryptoUtil.toBase64(kp.getPublic().getEncoded())); out.flush();
        PublicKey clientPub = CryptoUtil.importPublicKey(CryptoUtil.fromBase64(in.readUTF()));
        byte[] secret = CryptoUtil.sharedSecret(kp.getPrivate(), clientPub);
        socket.setSoTimeout(0);
        return new Channel(socket, in, out, CryptoUtil.deriveAesKey(secret));
    }
    static Channel client(Socket socket) throws Exception {
        DataInputStream in = new DataInputStream(socket.getInputStream());
        DataOutputStream out = new DataOutputStream(socket.getOutputStream());
        socket.setSoTimeout(15000);
        PublicKey serverPub = CryptoUtil.importPublicKey(CryptoUtil.fromBase64(in.readUTF()));
        KeyPair kp = CryptoUtil.generateDhKeyPair(serverPub);
        out.writeUTF(CryptoUtil.toBase64(kp.getPublic().getEncoded())); out.flush();
        byte[] secret = CryptoUtil.sharedSecret(kp.getPrivate(), serverPub);
        socket.setSoTimeout(0);
        return new Channel(socket, in, out, CryptoUtil.deriveAesKey(secret));
    }
}

/** socket_Server.java (CLI): phuc vu 1 client roi dung de chuong trinh kiem thu ket thuc. */
final class SocketServer {
    static void main(int port) throws Exception {
        try (ServerSocket server = new ServerSocket(port)) {
            System.out.println("SERVER: dang nghe cong TCP " + port + " ...");
            System.out.flush();
            try (Socket socket = server.accept(); SocketProtocol.Channel ch = SocketProtocol.server(socket)) {
                System.out.println("Client ket noi tu " + socket.getRemoteSocketAddress() + " | khoa AES (van tay) = " + ch.keyFingerprint());
                HistoryDao.tryInsert("Server", "ACCEPT " + socket.getRemoteSocketAddress(), "SUCCESS");
                while (true) {
                    String plain = ch.receive();
                    System.out.println("  Ciphertext nhan duoc: " + ch.lastCiphertext);
                    System.out.println("  Plaintext giai ma   : " + plain);
                    HistoryDao.tryInsert("Server", "RECEIVE", "SUCCESS");
                }
            } catch (EOFException ex) {
                System.out.println("Client da ngat ket noi. Cho client moi...");
                HistoryDao.tryInsert("Server", "CLIENT_DISCONNECT", "SUCCESS");
            }
        }
    }
}

/** socket_Client.java (CLI). */
final class SocketClient {
    static void main(String host, int port) throws Exception {
        try (Socket socket = new Socket(host, port); SocketProtocol.Channel ch = SocketProtocol.client(socket)) {
            System.out.println("CLIENT: da ket noi " + host + ":" + port + " | khoa AES (van tay) = " + ch.keyFingerprint());
            HistoryDao.tryInsert("Client", "CONNECT", "SUCCESS");
            Scanner sc = new Scanner(System.in, "UTF-8");
            while (true) {
                System.out.print("Nhap thong diep (exit de thoat): ");
                if (!sc.hasNextLine()) break;
                String text = sc.nextLine();
                System.out.println(text);
                if (text.equalsIgnoreCase("exit")) break;
                System.out.println("  Da gui ciphertext: " + ch.send(text));
                HistoryDao.tryInsert("Client", "SEND", "SUCCESS");
            }
            System.out.println("CLIENT: da ngat ket noi.");
        }
    }
}

final class HistoryDao {
    private static String url, user, pass;
    static void connect(String server, int port, String db, String u, String p, boolean show) {
        url = "jdbc:sqlserver://" + server + ":" + port + ";databaseName=" + db + ";encrypt=true;trustServerCertificate=true;loginTimeout=5";
        user = u; pass = p;
        try (Connection con = DriverManager.getConnection(url, user, pass)) {
            if (show) System.out.println("[SQL] Kết nối thành công: " + con.getMetaData().getDatabaseProductName() + " - database " + con.getCatalog() + " - user " + user);
        } catch (SQLException ex) {
            url = null;
            System.out.println("[SQL] Kết nối thất bại: " + ex.getMessage());
        }
    }
    static void tryInsert(String actor, String action, String result) {
        if (url == null) return;
        try (Connection con = DriverManager.getConnection(url, user, pass);
             PreparedStatement ps = con.prepareStatement("INSERT INTO dbo.EventHistory(actor, action_name, result_status) VALUES (?, ?, ?)")) {
            ps.setString(1, actor); ps.setString(2, action); ps.setString(3, result);
            ps.executeUpdate();
        } catch (SQLException ex) { System.out.println("(Lỗi lưu lịch sử: " + ex.getMessage() + ")"); }
    }
    static void print(int top) throws SQLException {
        if (url == null) return;
        try (Connection con = DriverManager.getConnection(url, user, pass);
             PreparedStatement ps = con.prepareStatement("SELECT TOP (?) id, event_time, actor, action_name, result_status FROM dbo.EventHistory ORDER BY id DESC")) {
            ps.setInt(1, top);
            try (ResultSet rs = ps.executeQuery()) {
                System.out.println("id | event_time          | actor  | action_name                 | result_status");
                while (rs.next())
                    System.out.printf("%2d | %s | %-6s | %-27s | %s%n", rs.getLong(1), rs.getTimestamp(2).toString().substring(0, 19), rs.getString(3), rs.getString(4), rs.getString(5));
            }
        }
    }
}
