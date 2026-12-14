// LAB 3 (Mat ma) - Ma hoa khoa cong khai: RSA, ECC (ECIES), RSA + AES, ECDSA, SQL Server.
// Chuong trinh kiem thu chay cac lop xu ly cua bai (RSACipher, ECCCipher, RSA_AES_Cipher, ECCSignature, HistoryDao).
// Chay: java -cp "../lib/*" -Dstdout.encoding=UTF-8 KiemThuLab3.java
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;

public class KiemThuLab3 {
    public static void main(String[] args) throws Exception {
        System.out.println("===== LAB 3 - MA HOA KHOA CONG KHAI (Java " + System.getProperty("java.version") + ") =====");
        HistoryDao.connect("127.0.0.1", 1433, "LAB3_MaHoaKhoaCongKhai", "lab3_user", "LabUser@2026");

        System.out.println("\n--- BAI 3.1 A. RSA voi so nho (kiem tra lai bang BigInteger) ---");
        BigInteger p = BigInteger.valueOf(61), q = BigInteger.valueOf(53), e = BigInteger.valueOf(17);
        BigInteger n = p.multiply(q), phi = p.subtract(BigInteger.ONE).multiply(q.subtract(BigInteger.ONE));
        BigInteger d = e.modInverse(phi);
        BigInteger m = BigInteger.valueOf(65), c = m.modPow(e, n);
        System.out.println("p=61, q=53 -> n=" + n + ", phi=" + phi + ", e=17, gcd(e,phi)=" + e.gcd(phi) + ", d=" + d + " (e*d mod phi = " + e.multiply(d).mod(phi) + ")");
        System.out.println("Ma hoa m=65: c = 65^17 mod 3233 = " + c + "; giai ma: 2790^2753 mod 3233 = " + c.modPow(d, n));
        BigInteger mm = new BigInteger("69"); // ma ASCII 'E'
        System.out.println("Them: m=69 ('E') -> c=" + mm.modPow(e, n) + " -> giai ma " + mm.modPow(e, n).modPow(d, n));

        System.out.println("\n--- BAI 3.1 RSADemo (OAEP, SHA-256) - ban ro HELLO RSA ---");
        String[][] rows = new String[2][];
        int idx = 0;
        for (int bits : new int[] {2048, 3072}) {
            RSACipher rsa = new RSACipher();
            long t0 = System.nanoTime();
            rsa.generateKeys(bits);
            double ms = (System.nanoTime() - t0) / 1e6;
            System.out.println("===== BAI 3.1 - RSA (OAEP, SHA-256) =====");
            System.out.println("Nhap kich thuoc khoa (2048 hoac 3072): " + bits);
            System.out.printf("Da tao cap khoa RSA-%d trong %.0f ms%n", bits, ms);
            System.out.println("Khoa cong khai (Base64, " + rsa.getPublicKeyBase64().length() + " ky tu): " + rsa.getPublicKeyBase64().substring(0, 40) + "...");
            System.out.println("Gioi han ban ro: " + rsa.maxPlaintextBytes() + " byte");
            System.out.println("Nhap ban ro: HELLO RSA");
            String ct = rsa.encrypt("HELLO RSA");
            System.out.println("Ban ma (Base64, " + ct.length() + " ky tu): " + ct.substring(0, 72) + "...");
            String back = rsa.decrypt(ct);
            System.out.println("Giai ma: " + back);
            System.out.println("Khoi phuc dung: " + "HELLO RSA".equals(back));
            String ct2 = rsa.encrypt("HELLO RSA");
            System.out.println("Ma hoa lan 2 cung ban ro -> ban ma khac (OAEP ngau nhien): " + !ct.equals(ct2));
            HistoryDao.tryInsert("RSA", "ENCRYPT", 9, true);
            HistoryDao.tryInsert("RSA", "DECRYPT", ct.length(), true);
            rows[idx++] = new String[] {bits + " bit", String.format("%.0f", ms), ct.length() + " ky tu", rsa.maxPlaintextBytes() + " byte"};
            try { rsa.encrypt("A".repeat(rsa.maxPlaintextBytes() + 1)); }
            catch (IllegalArgumentException ex) { System.out.println("Ban ro " + (rsa.maxPlaintextBytes() + 1) + " ky tu -> " + ex.getMessage()); }
            System.out.println();
        }
        System.out.println("Bang 3.7 (ket qua thuc te):");
        for (String[] r : rows) System.out.println("  " + String.join(" | ", r));
        // do thoi gian trung binh 5 lan cho moi kich thuoc
        for (int bits : new int[] {2048, 3072}) {
            double sum = 0;
            for (int i = 0; i < 5; i++) { long t = System.nanoTime(); new RSACipher().generateKeys(bits); sum += (System.nanoTime() - t) / 1e6; }
            System.out.printf("  Trung binh 5 lan tao khoa RSA-%d: %.0f ms%n", bits, sum / 5);
        }
        RSACipher noKey = new RSACipher();
        try { noKey.encrypt("HELLO RSA"); } catch (IllegalStateException ex) { System.out.println("frm_RSA: Encrypt khi chua co khoa -> " + ex.getMessage()); }

        System.out.println("\n--- BAI 3.3 ECC (ECIES: ECDH secp256r1 + HKDF-SHA256 + AES-256-GCM) ---");
        ECCCipher ecc = new ECCCipher();
        ecc.generateKeys();
        System.out.println("Khoa cong khai (" + ecc.getPublicKeyBase64().length() + " ky tu): " + ecc.getPublicKeyBase64());
        System.out.println("Khoa rieng     (" + ecc.getPrivateKeyBase64().length() + " ky tu): " + ecc.getPrivateKeyBase64().substring(0, 40) + "...");
        String ec = ecc.encrypt("HELLO ECC");
        byte[] ecRaw = Base64.getDecoder().decode(ec);
        System.out.println("Ciphertext: " + ec);
        System.out.println("Cau truc: " + ecRaw.length + " byte = khoa tam 91 + salt 16 + nonce 12 + du lieu " + (ecRaw.length - 91 - 28 - 16) + " + tag 16");
        System.out.println("Decrypt: " + ecc.decrypt(ec));
        HistoryDao.tryInsert("ECC", "ENCRYPT", 9, true);
        HistoryDao.tryInsert("ECC", "DECRYPT", ec.length(), true);
        Path keyFile = Path.of("output", "ecc_keys.txt");
        Files.createDirectories(keyFile.getParent());
        Files.writeString(keyFile, CryptoSupport.toKeyFile(ecc.getPublicKeyBase64(), ecc.getPrivateKeyBase64()), StandardCharsets.UTF_8);
        ECCCipher ecc2 = new ECCCipher();
        String[] keys = CryptoSupport.fromKeyFile(Files.readString(keyFile, StandardCharsets.UTF_8));
        ecc2.loadKeys(keys[0], keys[1]);
        System.out.println("Save Keys -> " + keyFile + "; form moi Load Keys -> giai ma ban ma cu: " + ecc2.decrypt(ec));
        ECCCipher other = new ECCCipher();
        other.generateKeys();
        try { other.decrypt(ec); } catch (Exception ex) {
            System.out.println("Generate Keys moi (khoa sai) -> Giai ma that bai ... " + ex.getClass().getSimpleName() + ": " + ex.getMessage());
            HistoryDao.tryInsert("ECC", "DECRYPT", ec.length(), false);
        }

        System.out.println("\n--- BAI 3.4 He ma lai RSA-2048 + AES-256-GCM ---");
        RSA_AES_Cipher hy = new RSA_AES_Cipher();
        hy.generateKeys();
        StringBuilder sb = new StringBuilder();
        while (sb.length() <= 1000) sb.append("Hệ mã lai RSA + AES: AES mã hóa dữ liệu dài, RSA chỉ bọc khóa AES 32 byte. Trần Dương Yến Nhi - 1150080069. ");
        String longText = sb.toString();
        String hc = hy.encrypt(longText);
        byte[] hraw = Base64.getDecoder().decode(hc);
        System.out.println("Ban ro: " + longText.length() + " ky tu (" + longText.getBytes(StandardCharsets.UTF_8).length + " byte UTF-8) - vuot xa gioi han 190 byte cua RSA");
        System.out.println("Ban ma: " + hc.length() + " ky tu Base64 = " + hraw.length + " byte = khoa AES da boc 256 + nonce 12 + du lieu " + (hraw.length - 284) + " + tag 16");
        String hback = hy.decrypt(hc);
        System.out.println("Giai ma dung toan van: " + longText.equals(hback));
        HistoryDao.tryInsert("RSA_AES", "ENCRYPT", longText.length(), true);
        HistoryDao.tryInsert("RSA_AES", "DECRYPT", hc.length(), true);
        char[] t = hc.toCharArray();
        int mid = t.length / 2;
        char old = t[mid];
        t[mid] = t[mid] == 'A' ? 'B' : 'A';
        try { hy.decrypt(new String(t)); } catch (Exception ex) {
            System.out.println("Sua 1 ky tu ban ma (vi tri " + mid + ": '" + old + "' -> '" + t[mid] + "') -> Giai ma that bai, THAT BAI: " + ex.getClass().getSimpleName() + " (" + ex.getMessage() + ")");
            HistoryDao.tryInsert("RSA_AES", "DECRYPT", hc.length(), false);
        }

        System.out.println("\n--- BAI 3.5 NANG CAO: Chu ky so ECDSA (SHA256withECDSA, secp256r1) ---");
        ECCSignature sig = new ECCSignature();
        sig.generateKeys();
        String s = sig.sign("THONG DIEP A");
        System.out.println("Message: THONG DIEP A");
        System.out.println("Signature (" + Base64.getDecoder().decode(s).length + " byte, " + s.length() + " ky tu Base64): " + s);
        HistoryDao.tryInsert("ECDSA", "SIGN", 12, true);
        boolean v1 = sig.verify("THONG DIEP A", s);
        System.out.println("Verify THONG DIEP A -> " + (v1 ? "VALID" : "INVALID"));
        HistoryDao.tryInsert("ECDSA", "VERIFY", 12, v1);
        boolean v2 = sig.verify("THONG DIEP B", s);
        System.out.println("Sua thanh THONG DIEP B -> " + (v2 ? "VALID" : "INVALID"));
        HistoryDao.tryInsert("ECDSA", "VERIFY", 12, v2);
        System.out.println("Sua lai THONG DIEP A -> " + (sig.verify("THONG DIEP A", s) ? "VALID" : "INVALID"));
        String s2 = sig.sign("THONG DIEP A");
        System.out.println("Ky lai lan 2 -> chu ky khac (k ngau nhien): " + !s.equals(s2) + ", van VALID: " + sig.verify("THONG DIEP A", s2));
        String pubOnly = sig.getPublicKeyBase64();
        ECCSignature newKeys = new ECCSignature();
        newKeys.generateKeys();
        System.out.println("Generate Keys moi -> Verify -> " + (newKeys.verify("THONG DIEP A", s) ? "VALID" : "INVALID"));
        Path pubFile = Path.of("output", "ecdsa_public_only.txt");
        Files.writeString(pubFile, "PUBLIC=" + pubOnly + "\n", StandardCharsets.UTF_8);
        ECCSignature receiver = new ECCSignature();
        String[] rk = CryptoSupport.fromKeyFile(Files.readString(pubFile, StandardCharsets.UTF_8));
        receiver.loadKeys(rk[0], rk[1]);
        System.out.println("Nguoi nhan Load Keys (chi co PUBLIC=) -> Verify -> " + (receiver.verify("THONG DIEP A", s) ? "VALID" : "INVALID"));
        try { receiver.sign("THONG DIEP A"); } catch (IllegalStateException ex) { System.out.println("Nguoi nhan bam Sign -> " + ex.getMessage()); }

        System.out.println("\n--- Kiem tra SQL Server: SELECT TOP (20) * FROM dbo.History ORDER BY Id DESC ---");
        HistoryDao.print(20);
    }
}

final class CryptoSupport {
    private static final SecureRandom RANDOM = new SecureRandom();
    static byte[] utf8(String s) { return s.getBytes(StandardCharsets.UTF_8); }
    static String text(byte[] b) { return new String(b, StandardCharsets.UTF_8); }
    static String b64(byte[] b) { return Base64.getEncoder().encodeToString(b); }
    static byte[] unb64(String s) {
        try { return Base64.getDecoder().decode(s.trim()); }
        catch (IllegalArgumentException ex) { throw new IllegalArgumentException("Dữ liệu không phải Base64 hợp lệ."); }
    }
    static byte[] randomBytes(int n) { byte[] b = new byte[n]; RANDOM.nextBytes(b); return b; }
    static byte[] concat(byte[]... parts) {
        int len = 0; for (byte[] p : parts) len += p.length;
        byte[] out = new byte[len]; int pos = 0;
        for (byte[] p : parts) { System.arraycopy(p, 0, out, pos, p.length); pos += p.length; }
        return out;
    }
    static byte[] slice(byte[] a, int from, int to) {
        if (from < 0 || to > a.length || from > to) throw new IllegalArgumentException("Bản mã bị hỏng hoặc quá ngắn.");
        return Arrays.copyOfRange(a, from, to);
    }
    static byte[] gcmEncrypt(byte[] key, byte[] nonce, byte[] plain) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        return c.doFinal(plain);
    }
    static byte[] gcmDecrypt(byte[] key, byte[] nonce, byte[] data) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        return c.doFinal(data);
    }
    /** HKDF-SHA256 (RFC 5869). */
    static byte[] hkdf(byte[] secret, byte[] salt, byte[] info) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(salt, "HmacSHA256"));
        byte[] prk = mac.doFinal(secret);
        mac.init(new SecretKeySpec(prk, "HmacSHA256"));
        mac.update(info);
        mac.update((byte) 1);
        return Arrays.copyOf(mac.doFinal(), 32);
    }
    static String toKeyFile(String pub, String priv) { return "PUBLIC=" + pub.trim() + "\n" + "PRIVATE=" + priv.trim() + "\n"; }
    static String[] fromKeyFile(String content) {
        String pub = null, priv = "";
        for (String line : content.split("\\R")) {
            if (line.startsWith("PUBLIC=")) pub = line.substring(7).trim();
            else if (line.startsWith("PRIVATE=")) priv = line.substring(8).trim();
        }
        if (pub == null) throw new IllegalArgumentException("Tệp khóa phải có dòng PUBLIC=...");
        return new String[] {pub, priv};
    }
}

final class RSACipher {
    private static final String T = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
    private static final OAEPParameterSpec OAEP = new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);
    private PublicKey publicKey;
    private PrivateKey privateKey;
    private int bits;
    void generateKeys(int keyBits) throws Exception {
        if (keyBits != 2048 && keyBits != 3072) throw new IllegalArgumentException("Chỉ chọn 2048 hoặc 3072 bit.");
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(keyBits);
        KeyPair pair = gen.generateKeyPair();
        publicKey = pair.getPublic(); privateKey = pair.getPrivate(); bits = keyBits;
    }
    int maxPlaintextBytes() { return bits / 8 - 66; }
    String encrypt(String plaintext) throws Exception {
        if (publicKey == null) throw new IllegalStateException("Chưa có khóa: bấm Generate Keys trước.");
        byte[] data = CryptoSupport.utf8(plaintext);
        if (data.length > maxPlaintextBytes())
            throw new IllegalArgumentException("Bản rõ " + data.length + " byte vượt giới hạn " + maxPlaintextBytes() + " byte của RSA-" + bits + ". Văn bản dài hãy dùng RSA + AES (bài 3.4).");
        Cipher c = Cipher.getInstance(T);
        c.init(Cipher.ENCRYPT_MODE, publicKey, OAEP);
        return CryptoSupport.b64(c.doFinal(data));
    }
    String decrypt(String ct) throws Exception {
        if (privateKey == null) throw new IllegalStateException("Chưa có khóa riêng.");
        Cipher c = Cipher.getInstance(T);
        c.init(Cipher.DECRYPT_MODE, privateKey, OAEP);
        return CryptoSupport.text(c.doFinal(CryptoSupport.unb64(ct)));
    }
    String getPublicKeyBase64() { return CryptoSupport.b64(publicKey.getEncoded()); }
}

final class ECCCipher {
    private static final byte[] INFO = CryptoSupport.utf8("LAB3-ECC-AESGCM");
    private static final int EPH = 91;
    private PublicKey publicKey;
    private PrivateKey privateKey;
    private static KeyPair newPair() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
        gen.initialize(new ECGenParameterSpec("secp256r1"));
        return gen.generateKeyPair();
    }
    void generateKeys() throws Exception { KeyPair p = newPair(); publicKey = p.getPublic(); privateKey = p.getPrivate(); }
    String encrypt(String plaintext) throws Exception {
        if (publicKey == null) throw new IllegalStateException("Chưa có khóa: bấm Generate Keys hoặc Load Keys.");
        KeyPair eph = newPair();
        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(eph.getPrivate());
        ka.doPhase(publicKey, true);
        byte[] salt = CryptoSupport.randomBytes(16), nonce = CryptoSupport.randomBytes(12);
        byte[] aesKey = CryptoSupport.hkdf(ka.generateSecret(), salt, INFO);
        byte[] data = CryptoSupport.gcmEncrypt(aesKey, nonce, CryptoSupport.utf8(plaintext));
        return CryptoSupport.b64(CryptoSupport.concat(eph.getPublic().getEncoded(), salt, nonce, data));
    }
    String decrypt(String ct) throws Exception {
        if (privateKey == null) throw new IllegalStateException("Chưa có khóa riêng.");
        byte[] all = CryptoSupport.unb64(ct);
        PublicKey eph = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(CryptoSupport.slice(all, 0, EPH)));
        byte[] salt = CryptoSupport.slice(all, EPH, EPH + 16), nonce = CryptoSupport.slice(all, EPH + 16, EPH + 28), data = CryptoSupport.slice(all, EPH + 28, all.length);
        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(privateKey);
        ka.doPhase(eph, true);
        return CryptoSupport.text(CryptoSupport.gcmDecrypt(CryptoSupport.hkdf(ka.generateSecret(), salt, INFO), nonce, data));
    }
    String getPublicKeyBase64() { return CryptoSupport.b64(publicKey.getEncoded()); }
    String getPrivateKeyBase64() { return CryptoSupport.b64(privateKey.getEncoded()); }
    void loadKeys(String pub, String priv) throws Exception {
        KeyFactory kf = KeyFactory.getInstance("EC");
        publicKey = kf.generatePublic(new X509EncodedKeySpec(CryptoSupport.unb64(pub)));
        privateKey = priv.isBlank() ? null : kf.generatePrivate(new PKCS8EncodedKeySpec(CryptoSupport.unb64(priv)));
    }
}

final class RSA_AES_Cipher {
    private static final String RSA = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
    private static final OAEPParameterSpec OAEP = new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);
    private static final int WRAPPED = 256;
    private PublicKey publicKey;
    private PrivateKey privateKey;
    void generateKeys() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(2048);
        KeyPair p = gen.generateKeyPair();
        publicKey = p.getPublic(); privateKey = p.getPrivate();
    }
    String encrypt(String plaintext) throws Exception {
        byte[] aesKey = CryptoSupport.randomBytes(32), nonce = CryptoSupport.randomBytes(12);
        byte[] data = CryptoSupport.gcmEncrypt(aesKey, nonce, CryptoSupport.utf8(plaintext));
        Cipher rsa = Cipher.getInstance(RSA);
        rsa.init(Cipher.ENCRYPT_MODE, publicKey, OAEP);
        return CryptoSupport.b64(CryptoSupport.concat(rsa.doFinal(aesKey), nonce, data));
    }
    String decrypt(String ct) throws Exception {
        byte[] all = CryptoSupport.unb64(ct);
        byte[] wrapped = CryptoSupport.slice(all, 0, WRAPPED), nonce = CryptoSupport.slice(all, WRAPPED, WRAPPED + 12), data = CryptoSupport.slice(all, WRAPPED + 12, all.length);
        Cipher rsa = Cipher.getInstance(RSA);
        rsa.init(Cipher.DECRYPT_MODE, privateKey, OAEP);
        return CryptoSupport.text(CryptoSupport.gcmDecrypt(rsa.doFinal(wrapped), nonce, data));
    }
}

final class ECCSignature {
    private PublicKey publicKey;
    private PrivateKey privateKey;
    void generateKeys() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
        gen.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair p = gen.generateKeyPair();
        publicKey = p.getPublic(); privateKey = p.getPrivate();
    }
    String sign(String message) throws Exception {
        if (privateKey == null) throw new IllegalStateException("Chưa có khóa riêng: bấm Generate Keys hoặc Load Keys.");
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(privateKey);
        s.update(CryptoSupport.utf8(message));
        return CryptoSupport.b64(s.sign());
    }
    boolean verify(String message, String sigB64) throws Exception {
        if (publicKey == null) throw new IllegalStateException("Chưa có khóa công khai.");
        try {
            Signature s = Signature.getInstance("SHA256withECDSA");
            s.initVerify(publicKey);
            s.update(CryptoSupport.utf8(message));
            return s.verify(CryptoSupport.unb64(sigB64));
        } catch (java.security.SignatureException | IllegalArgumentException ex) {
            return false;
        }
    }
    String getPublicKeyBase64() { return CryptoSupport.b64(publicKey.getEncoded()); }
    void loadKeys(String pub, String priv) throws Exception {
        KeyFactory kf = KeyFactory.getInstance("EC");
        publicKey = kf.generatePublic(new X509EncodedKeySpec(CryptoSupport.unb64(pub)));
        privateKey = priv.isBlank() ? null : kf.generatePrivate(new PKCS8EncodedKeySpec(CryptoSupport.unb64(priv)));
    }
}

final class HistoryDao {
    private static String url, user, pass;
    static void connect(String server, int port, String db, String u, String p) {
        url = "jdbc:sqlserver://" + server + ":" + port + ";databaseName=" + db + ";encrypt=true;trustServerCertificate=true;loginTimeout=5";
        user = u; pass = p;
        try (Connection con = DriverManager.getConnection(url, user, pass)) {
            System.out.println("[SQL] Kết nối thành công: " + con.getMetaData().getDatabaseProductName() + " " + con.getMetaData().getDatabaseProductVersion() + " - database " + con.getCatalog() + " - user " + user);
        } catch (SQLException ex) {
            url = null;
            System.out.println("[SQL] Kết nối thất bại: " + ex.getMessage());
        }
    }
    static void tryInsert(String alg, String op, int len, boolean ok) {
        if (url == null) return;
        try (Connection con = DriverManager.getConnection(url, user, pass);
             PreparedStatement ps = con.prepareStatement("INSERT INTO dbo.History(Algorithm, Operation, InputLength, Success) VALUES (?, ?, ?, ?)")) {
            ps.setString(1, alg); ps.setString(2, op); ps.setInt(3, len); ps.setBoolean(4, ok);
            ps.executeUpdate();
        } catch (SQLException ex) {
            System.out.println("(Lỗi lưu lịch sử: " + ex.getMessage() + ")");
        }
    }
    static void print(int top) throws SQLException {
        if (url == null) return;
        try (Connection con = DriverManager.getConnection(url, user, pass);
             PreparedStatement ps = con.prepareStatement("SELECT TOP (?) Id, CreatedAt, Algorithm, Operation, InputLength, Success FROM dbo.History ORDER BY Id DESC")) {
            ps.setInt(1, top);
            try (ResultSet rs = ps.executeQuery()) {
                System.out.println("Id | CreatedAt           | Algorithm | Operation | InputLength | Success");
                while (rs.next())
                    System.out.printf("%2d | %s | %-9s | %-9s | %11d | %d%n", rs.getLong(1), rs.getTimestamp(2).toString().substring(0, 19), rs.getString(3), rs.getString(4), rs.getInt(5), rs.getBoolean(6) ? 1 : 0);
            }
        }
    }
}
