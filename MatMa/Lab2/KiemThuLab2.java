// LAB 2 (Mat ma) - Ma hoa doi xung hien dai: chuong trinh kiem thu chay cac lop xu ly cua bai
// (DESCipher, TripleDESCipher, AESCipher, RC4Cipher, TwofishCipher, AESCTRCipher, UserDao, HistoryDao)
// dung theo tai lieu huong dan, in ket qua ra man hinh de dua vao bao cao.
// Chay: java -cp "lib/*" -Dstdout.encoding=UTF-8 KiemThuLab2.java
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.crypto.BufferedBlockCipher;
import org.bouncycastle.crypto.engines.TwofishEngine;
import org.bouncycastle.crypto.modes.CBCBlockCipher;
import org.bouncycastle.crypto.paddings.PaddedBufferedBlockCipher;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.ParametersWithIV;

public class KiemThuLab2 {
    static final String PLAIN = "Xin chào Lab 2 - Mã hóa hiện đại!";

    public static void main(String[] args) throws Exception {
        System.out.println("===== LAB 2 - MA HOA DOI XUNG HIEN DAI (Java " + System.getProperty("java.version") + ") =====");
        // Ket noi SQL Server (form frm_KetNoiSQL)
        try {
            DbConfig.set("127.0.0.1", 1433, "LAB2_MaHoaHienDai", "lab2_user", "LabUser@2026".toCharArray());
            System.out.println("[SQL] " + DbConfig.test());
        } catch (Exception ex) {
            DbConfig.clear();
            System.out.println("[SQL] Ket noi that bai: " + ex.getMessage());
        }

        System.out.println("\n--- BAI 2.1 DES (CBC, PKCS5, IV ngau nhien) ---");
        String d1 = DESCipher.encrypt(PLAIN, "12345678");
        String d2 = DESCipher.encrypt(PLAIN, "12345678");
        System.out.println("Plaintext : " + PLAIN + " (" + PLAIN.getBytes(StandardCharsets.UTF_8).length + " byte UTF-8)");
        System.out.println("Key       : 12345678");
        System.out.println("Encrypt #1: " + d1 + " (" + Base64.getDecoder().decode(d1).length + " byte = IV 8 + du lieu)");
        System.out.println("Encrypt #2: " + d2);
        System.out.println("Hai ban ma khac nhau: " + !d1.equals(d2));
        System.out.println("Decrypt #1: " + DESCipher.decrypt(d1, "12345678") + " -> dung: " + PLAIN.equals(DESCipher.decrypt(d1, "12345678")));
        System.out.println(HistoryDao.tryInsert("DES", "ENCRYPT", null, PLAIN.length(), d1.length()));
        try { DESCipher.encrypt(PLAIN, "1234567"); } catch (IllegalArgumentException ex) { System.out.println("Key 7 ky tu -> " + ex.getMessage()); }
        try { DESCipher.decrypt(d1, "87654321"); System.out.println("Sai khoa -> (khong bao loi)"); } catch (Exception ex) { System.out.println("Sai khoa 87654321 -> " + ex.getClass().getSimpleName() + ": " + ex.getMessage()); }

        System.out.println("\n--- BAI 2.2 TripleDES (DESede/CBC/PKCS5) ---");
        String k24 = "123456789012345678901234";
        String t1 = TripleDESCipher.encrypt(PLAIN, k24);
        System.out.println("Key 24 ky tu: " + k24);
        System.out.println("Ciphertext  : " + t1);
        String tback = TripleDESCipher.decrypt(t1, k24);
        System.out.println("Decrypt     : " + tback + " -> dung: " + PLAIN.equals(tback));
        System.out.println(HistoryDao.tryInsert("TripleDES", "ENCRYPT", null, PLAIN.length(), t1.length()));
        try { TripleDESCipher.encrypt(PLAIN, k24.substring(0, 23)); } catch (IllegalArgumentException ex) { System.out.println("Key 23 ky tu -> " + ex.getMessage()); }

        System.out.println("\n--- BAI 2.3 AES-256-GCM + PBKDF2, Register/Login SQL Server ---");
        String user = "sinhvien01";
        char[] pw = "YenNhi@1150080069".toCharArray();
        try {
            UserDao.register(user, pw);
            System.out.println("Register " + user + " -> thanh cong");
            System.out.println(HistoryDao.tryInsert("AES", "REGISTER", user, 0, 0));
        } catch (IllegalArgumentException ex) {
            System.out.println("Register " + user + " -> " + ex.getMessage());
        }
        try { UserDao.register(user, pw); } catch (IllegalArgumentException ex) { System.out.println("Register lan 2 -> " + ex.getMessage()); }
        System.out.println("Login sai mat khau -> " + (UserDao.login(user, "SaiMatKhau1".toCharArray()) ? "thanh cong" : "that bai"));
        boolean ok = UserDao.login(user, pw);
        String ticket = ok ? UserDao.newTicket() : null;
        System.out.println("Login dung mat khau -> " + (ok ? "thanh cong, Ticket = " + ticket : "that bai"));
        System.out.println(HistoryDao.tryInsert("AES", "LOGIN", user, 0, 0));
        String aesKey = "MatKhauAES@2026";
        String a1 = AESCipher.encrypt(PLAIN, aesKey);
        byte[] araw = Base64.getDecoder().decode(a1);
        System.out.println("Key AES     : " + aesKey);
        System.out.println("Ciphertext  : " + a1);
        System.out.println("Do dai      : " + araw.length + " byte = salt 16 + nonce 12 + du lieu " + (araw.length - 44) + " + tag 16");
        String aback = AESCipher.decrypt(a1, aesKey);
        System.out.println("Decrypt     : " + aback + " -> dung: " + PLAIN.equals(aback));
        System.out.println(HistoryDao.tryInsert("AES", "ENCRYPT", user, PLAIN.length(), a1.length()));
        System.out.println(HistoryDao.tryInsert("AES", "DECRYPT", user, a1.length(), aback.length()));
        char[] cs = a1.toCharArray();
        int mid = cs.length / 2;
        cs[mid] = cs[mid] == 'A' ? 'B' : 'A';
        try { AESCipher.decrypt(new String(cs), aesKey); System.out.println("Sua 1 ky tu -> (khong bao loi)"); }
        catch (Exception ex) { System.out.println("Sua 1 ky tu ban ma -> Giai ma that bai: " + ex.getClass().getSimpleName() + " (" + ex.getMessage() + ")"); }
        try { AESCipher.decrypt(a1, "SaiKhoa@2026"); } catch (Exception ex) { System.out.println("Sai Key -> Giai ma that bai: " + ex.getClass().getSimpleName()); }

        System.out.println("\n--- BAI 2.4 RC4 ---");
        String r1 = RC4Cipher.encrypt("Plaintext", "Key");
        System.out.println("Plaintext 'Plaintext', Key 'Key' -> HEX: " + r1 + " | dung chuan BBF316E8D940AF0AD3: " + r1.equals("BBF316E8D940AF0AD3"));
        System.out.println("Decrypt -> " + RC4Cipher.decrypt(r1, "Key"));
        String r2 = RC4Cipher.encrypt("pedia", "Wiki");
        String r3 = RC4Cipher.encrypt("Attack at dawn", "Secret");
        System.out.println("Vector phu: ('Wiki','pedia') -> " + r2 + " | chuan 1021BF0420: " + r2.equals("1021BF0420"));
        System.out.println("Vector phu: ('Secret','Attack at dawn') -> " + r3 + " | chuan 45A01F645FC35B383552544B9BF5: " + r3.equals("45A01F645FC35B383552544B9BF5"));
        String r4 = RC4Cipher.encrypt(PLAIN, "TranDuongYenNhi");
        System.out.println("'" + PLAIN + "', Key 'TranDuongYenNhi' -> " + r4 + " -> giai ma: " + RC4Cipher.decrypt(r4, "TranDuongYenNhi"));
        System.out.println(HistoryDao.tryInsert("RC4", "ENCRYPT", null, 9, r1.length()));

        System.out.println("\n--- BAI 2.5 Twofish (BouncyCastle, CBC, PKCS7, khoa = SHA-256(Key)) ---");
        String tfKey = "Twofish@1150080069";
        String iv = TwofishCipher.newIv();
        String tf = TwofishCipher.encrypt(PLAIN, tfKey, iv);
        System.out.println("Key        : " + tfKey);
        System.out.println("Generate IV: " + iv + " (" + iv.length() + " ky tu HEX)");
        System.out.println("Ciphertext : " + tf);
        Path tfFile = Path.of("output", "twofish_ciphertext.txt");
        Files.createDirectories(tfFile.getParent());
        Files.writeString(tfFile, TwofishCipher.toFile(iv, tf), StandardCharsets.UTF_8);
        String[] parts = TwofishCipher.fromFile(Files.readString(tfFile, StandardCharsets.UTF_8));
        System.out.println("Save File -> " + tfFile + "; Open File khoi phuc IV dung: " + parts[0].equals(iv) + ", ban ma dung: " + parts[1].equals(tf));
        String tfBack = TwofishCipher.decrypt(parts[1], tfKey, parts[0]);
        System.out.println("Decrypt sau khi Open File: " + tfBack + " -> dung: " + PLAIN.equals(tfBack));
        try { TwofishCipher.decrypt(tf, tfKey, TwofishCipher.newIv()); System.out.println("Sai IV -> khoi dau sai (CBC): giai ma khong dung ban ro"); }
        catch (Exception ex) { System.out.println("Sai IV -> " + ex.getClass().getSimpleName()); }
        try { TwofishCipher.decrypt(tf, "SaiKhoa", iv); System.out.println("Sai Key -> (khong bao loi)"); }
        catch (Exception ex) { System.out.println("Sai Key -> Giai ma that bai: " + ex.getClass().getSimpleName() + " (" + ex.getMessage() + ")"); }
        System.out.println(HistoryDao.tryInsert("Twofish", "ENCRYPT", null, PLAIN.length(), tf.length()));

        System.out.println("\n--- BAI 2.6 NANG CAO 01: AES-256-CTR ---");
        String ck = AESCTRCipher.newKey(), cn = AESCTRCipher.newNonce();
        System.out.println("Generate Key  : " + ck + " (32 byte)");
        System.out.println("Generate Nonce: " + cn + " (12 byte)");
        String ctr = AESCTRCipher.encrypt(PLAIN, ck, cn);
        int pl = PLAIN.getBytes(StandardCharsets.UTF_8).length, cl = Base64.getDecoder().decode(ctr).length;
        System.out.println("Ciphertext    : " + ctr);
        System.out.println("Do dai ban ro = " + pl + " byte, ban ma = " + cl + " byte -> bang nhau (khong dem): " + (pl == cl));
        System.out.println("Decrypt       : " + AESCTRCipher.decrypt(ctr, ck, cn));
        StringBuilder sb = new StringBuilder();
        while (sb.length() <= 1000) sb.append("Đoạn văn dài kiểm thử AES-CTR của Trần Dương Yến Nhi - 1150080069. ");
        String longText = sb.toString();
        String ctrLong = AESCTRCipher.encrypt(longText, ck, cn);
        System.out.println("Van ban dai " + longText.length() + " ky tu -> giai ma dung toan van: " + longText.equals(AESCTRCipher.decrypt(ctrLong, ck, cn))
                + "; byte ban ro = " + longText.getBytes(StandardCharsets.UTF_8).length + ", byte ban ma = " + Base64.getDecoder().decode(ctrLong).length);
        Path ctrFile = Path.of("output", "aes_ctr_ciphertext.txt");
        Files.writeString(ctrFile, AESCTRCipher.toFile(cn, ctr), StandardCharsets.UTF_8);
        String[] cp = AESCTRCipher.fromFile(Files.readString(ctrFile, StandardCharsets.UTF_8));
        System.out.println("Save File -> " + ctrFile + " (chi co NONCE va ban ma); Open File + dung Key -> " + AESCTRCipher.decrypt(cp[1], ck, cp[0]));
        System.out.println(HistoryDao.tryInsert("AES-CTR", "ENCRYPT", null, PLAIN.length(), ctr.length()));

        System.out.println("\n--- BANG dbo.crypto_history (10 dong moi nhat) ---");
        if (DbConfig.isReady()) {
            try (Connection con = DbConfig.open(); PreparedStatement ps = con.prepareStatement(
                    "SELECT TOP (10) history_id, algorithm, operation, app_username, input_length, output_length FROM dbo.crypto_history ORDER BY history_id DESC");
                 ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    System.out.printf("%3d | %-9s | %-8s | %-10s | %4d | %4d%n", rs.getLong(1), rs.getString(2), rs.getString(3), rs.getString(4), rs.getInt(5), rs.getInt(6));
                }
            }
            try (Connection con = DbConfig.open(); PreparedStatement ps = con.prepareStatement(
                    "SELECT user_id, username, DATALENGTH(salt), DATALENGTH(password_hash), CONVERT(VARCHAR(20), password_hash, 2) FROM dbo.app_users");
                 ResultSet rs = ps.executeQuery()) {
                System.out.println("--- BANG dbo.app_users ---");
                while (rs.next()) {
                    System.out.println(rs.getInt(1) + " | " + rs.getString(2) + " | salt " + rs.getInt(3) + " byte | password_hash " + rs.getInt(4) + " byte | 0x" + rs.getString(5) + "...");
                }
            }
        }
    }
}

final class CipherUtil {
    private static final SecureRandom RANDOM = new SecureRandom();
    private CipherUtil() { }
    static byte[] utf8(String s) { return s.getBytes(StandardCharsets.UTF_8); }
    static String text(byte[] b) { return new String(b, StandardCharsets.UTF_8); }
    static String b64(byte[] b) { return Base64.getEncoder().encodeToString(b); }
    static byte[] fromB64(String s) {
        try { return Base64.getDecoder().decode(s.trim()); }
        catch (IllegalArgumentException ex) { throw new IllegalArgumentException("Dữ liệu không phải Base64 hợp lệ."); }
    }
    static byte[] randomBytes(int n) { byte[] b = new byte[n]; RANDOM.nextBytes(b); return b; }
    static String hex(byte[] data) { StringBuilder sb = new StringBuilder(); for (byte b : data) sb.append(String.format("%02X", b & 0xFF)); return sb.toString(); }
    static byte[] fromHex(String hex) {
        String s = hex.trim();
        if (s.length() % 2 != 0 || !s.matches("[0-9A-Fa-f]*")) throw new IllegalArgumentException("Chuỗi HEX không hợp lệ (chỉ gồm 0-9, A-F và có số ký tự chẵn).");
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) out[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        return out;
    }
    static void requireKey(String key) { if (key == null || key.isEmpty()) throw new IllegalArgumentException("Hãy nhập Key."); }
    static byte[] concat(byte[] a, byte[] b) { byte[] o = new byte[a.length + b.length]; System.arraycopy(a, 0, o, 0, a.length); System.arraycopy(b, 0, o, a.length, b.length); return o; }
    static byte[] pbkdf2(char[] password, byte[] salt, int iterations, int bits) {
        try { return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(new PBEKeySpec(password, salt, iterations, bits)).getEncoded(); }
        catch (Exception ex) { throw new IllegalStateException("Không tạo được khóa PBKDF2", ex); }
    }
}

final class DESCipher {
    private static final String T = "DES/CBC/PKCS5Padding";
    private static SecretKeySpec key(String key) {
        CipherUtil.requireKey(key);
        byte[] k = CipherUtil.utf8(key);
        if (k.length != 8) throw new IllegalArgumentException("Khóa DES phải đúng 8 byte (gõ 8 ký tự không dấu). Hiện có " + k.length + " byte.");
        return new SecretKeySpec(k, "DES");
    }
    static String encrypt(String p, String key) throws Exception {
        byte[] iv = CipherUtil.randomBytes(8);
        Cipher c = Cipher.getInstance(T);
        c.init(Cipher.ENCRYPT_MODE, key(key), new IvParameterSpec(iv));
        return CipherUtil.b64(CipherUtil.concat(iv, c.doFinal(CipherUtil.utf8(p))));
    }
    static String decrypt(String ct, String key) throws Exception {
        byte[] all = CipherUtil.fromB64(ct);
        if (all.length < 16) throw new IllegalArgumentException("Bản mã quá ngắn hoặc bị hỏng.");
        Cipher c = Cipher.getInstance(T);
        c.init(Cipher.DECRYPT_MODE, key(key), new IvParameterSpec(Arrays.copyOfRange(all, 0, 8)));
        return CipherUtil.text(c.doFinal(Arrays.copyOfRange(all, 8, all.length)));
    }
}

final class TripleDESCipher {
    private static final String T = "DESede/CBC/PKCS5Padding";
    private static SecretKeySpec key(String key) {
        CipherUtil.requireKey(key);
        byte[] k = CipherUtil.utf8(key);
        if (k.length != 24) throw new IllegalArgumentException("Khóa DESede phải đúng 24 byte (gõ 24 ký tự không dấu). Hiện có " + k.length + " byte.");
        return new SecretKeySpec(k, "DESede");
    }
    static String encrypt(String p, String key) throws Exception {
        byte[] iv = CipherUtil.randomBytes(8);
        Cipher c = Cipher.getInstance(T);
        c.init(Cipher.ENCRYPT_MODE, key(key), new IvParameterSpec(iv));
        return CipherUtil.b64(CipherUtil.concat(iv, c.doFinal(CipherUtil.utf8(p))));
    }
    static String decrypt(String ct, String key) throws Exception {
        byte[] all = CipherUtil.fromB64(ct);
        if (all.length < 16) throw new IllegalArgumentException("Bản mã quá ngắn hoặc bị hỏng.");
        Cipher c = Cipher.getInstance(T);
        c.init(Cipher.DECRYPT_MODE, key(key), new IvParameterSpec(Arrays.copyOfRange(all, 0, 8)));
        return CipherUtil.text(c.doFinal(Arrays.copyOfRange(all, 8, all.length)));
    }
}

final class AESCipher {
    private static final int ITERATIONS = 120_000;
    static String encrypt(String p, String password) throws Exception {
        CipherUtil.requireKey(password);
        byte[] salt = CipherUtil.randomBytes(16), nonce = CipherUtil.randomBytes(12);
        byte[] key = CipherUtil.pbkdf2(password.toCharArray(), salt, ITERATIONS, 256);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        return CipherUtil.b64(CipherUtil.concat(CipherUtil.concat(salt, nonce), c.doFinal(CipherUtil.utf8(p))));
    }
    static String decrypt(String ct, String password) throws Exception {
        CipherUtil.requireKey(password);
        byte[] all = CipherUtil.fromB64(ct);
        if (all.length < 44) throw new IllegalArgumentException("Bản mã AES quá ngắn hoặc bị hỏng.");
        byte[] salt = Arrays.copyOfRange(all, 0, 16), nonce = Arrays.copyOfRange(all, 16, 28), data = Arrays.copyOfRange(all, 28, all.length);
        byte[] key = CipherUtil.pbkdf2(password.toCharArray(), salt, ITERATIONS, 256);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        return CipherUtil.text(c.doFinal(data));
    }
}

final class RC4Cipher {
    static byte[] apply(byte[] data, byte[] key) {
        if (key.length < 1 || key.length > 256) throw new IllegalArgumentException("Khóa RC4 phải từ 1 đến 256 byte.");
        int[] s = new int[256];
        for (int i = 0; i < 256; i++) s[i] = i;
        int j = 0;
        for (int i = 0; i < 256; i++) { j = (j + s[i] + (key[i % key.length] & 0xFF)) & 0xFF; int t = s[i]; s[i] = s[j]; s[j] = t; }
        byte[] out = new byte[data.length];
        int i = 0; j = 0;
        for (int k = 0; k < data.length; k++) {
            i = (i + 1) & 0xFF; j = (j + s[i]) & 0xFF;
            int t = s[i]; s[i] = s[j]; s[j] = t;
            out[k] = (byte) (data[k] ^ s[(s[i] + s[j]) & 0xFF]);
        }
        return out;
    }
    static String encrypt(String p, String key) { CipherUtil.requireKey(key); return CipherUtil.hex(apply(CipherUtil.utf8(p), CipherUtil.utf8(key))); }
    static String decrypt(String h, String key) { CipherUtil.requireKey(key); return CipherUtil.text(apply(CipherUtil.fromHex(h), CipherUtil.utf8(key))); }
}

final class TwofishCipher {
    static String newIv() { return CipherUtil.hex(CipherUtil.randomBytes(16)); }
    private static byte[] run(boolean enc, byte[] input, String key, String ivHex) throws Exception {
        CipherUtil.requireKey(key);
        byte[] iv = CipherUtil.fromHex(ivHex);
        if (iv.length != 16) throw new IllegalArgumentException("IV phải đúng 16 byte = 32 ký tự HEX. Bấm Generate IV để tạo.");
        byte[] k = MessageDigest.getInstance("SHA-256").digest(CipherUtil.utf8(key));
        BufferedBlockCipher c = new PaddedBufferedBlockCipher(CBCBlockCipher.newInstance(new TwofishEngine()));
        c.init(enc, new ParametersWithIV(new KeyParameter(k), iv));
        byte[] out = new byte[c.getOutputSize(input.length)];
        int len = c.processBytes(input, 0, input.length, out, 0);
        len += c.doFinal(out, len);
        return Arrays.copyOf(out, len);
    }
    static String encrypt(String p, String key, String iv) throws Exception { return CipherUtil.b64(run(true, CipherUtil.utf8(p), key, iv)); }
    static String decrypt(String ct, String key, String iv) throws Exception { return CipherUtil.text(run(false, CipherUtil.fromB64(ct), key, iv)); }
    static String toFile(String iv, String ct) { return "IV=" + iv.trim() + "\n" + ct.trim() + "\n"; }
    static String[] fromFile(String content) {
        String[] lines = content.trim().split("\\R", 2);
        if (lines.length < 2 || !lines[0].startsWith("IV=")) throw new IllegalArgumentException("Tệp không đúng định dạng: dòng 1 phải là IV=..., dòng 2 là bản mã.");
        return new String[] {lines[0].substring(3).trim(), lines[1].trim()};
    }
}

final class AESCTRCipher {
    static String newKey() { return CipherUtil.b64(CipherUtil.randomBytes(32)); }
    static String newNonce() { return CipherUtil.b64(CipherUtil.randomBytes(12)); }
    private static byte[] crypt(int mode, byte[] in, String kB64, String nB64) throws Exception {
        byte[] key = CipherUtil.fromB64(kB64), nonce = CipherUtil.fromB64(nB64);
        if (key.length != 32 || nonce.length != 12) throw new IllegalArgumentException("Cần Key 32 byte và Nonce 12 byte (Base64). Bấm Generate Key / Generate Nonce.");
        byte[] counter = Arrays.copyOf(nonce, 16);
        counter[15] = 1;
        Cipher c = Cipher.getInstance("AES/CTR/NoPadding");
        c.init(mode, new SecretKeySpec(key, "AES"), new IvParameterSpec(counter));
        return c.doFinal(in);
    }
    static String encrypt(String p, String k, String n) throws Exception { return CipherUtil.b64(crypt(Cipher.ENCRYPT_MODE, CipherUtil.utf8(p), k, n)); }
    static String decrypt(String ct, String k, String n) throws Exception { return CipherUtil.text(crypt(Cipher.DECRYPT_MODE, CipherUtil.fromB64(ct), k, n)); }
    static String toFile(String n, String ct) { return "NONCE=" + n.trim() + "\n" + ct.trim() + "\n"; }
    static String[] fromFile(String content) {
        String[] lines = content.trim().split("\\R", 2);
        if (lines.length < 2 || !lines[0].startsWith("NONCE=")) throw new IllegalArgumentException("Tệp không đúng định dạng: dòng 1 phải là NONCE=..., dòng 2 là bản mã.");
        return new String[] {lines[0].substring(6).trim(), lines[1].trim()};
    }
}

final class DbConfig {
    private static String server, database, user;
    private static int port;
    private static char[] password;
    static synchronized void set(String s, int p, String db, String u, char[] pw) { server = s; port = p; database = db; user = u; password = pw.clone(); }
    static synchronized void clear() { server = null; password = null; }
    static synchronized boolean isReady() { return server != null; }
    static synchronized Connection open() throws SQLException {
        if (server == null) throw new SQLException("Chưa cấu hình SQL Server.");
        return DriverManager.getConnection("jdbc:sqlserver://" + server + ":" + port + ";databaseName=" + database
                + ";encrypt=true;trustServerCertificate=true;loginTimeout=5", user, new String(password));
    }
    static String test() throws SQLException {
        try (Connection con = open()) {
            DatabaseMetaData md = con.getMetaData();
            return "Kết nối thành công: " + md.getDatabaseProductName() + " " + md.getDatabaseProductVersion() + " - database " + con.getCatalog() + " - user " + md.getUserName();
        }
    }
}

final class HistoryDao {
    static void insert(String alg, String op, String u, int in, int out) throws SQLException {
        try (Connection con = DbConfig.open(); PreparedStatement ps = con.prepareStatement(
                "INSERT INTO dbo.crypto_history(algorithm, operation, app_username, input_length, output_length) VALUES (?, ?, ?, ?, ?)")) {
            ps.setString(1, alg); ps.setString(2, op); ps.setString(3, u); ps.setInt(4, in); ps.setInt(5, out);
            ps.executeUpdate();
        }
    }
    static String tryInsert(String alg, String op, String u, int in, int out) {
        if (!DbConfig.isReady()) return "(Chưa kết nối SQL Server - chưa lưu lịch sử)";
        try { insert(alg, op, u, in, out); return "(Đã lưu lịch sử SQL Server: " + alg + " " + op + ")"; }
        catch (SQLException ex) { return "(Lỗi lưu lịch sử: " + ex.getMessage() + ")"; }
    }
}

final class UserDao {
    private static final int ITERATIONS = 120_000;
    static void register(String username, char[] password) throws SQLException {
        if (!username.matches("[A-Za-z0-9_.]{3,40}")) throw new IllegalArgumentException("Username 3-40 ký tự, chỉ gồm chữ, số, dấu _ hoặc dấu chấm.");
        if (password.length < 8) throw new IllegalArgumentException("Mật khẩu phải có ít nhất 8 ký tự.");
        byte[] salt = CipherUtil.randomBytes(16);
        byte[] hash = CipherUtil.pbkdf2(password, salt, ITERATIONS, 256);
        try (Connection con = DbConfig.open(); PreparedStatement ps = con.prepareStatement("INSERT INTO dbo.app_users(username, salt, password_hash) VALUES (?, ?, ?)")) {
            ps.setString(1, username); ps.setBytes(2, salt); ps.setBytes(3, hash);
            ps.executeUpdate();
        } catch (SQLException ex) {
            if (ex.getErrorCode() == 2627 || ex.getErrorCode() == 2601) throw new IllegalArgumentException("Username đã tồn tại, hãy chọn tên khác.");
            throw ex;
        }
    }
    static boolean login(String username, char[] password) throws SQLException {
        try (Connection con = DbConfig.open(); PreparedStatement ps = con.prepareStatement("SELECT salt, password_hash FROM dbo.app_users WHERE username = ?")) {
            ps.setString(1, username);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) return false;
                return MessageDigest.isEqual(rs.getBytes(2), CipherUtil.pbkdf2(password, rs.getBytes(1), ITERATIONS, 256));
            }
        }
    }
    static String newTicket() { return CipherUtil.hex(CipherUtil.randomBytes(16)); }
}
