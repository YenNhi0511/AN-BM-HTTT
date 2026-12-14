// LAB 5 (Mat ma) - Ham bam, chung chi so, BCrypt.
// Chuong trinh kiem thu chay cac lop xu ly cua bai (HashUtil, MD5Util, SHAUtil, FileHashUtil, SSLUtil, BCryptUtil, UserDao, HistoryDao).
// Chay: java -cp "../lib/*" -Dstdout.encoding=UTF-8 KiemThuLab5.java
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.mindrot.jbcrypt.BCrypt;

public class KiemThuLab5 {
    static final String[] STD = {
        "900150983cd24fb0d6963f7d28e17f72",
        "a9993e364706816aba3e25717850c26c9cd0d89d",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"};

    public static void main(String[] args) throws Exception {
        System.out.println("===== LAB 5 - HAM BAM, CHUNG CHI SO, BCRYPT (Java " + System.getProperty("java.version") + ") =====");
        HistoryDao.connect("127.0.0.1", 1433, "LAB5_HamBam", "lab5_user", "LabUser@2026");

        System.out.println("\n--- BAI 5.1 MD5 ---");
        String m1 = MD5Util.md5("abc");
        System.out.println("MD5(\"abc\") = " + m1 + " (" + m1.length() + " ky tu) | dung chuan: " + m1.equals(STD[0]));
        System.out.println(HistoryDao.tryInsertDigest("MD5", "TEXT", null, m1));
        System.out.println("MD5(\"abd\") = " + MD5Util.md5("abd") + " -> khac hoan toan (hieu ung tuyet lo)");
        StringBuilder page = new StringBuilder();
        while (page.length() < 3000) page.append("Một trang văn bản dài để băm MD5 - Trần Dương Yến Nhi - 1150080069. ");
        String mp = MD5Util.md5(page.toString());
        System.out.println("MD5(van ban " + page.length() + " ky tu) = " + mp + " (" + mp.length() + " ky tu)");
        String me = MD5Util.md5("");
        System.out.println("MD5(\"\") = " + me + " | dung chuan d41d8cd98f00b204e9800998ecf8427e: " + me.equals("d41d8cd98f00b204e9800998ecf8427e"));
        int diff = 0;
        String ma = MD5Util.md5("abc"), mb = MD5Util.md5("abd");
        for (int i = 0; i < ma.length(); i++) diff += Integer.bitCount(Integer.parseInt(ma.substring(i, i + 1), 16) ^ Integer.parseInt(mb.substring(i, i + 1), 16));
        System.out.println("So bit khac nhau giua MD5(abc) va MD5(abd): " + diff + "/128");

        System.out.println("\n--- BAI 5.2 Ho SHA ---");
        String s1 = SHAUtil.sha1("abc"), s256 = SHAUtil.sha256("abc"), s512 = SHAUtil.sha512("abc");
        System.out.println("SHA-1  (\"abc\") = " + s1 + " (" + s1.length() + ") dung chuan: " + s1.equals(STD[1]));
        System.out.println("SHA-256(\"abc\") = " + s256 + " (" + s256.length() + ") dung chuan: " + s256.equals(STD[2]));
        System.out.println("SHA-512(\"abc\") = " + s512 + " (" + s512.length() + ") dung chuan: " + s512.equals(STD[3]));
        HistoryDao.tryInsertDigest("SHA-1", "TEXT", null, s1);
        HistoryDao.tryInsertDigest("SHA-256", "TEXT", null, s256);
        System.out.println(HistoryDao.tryInsertDigest("SHA-512", "TEXT", null, s512));
        System.out.println("Bang 5.8:");
        System.out.println("Dau vao | MD5 (32) | SHA-1 (40) | SHA-256 (64) | SHA-512 (16 ky tu dau)");
        for (String in : new String[] {"abc", "abd", "Trần Dương Yến Nhi - An toàn bảo mật"}) {
            System.out.println(in + " | " + MD5Util.md5(in) + " | " + SHAUtil.sha1(in) + " | " + SHAUtil.sha256(in) + " | " + SHAUtil.sha512(in).substring(0, 16) + "...");
        }

        System.out.println("\n--- BAI 5.3 Kiem tra toan ven tep (SHA-256) ---");
        Path dir = Path.of("output");
        Files.createDirectories(dir);
        Path f = dir.resolve("hopdong.txt");
        String original = "Hợp đồng số 01/2026. Bên A trả cho bên B 10.000.000 đồng.";
        Files.writeString(f, original, StandardCharsets.UTF_8);
        String h1 = FileHashUtil.sha256(f);
        System.out.println("Choose File: " + f + " (" + Files.size(f) + " byte)");
        System.out.println("File Hash  : " + h1);
        HistoryDao.tryInsertDigest("SHA-256", "FILE", f.getFileName().toString(), h1);
        Path side = FileHashUtil.saveHash(f);
        System.out.println("Save Hash  -> " + side + ": " + Files.readString(side, StandardCharsets.UTF_8).trim());
        System.out.println("Verify Hash (nguyen ven)          -> " + (FileHashUtil.verify(f) ? "MATCH" : "MISMATCH"));
        Files.writeString(f, original.replace("10.000.000", "90.000.000"), StandardCharsets.UTF_8);
        System.out.println("Sua 10.000.000 thanh 90.000.000 -> SHA-256 moi " + FileHashUtil.sha256(f));
        System.out.println("Verify Hash (da bi sua)           -> " + (FileHashUtil.verify(f) ? "MATCH" : "MISMATCH"));
        Files.writeString(f, original, StandardCharsets.UTF_8);
        System.out.println("Sua tra lai nhu cu -> Verify Hash -> " + (FileHashUtil.verify(f) ? "MATCH" : "MISMATCH"));
        Path noSide = dir.resolve("chua_co_hash.txt");
        Files.writeString(noSide, "abc", StandardCharsets.UTF_8);
        Files.deleteIfExists(FileHashUtil.sidecar(noSide));
        try { FileHashUtil.verify(noSide); } catch (IllegalStateException ex) { System.out.println("Verify tep chua co .sha256 -> " + ex.getMessage()); }

        System.out.println("\n--- BAI 5.4 Chung chi X.509 tu ky (RSA 2048, SHA256withRSA, 365 ngay) ---");
        X509Certificate cert = SSLUtil.generate("lab5.local", "Truong DH Tai nguyen va Moi truong TPHCM", "Khoa CNTT - 11CNPM1", "Ho Chi Minh", "Ho Chi Minh", "vn");
        System.out.println(SSLUtil.describe(cert));
        System.out.println("Version: v" + cert.getVersion() + "; Issuer = Subject (tu ky): " + cert.getIssuerX500Principal().equals(cert.getSubjectX500Principal()) + "; cert.verify(publicKey) thanh cong");
        Path pem = dir.resolve("lab5_certificate.pem.txt");
        Files.writeString(pem, SSLUtil.toPem(cert), StandardCharsets.UTF_8);
        Files.writeString(dir.resolve("lab5_certificate.crt"), SSLUtil.toPem(cert), StandardCharsets.UTF_8);
        String pemText = SSLUtil.toPem(cert);
        System.out.println("Save Certificate -> " + pem + " (" + pemText.lines().count() + " dong PEM, DER " + cert.getEncoded().length + " byte)");
        System.out.println(pemText.lines().limit(3).reduce((a, b) -> a + "\n" + b).get() + "\n...");
        System.out.println(HistoryDao.tryInsertCertificate(cert));
        try { SSLUtil.generate("", "O", "OU", "L", "ST", "VN"); } catch (IllegalArgumentException ex) { System.out.println("De trong CN -> " + ex.getMessage()); }
        try { SSLUtil.generate("lab5.local", "O", "OU", "L", "ST", "VNM"); } catch (IllegalArgumentException ex) { System.out.println("C = VNM -> " + ex.getMessage()); }

        System.out.println("\n--- BAI 5.5 NANG CAO: BCrypt (cost 12) ---");
        long t0 = System.currentTimeMillis();
        String b1 = BCryptUtil.hash("MatKhau@123");
        long ms1 = System.currentTimeMillis() - t0;
        t0 = System.currentTimeMillis();
        String b2 = BCryptUtil.hash("MatKhau@123");
        long ms2 = System.currentTimeMillis() - t0;
        System.out.println("Hash lan 1: " + b1 + " (" + b1.length() + " ky tu, " + ms1 + " ms)");
        System.out.println("Hash lan 2: " + b2 + " (" + b2.length() + " ky tu, " + ms2 + " ms)");
        System.out.println("Hai chuoi khac nhau (salt khac): " + !b1.equals(b2) + "; salt lan 1 = " + b1.substring(7, 29) + ", hash = " + b1.substring(29));
        System.out.println("Verify MatKhau@123 voi lan 1 -> " + (BCryptUtil.verify("MatKhau@123", b1) ? "ĐÚNG mật khẩu" : "SAI mật khẩu"));
        System.out.println("Verify MatKhau@123 voi lan 2 -> " + (BCryptUtil.verify("MatKhau@123", b2) ? "ĐÚNG mật khẩu" : "SAI mật khẩu"));
        System.out.println("Verify MatKhau@124            -> " + (BCryptUtil.verify("MatKhau@124", b1) ? "ĐÚNG mật khẩu" : "SAI mật khẩu"));
        try { BCryptUtil.hash("123"); } catch (IllegalArgumentException ex) { System.out.println("Password 123 -> " + ex.getMessage()); }
        try { BCryptUtil.verify("MatKhau@123", "5f4dcc3b5aa765d61d8327deb882cf99"); } catch (IllegalArgumentException ex) { System.out.println("Verify voi chuoi MD5 -> " + ex.getMessage()); }
        for (int cost : new int[] {10, 12, 14}) {
            long t = System.currentTimeMillis();
            BCrypt.hashpw("MatKhau@123", BCrypt.gensalt(cost));
            System.out.println("  cost " + cost + " (2^" + cost + " vong): " + (System.currentTimeMillis() - t) + " ms");
        }
        long ts = System.nanoTime();
        for (int i = 0; i < 100_000; i++) SHAUtil.sha256("MatKhau@" + i);
        System.out.printf("  So sanh: 100 000 lan SHA-256 mat %.0f ms (qua nhanh de luu mat khau)%n", (System.nanoTime() - ts) / 1e6);
        String uname = "yennhi_1150080069";
        try { UserDao.register(uname, "MatKhau@123"); System.out.println("Register SQL " + uname + " -> thanh cong"); }
        catch (IllegalArgumentException ex) { System.out.println("Register SQL " + uname + " -> " + ex.getMessage()); }
        try { UserDao.register(uname, "MatKhau@123"); } catch (IllegalArgumentException ex) { System.out.println("Register lan 2 -> " + ex.getMessage()); }
        System.out.println("Login SQL dung mat khau -> " + (UserDao.login(uname, "MatKhau@123") ? "Đăng nhập thành công" : "Sai username hoặc mật khẩu"));
        System.out.println("Login SQL sai mat khau  -> " + (UserDao.login(uname, "MatKhau@124") ? "Đăng nhập thành công" : "Sai username hoặc mật khẩu"));

        System.out.println("\n--- 03_KIEM_TRA.sql ---");
        HistoryDao.print();
    }
}

final class HashUtil {
    static String hashText(String text, String alg) throws Exception { return toHex(MessageDigest.getInstance(alg).digest(text.getBytes(StandardCharsets.UTF_8))); }
    static String hashFile(Path file, String alg) throws Exception {
        MessageDigest md = MessageDigest.getInstance(alg);
        try (InputStream in = Files.newInputStream(file)) {
            byte[] buf = new byte[8192]; int n;
            while ((n = in.read(buf)) > 0) md.update(buf, 0, n);
        }
        return toHex(md.digest());
    }
    static String toHex(byte[] d) { StringBuilder sb = new StringBuilder(); for (byte b : d) sb.append(String.format("%02x", b & 0xFF)); return sb.toString(); }
}

final class MD5Util { static String md5(String t) throws Exception { return HashUtil.hashText(t, "MD5"); } }

final class SHAUtil {
    static String sha1(String t) throws Exception { return HashUtil.hashText(t, "SHA-1"); }
    static String sha256(String t) throws Exception { return HashUtil.hashText(t, "SHA-256"); }
    static String sha512(String t) throws Exception { return HashUtil.hashText(t, "SHA-512"); }
}

final class FileHashUtil {
    static String sha256(Path f) throws Exception { return HashUtil.hashFile(f, "SHA-256"); }
    static Path sidecar(Path f) { return f.resolveSibling(f.getFileName() + ".sha256"); }
    static Path saveHash(Path f) throws Exception {
        Path side = sidecar(f);
        Files.writeString(side, sha256(f) + "  " + f.getFileName() + System.lineSeparator(), StandardCharsets.UTF_8);
        return side;
    }
    static boolean verify(Path f) throws Exception {
        Path side = sidecar(f);
        if (!Files.exists(side)) throw new IllegalStateException("Chưa có tệp " + side.getFileName() + ". Hãy bấm Save Hash trước.");
        return Files.readString(side, StandardCharsets.UTF_8).trim().split("\\s+")[0].equalsIgnoreCase(sha256(f));
    }
}

final class SSLUtil {
    static X509Certificate generate(String cn, String o, String ou, String l, String st, String c) throws Exception {
        if (cn.isBlank()) throw new IllegalArgumentException("CN (Common Name) không được để trống.");
        if (!c.isBlank() && !c.trim().matches("[A-Za-z]{2}")) throw new IllegalArgumentException("C (Country) phải là mã 2 chữ cái, ví dụ VN.");
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(2048);
        KeyPair kp = gen.generateKeyPair();
        X500NameBuilder dn = new X500NameBuilder(BCStyle.INSTANCE);
        dn.addRDN(BCStyle.CN, cn.trim());
        add(dn, BCStyle.O, o); add(dn, BCStyle.OU, ou); add(dn, BCStyle.L, l); add(dn, BCStyle.ST, st); add(dn, BCStyle.C, c.toUpperCase());
        X500Name name = dn.build();
        Instant now = Instant.now();
        BigInteger serial = new BigInteger(64, new SecureRandom()).setBit(63);
        JcaX509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(name, serial, Date.from(now.minusSeconds(60)), Date.from(now.plusSeconds(365L * 24 * 3600)), name, kp.getPublic());
        X509Certificate cert = new JcaX509CertificateConverter().getCertificate(b.build(new JcaContentSignerBuilder("SHA256withRSA").build(kp.getPrivate())));
        cert.verify(kp.getPublic());
        return cert;
    }
    private static void add(X500NameBuilder b, org.bouncycastle.asn1.ASN1ObjectIdentifier oid, String v) { if (v != null && !v.isBlank()) b.addRDN(oid, v.trim()); }
    static String toPem(X509Certificate cert) throws Exception {
        return "-----BEGIN CERTIFICATE-----\n" + Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(cert.getEncoded()) + "\n-----END CERTIFICATE-----\n";
    }
    static String fingerprint(X509Certificate cert) throws Exception { return HashUtil.toHex(MessageDigest.getInstance("SHA-256").digest(cert.getEncoded())); }
    static String describe(X509Certificate cert) throws Exception {
        return "Subject : " + cert.getSubjectX500Principal().getName() + "\n"
             + "Issuer : " + cert.getIssuerX500Principal().getName() + "\n"
             + "Serial : " + cert.getSerialNumber().toString(16).toUpperCase() + "\n"
             + "Valid : " + cert.getNotBefore() + " -> " + cert.getNotAfter() + "\n"
             + "Algorithm : " + cert.getSigAlgName() + ", khóa " + cert.getPublicKey().getAlgorithm() + " 2048 bit\n"
             + "SHA-256 fingerprint: " + fingerprint(cert);
    }
}

final class BCryptUtil {
    static final int COST = 12;
    static String hash(String pw) {
        if (pw.length() < 8) throw new IllegalArgumentException("Mật khẩu phải có ít nhất 8 ký tự.");
        return BCrypt.hashpw(pw, BCrypt.gensalt(COST));
    }
    static boolean verify(String pw, String hash) {
        if (hash == null || !hash.startsWith("$2")) throw new IllegalArgumentException("Chuỗi BCrypt không hợp lệ (phải bắt đầu bằng $2).");
        return BCrypt.checkpw(pw, hash);
    }
}

final class HistoryDao {
    static String url, user, pass;
    static void connect(String server, int port, String db, String u, String p) {
        url = "jdbc:sqlserver://" + server + ":" + port + ";databaseName=" + db + ";encrypt=true;trustServerCertificate=true;loginTimeout=5";
        user = u; pass = p;
        try (Connection con = DriverManager.getConnection(url, user, pass)) {
            System.out.println("[SQL] Kết nối thành công: " + con.getMetaData().getDatabaseProductName() + " - database " + con.getCatalog() + " - user " + user);
        } catch (SQLException ex) { url = null; System.out.println("[SQL] Kết nối thất bại: " + ex.getMessage()); }
    }
    static Connection open() throws SQLException { if (url == null) throw new SQLException("Chưa cấu hình SQL Server."); return DriverManager.getConnection(url, user, pass); }
    static String tryInsertDigest(String alg, String type, String file, String hash) {
        if (url == null) return "(Chưa kết nối SQL Server - chưa lưu lịch sử)";
        try (Connection con = open(); PreparedStatement ps = con.prepareStatement("INSERT INTO dbo.HashHistory(Algorithm, InputType, FileName, HashValue) VALUES (?, ?, ?, ?)")) {
            ps.setString(1, alg); ps.setString(2, type); ps.setString(3, file); ps.setString(4, hash);
            ps.executeUpdate();
            return "(Đã lưu lịch sử SQL Server)";
        } catch (SQLException ex) { return "(Lỗi lưu lịch sử: " + ex.getMessage() + ")"; }
    }
    static String tryInsertCertificate(X509Certificate cert) {
        if (url == null) return "(Chưa kết nối SQL Server - chưa lưu lịch sử)";
        try (Connection con = open(); PreparedStatement ps = con.prepareStatement("INSERT INTO dbo.CertificateHistory(SubjectDN, SerialHex, Sha256Fingerprint) VALUES (?, ?, ?)")) {
            ps.setString(1, cert.getSubjectX500Principal().getName());
            ps.setString(2, cert.getSerialNumber().toString(16).toUpperCase());
            ps.setString(3, SSLUtil.fingerprint(cert));
            ps.executeUpdate();
            return "(Đã lưu thông tin chứng chỉ vào SQL Server)";
        } catch (Exception ex) { return "(Lỗi lưu lịch sử: " + ex.getMessage() + ")"; }
    }
    static void print() throws SQLException {
        if (url == null) return;
        try (Connection con = open()) {
            try (ResultSet rs = con.createStatement().executeQuery("SELECT TOP (10) Id, Algorithm, InputType, FileName, LEFT(HashValue, 24) FROM dbo.HashHistory ORDER BY Id DESC")) {
                System.out.println("dbo.HashHistory: Id | Algorithm | InputType | FileName | HashValue (24 ky tu dau)");
                while (rs.next()) System.out.printf("  %d | %s | %s | %s | %s...%n", rs.getLong(1), rs.getString(2), rs.getString(3), rs.getString(4), rs.getString(5));
            }
            try (ResultSet rs = con.createStatement().executeQuery("SELECT Id, Username, PasswordHash FROM dbo.PasswordUsers ORDER BY Id")) {
                System.out.println("dbo.PasswordUsers: Id | Username | PasswordHash (chi co chuoi BCrypt, khong co mat khau goc)");
                while (rs.next()) System.out.printf("  %d | %s | %s%n", rs.getInt(1), rs.getString(2), rs.getString(3));
            }
            try (ResultSet rs = con.createStatement().executeQuery("SELECT Id, SubjectDN, SerialHex, Sha256Fingerprint FROM dbo.CertificateHistory ORDER BY Id")) {
                System.out.println("dbo.CertificateHistory: Id | SubjectDN | SerialHex | Sha256Fingerprint");
                while (rs.next()) System.out.printf("  %d | %s | %s | %s%n", rs.getInt(1), rs.getString(2), rs.getString(3), rs.getString(4));
            }
        }
    }
}

final class UserDao {
    static void register(String username, String password) throws SQLException {
        if (username.isBlank()) throw new IllegalArgumentException("Hãy nhập Username.");
        try (Connection con = HistoryDao.open(); PreparedStatement ps = con.prepareStatement("INSERT INTO dbo.PasswordUsers(Username, PasswordHash) VALUES (?, ?)")) {
            ps.setString(1, username.trim());
            ps.setString(2, BCryptUtil.hash(password));
            ps.executeUpdate();
        } catch (SQLException ex) {
            if (ex.getErrorCode() == 2627 || ex.getErrorCode() == 2601) throw new IllegalArgumentException("Username đã tồn tại.");
            throw ex;
        }
    }
    static boolean login(String username, String password) throws SQLException {
        try (Connection con = HistoryDao.open(); PreparedStatement ps = con.prepareStatement("SELECT PasswordHash FROM dbo.PasswordUsers WHERE Username = ?")) {
            ps.setString(1, username.trim());
            try (ResultSet rs = ps.executeQuery()) { return rs.next() && BCryptUtil.verify(password, rs.getString(1)); }
        }
    }
}
