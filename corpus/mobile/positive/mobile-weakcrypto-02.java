package fixture;
import java.security.MessageDigest;
// Synthetic fixture: unsalted MD5 used to hash a password.
class PasswordHash {
    byte[] hash(String password) throws Exception {
        return MessageDigest.getInstance("MD5").digest(password.getBytes("UTF-8"));
    }
}
