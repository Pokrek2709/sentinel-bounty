package fixture;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
// Safe: PBKDF2 with a per-user salt for password hashing.
class PasswordHash {
    byte[] hash(char[] password, byte[] salt) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(password, salt, 210000, 256);
        return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
            .generateSecret(spec).getEncoded();
    }
}
