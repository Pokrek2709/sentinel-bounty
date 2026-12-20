package fixture
import javax.crypto.Cipher
// Synthetic fixture: AES in ECB mode leaks plaintext structure.
class VaultCipher {
    fun encrypt(data: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/ECB/PKCS5Padding")
        return cipher.doFinal(data)
    }
}
