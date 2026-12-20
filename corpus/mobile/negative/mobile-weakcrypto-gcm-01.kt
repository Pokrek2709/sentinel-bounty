package fixture
import javax.crypto.Cipher
// Safe: AES-GCM authenticated encryption.
class VaultCipher {
    fun encrypt(data: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        return cipher.doFinal(data)
    }
}
