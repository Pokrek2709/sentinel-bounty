package fixture
import androidx.biometric.BiometricPrompt
import javax.crypto.Cipher
// Safe: biometric success is bound to a CryptoObject cipher.
class UnlockGate(private val prompt: BiometricPrompt) {
    fun unlock(info: BiometricPrompt.PromptInfo, cipher: Cipher) {
        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }
}
