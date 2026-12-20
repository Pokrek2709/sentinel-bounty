package fixture
import androidx.biometric.BiometricPrompt
// Synthetic fixture: biometric gate not bound to a key operation;
// a hooked success callback unlocks the vault.
class UnlockGate(private val prompt: BiometricPrompt) {
    fun unlock(info: BiometricPrompt.PromptInfo) {
        prompt.authenticate(info)
    }
}
