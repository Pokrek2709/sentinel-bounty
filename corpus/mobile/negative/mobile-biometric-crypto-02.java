package fixture;
import androidx.biometric.BiometricPrompt;
import javax.crypto.Cipher;
// Safe: CryptoObject binds the prompt to the key operation.
class UnlockGate {
    private final BiometricPrompt prompt;
    UnlockGate(BiometricPrompt prompt) { this.prompt = prompt; }
    void unlock(BiometricPrompt.PromptInfo info, Cipher cipher) {
        prompt.authenticate(info, new BiometricPrompt.CryptoObject(cipher));
    }
}
