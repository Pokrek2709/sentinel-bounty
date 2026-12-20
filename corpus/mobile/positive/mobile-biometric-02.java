package fixture;
import androidx.biometric.BiometricPrompt;
// Synthetic fixture: authenticate with no CryptoObject.
class UnlockGate {
    private final BiometricPrompt prompt;
    UnlockGate(BiometricPrompt prompt) { this.prompt = prompt; }
    void unlock(BiometricPrompt.PromptInfo info) {
        prompt.authenticate(info);
    }
}
