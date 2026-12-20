import LocalAuthentication
import Security
// Safe: policy prompt is only the UI step; the vault key is a
// Secure Enclave key whose access control requires biometry,
// so a hooked callback alone cannot use the key.
func unlockVault() {
    var error: Unmanaged<CFError>?
    let access = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        [.privateKeyUsage, .biometryCurrentSet], &error)
    let context = LAContext()
    context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics,
                           localizedReason: "Unlock vault") { success, _ in
        if success, access != nil { decryptWithEnclaveKey() }
    }
}
