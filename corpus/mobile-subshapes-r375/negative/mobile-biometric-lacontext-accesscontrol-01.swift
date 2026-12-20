import LocalAuthentication
import Security
// Safe: biometric evaluation bound to a Keychain access
// control (biometryCurrentSet), not a bare success callback.
func unlockVault() {
    var error: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        [.privateKeyUsage, .biometryCurrentSet], &error) else { return }
    let context = LAContext()
    context.evaluateAccessControl(access, operation: .useItem,
                                  localizedReason: "Unlock vault") { success, _ in
        if success { openVault() }
    }
}
