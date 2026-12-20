import LocalAuthentication
// Synthetic fixture r375: event-bound biometric gate; the
// success callback alone unlocks, no key operation bound.
func unlockVault() {
    let context = LAContext()
    context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics,
                           localizedReason: "Unlock vault") { success, _ in
        if success { openVault() }
    }
}
