import LocalAuthentication
// Synthetic fixture r375: device-owner policy callback gate,
// no access-control / secure-enclave binding.
func confirmPayment() {
    let context = LAContext()
    var error: NSError?
    if context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) {
        context.evaluatePolicy(.deviceOwnerAuthentication,
                               localizedReason: "Confirm") { ok, _ in
            if ok { sendPayment() }
        }
    }
}
