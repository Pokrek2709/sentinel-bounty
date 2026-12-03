// REAL-CRATE excerpt — verbatim code from the `libp2p-quic` crate, NOT synthetic.
// Source: libp2p-quic 0.13.0, `src/connection/connecting.rs`, lines 53-69
// (`Connecting::remote_peer_id`, inside `impl Connecting`).
// Tarball: https://static.crates.io/crates/libp2p-quic/libp2p-quic-0.13.0.crate
// SHA-256 verified against the crates.io index:
//   8dc448b2de9f4745784e3751fe8bc6c473d01b8317edd5ababcb0dec803d843f
// No lines edited, no lines reordered; surrounding code omitted, nothing added.
// Advisory: RUSTSEC-2026-0525 (CVE-2026-61544) — after the QUIC handshake, the
// peer's libp2p TLS certificate is parsed a second time to get its peer ID and
// the result is unwrapped with `expect`, on the assumption it cannot fail
// because the certificate was already validated. A remote peer can present a
// certificate about to expire and delay the handshake past expiry, so the
// second parse fails and the process panics. Fixed in commit
// 212f3774af048e2cecfb2e6b1e08477685e52b22 (patched >= 0.13.1), which replaced
// all four `expect` calls below (original-file lines 59, 61, 64, 66) with
// error returns; the advisory's flaw is the certificate-parse expect at
// original-file line 66.
// CWE-754 (Improper Check for Unusual or Exceptional Conditions).
// Expected detector: rust-unwrap-expect.

impl Connecting {
    /// Returns the address of the node we're connected to.
    /// Panics if the connection is still handshaking.
    fn remote_peer_id(connection: &quinn::Connection) -> PeerId {
        let identity = connection
            .peer_identity()
            .expect("connection got identity because it passed TLS handshake; qed");
        let certificates: Box<Vec<CertificateDer>> =
            identity.downcast().expect("we rely on rustls feature; qed");
        let end_entity = certificates
            .first()
            .expect("there should be exactly one certificate; qed");
        let p2p_cert = libp2p_tls::certificate::parse(end_entity)
            .expect("the certificate was validated during TLS handshake; qed");
        p2p_cert.peer_id()
    }
}
