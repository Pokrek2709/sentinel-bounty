package fixture
import okhttp3.CertificatePinner
import okhttp3.OkHttpClient
// Safe: certificate pinning on the API host.
class ApiClient {
    val client = OkHttpClient.Builder()
        .certificatePinner(
            CertificatePinner.Builder()
                .add("api.example.invalid", "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
                .build())
        .build()
}
