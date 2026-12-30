# Recon wajib sebelum hunting (r504, 31 Dec 2026)

Atas kata user 31 Dec 2026 02:29 WIB: sebelum melakukan hunting
harus melakukan recon terlebih dahulu untuk melihat detail,
scope, dan sebagainya, lalu mengirimkan detail kebutuhan hunting
seperti akun dan sebagainya, agar bisa melakukan hunting target
secara keseluruhan. Dilanjutkan atas kata eksplisit user
"Lanjutkan r504 terparkir".

## Aturan

1. Recon wajib sebelum hunting target apa pun, kecuali recon
   target itu sudah tercatat dan masih segar. Recon read-only
   publik memverifikasi dari halaman resmi: detail program,
   scope in/out, reward per severity, submit, safe harbor,
   automated/scanner, AI, fee/deposit/KYC/enroll, permukaan uji,
   skor bau, dan gerbang.
2. Setelah recon, sebelum hunting, kirim detail kebutuhan
   hunting ke user: akun (jumlah/jenis/role, dua akun IDOR),
   store/workspace/org test, wallet testnet/devnet, KYC/modal/
   deposit (bermodal di-skip), link daftar resmi, risiko yang
   perlu diterima user, dan permukaan yang belum bisa diuji
   tanpa kebutuhan itu.
3. Hunting keseluruhan dimulai setelah kebutuhan siap, atau
   user eksplisit memerintahkan permukaan terjangkau saja.
   Kekurangan kebutuhan = gerbang tercatat, bukan honestly-empty,
   tanpa tanda selesai.
4. Laporan tiap ronde terpisah; recon dan hunting ronde berbeda.

Aturan ini tidak mengubah batas lain: tanpa scanner live tanpa
izin program, tanpa modal, tanpa submit/email tanpa kandidat
lolos gerbang, akun/identitas adalah langkah user.
