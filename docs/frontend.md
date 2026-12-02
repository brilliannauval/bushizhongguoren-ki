# SecureBox Frontend

Catatan ini merangkum frontend SecureBox saat ini dan alur yang tersedia di halaman web. Antarmuka memakai HTML, CSS, dan JavaScript tanpa framework, dengan halaman statis utama di `securebox/static/`.

## Struktur halaman

- **My encrypted files** — daftar file milik pengguna, status pemrosesan, detail file, perbandingan AES/DES/RC4, dan penghapusan.
- **Discover** — pencarian dan filter publikasi. Yang ditampilkan adalah metadata publik seperti judul, deskripsi, kategori, kata kunci, pemilik, dan format file. Isi file tetap dibatasi.
- **Shared with me** — impor paket akses, melihat detail item yang sudah diimpor, meminta konten melalui grant, membaca PDF/gambar/video, atau mengunduh file yang diizinkan.
- **My publications** — melihat, mengubah, menerbitkan, dan membatalkan publikasi metadata file.
- **Access requests** — melihat request masuk/keluar; pemilik bisa menolak, menyetujui, menyalin atau mengunduh paket key, serta mencabut grant aktif.
- **Private profile** — formulir profil privat yang sudah terhubung ke API profil yang tersedia.

Burger menu berada di kiri wordmark. Setiap pilihan membuka panel halaman tersendiri. Pengelolaan key dan verifikasi tanda tangan berada pada detail file, bukan sebagai halaman burger tersendiri.

## Detail file dan publikasi

Dari **My encrypted files**, tombol **Details** menampilkan nama, format, ukuran, dan status file. Pemilik dapat memilih **Publish to Discover**, lalu mengisi judul, deskripsi, kategori, dan kata kunci. Publikasi hanya dapat dibuat setelah pemrosesan file selesai. Unpublish menghapus metadata dari Discover; isi file tidak ditampilkan di sana.

Untuk demo tanpa API sharing, data publikasi dan request disimpan di `localStorage` browser. Alur request dan approval dapat dicoba dengan dua akun pada browser/profil penyimpanan yang sama.

## Alur key sharing

Alur mengikuti status pada rancangan: `pending` → `awaiting_key` → `active`, dengan penolakan dan revoke sebagai status terpisah. Approval tidak langsung membuka isi file. Pemilik menyalin atau mengunduh paket `.sbkey` dan mengirimkannya melalui email/WhatsApp; penerima menempelkan paket itu pada **Shared with me**. Konten hanya diminta setelah impor melalui endpoint grant.

Frontend mencoba kontrak API rancangan untuk publikasi, request, approval, ekspor/impor key, revoke, shared items, dan pembacaan konten. Jika route sharing tidak tersedia, antarmuka memakai alur demo lokal. Paket di mode demo diberi penanda simulasi dan bukan ciphertext/key yang dapat digunakan untuk dekripsi.

## Key dan tanda tangan PDF

Di detail file milik sendiri, pemilik dapat melihat status pasangan key enkripsi dan signing, membuat placeholder demo, dan mencabut key melalui endpoint bila tersedia. Pasangan key menggunakan fungsi terpisah sesuai rancangan: RSA-OAEP untuk enkripsi key sharing dan RSA-2048/SHA-256 untuk signing.

Untuk PDF, antarmuka menyediakan **Sign PDF**, **Download signed copy**, dan **Verify signature**. Tombol signing dan unduhan terhubung ke kontrak endpoint tanda tangan. Unduhan tetap nonaktif sampai API menyediakan record tanda tangan. Hasil verifikasi menampilkan status dari API, termasuk valid, valid but untrusted, modified, invalid, unsigned, atau unsupported. Pada file bersama, detail dan verifikasi tersedia setelah grant diimpor.

Pasangan key placeholder di browser hanya menyimpan fingerprint demo. Placeholder itu bukan pasangan key sungguhan. Tanpa backend signature, frontend tidak membuat file PDF yang diklaim bertanda tangan.

## Perubahan terbaru

### FE Assignment 2 dan 3 sesuai notes dan design

- **Assignment 2:** Discover menampilkan metadata publik dengan search dan filter; detail file menyediakan pilihan publish/unpublish beserta judul, deskripsi, kategori, dan keywords. My publications dan Access requests menjadi halaman terpisah.
- Alur access request mencakup purpose, approve/reject, status `pending` → `awaiting_key` → `active`, salin/unduh paket key, impor paket, Shared with me, revoke, serta permintaan buka/unduh konten melalui grant. Approval sendiri tidak membuka file.
- Frontend memakai kontrak endpoint sharing dari rancangan bila route tersedia. Karena route sharing belum ada di checkout ini, demo `localStorage` tetap dipakai sebagai fallback. Paket demo ditandai simulasi dan bukan key/ciphertext sungguhan.
- **Assignment 3:** detail PDF milik sendiri menyediakan tampilan status pasangan key terpisah, setup/revoke key, Sign PDF, unduh salinan bertanda tangan, dan Verify signature. Detail PDF di Shared with me juga menyediakan verifikasi. Aksi tersebut terhubung ke kontrak endpoint signature/key; tanpa API, key hanya placeholder dan PDF sungguhan tidak ditandatangani.
- Hasil verifikasi dapat menampilkan status API valid, valid but untrusted, modified, invalid, unsigned, atau unsupported. My keys dan verifikasi berada di konteks detail file, tidak menjadi item burger tersendiri.

### Perubahan endpoint terbaru — ketahanan daftar file

Endpoint `GET /api/v1/items` membuka metadata terenkripsi untuk tiap file. Sebelumnya, satu metadata yang gagal diautentikasi dapat membuat endpoint gagal seluruhnya dan frontend menampilkan `internal_error` pada daftar.

Sekarang endpoint menangani `EnvelopeError` per item. Item yang metadata-nya tidak bisa dibaca tetap muncul dengan status **Metadata unavailable**, nama pengganti, ukuran, dan pesan aman. Item lain tetap dikembalikan. Frontend menampilkan status tersebut dan tidak menawarkan perbandingan cipher untuk item itu; file aslinya tetap terenkripsi.

Perubahan ini menjaga daftar tetap terbaca, tetapi tidak memulihkan metadata yang rusak atau tidak cocok dengan kunci konfigurasi. Jika semua item mendapat status tersebut, konfigurasi `KEK_V1` dan log server perlu diperiksa.

## File implementasi

- `securebox/static/index.html` — struktur halaman, navigasi, modal detail, key, signature, dan viewer konten.
- `securebox/static/styles.css` — tata letak responsif, drawer burger, katalog, modal, status, dan viewer.
- `securebox/static/app.js` — autentikasi, daftar item, adapter API, fallback demo `localStorage`, request/access flow, key, signature, dan viewer.
- `securebox/api/routes/items.py` — API item dan fallback per-item untuk metadata yang gagal dibuka.

## Batasan integrasi saat ini

Checkout ini belum memiliki route backend untuk publication, access request, grants, user keys, atau digital signatures. Frontend memiliki adapter ke kontrak endpoint pada rancangan dan fallback demo untuk sharing. Fitur kriptografi dan pembukaan konten sungguhan memerlukan route serta layanan backend tersebut.
