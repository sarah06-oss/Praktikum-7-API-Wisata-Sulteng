# API Wisata Sulawesi Tengah

## Prasyarat
Node.js versi 20.6 atau lebih baru (periksa dengan `node --version`).

## Instalasi
```bash
git clone https://github.com/pashaa31/api-wisata-sulteng.git
cd api-wisata-sulteng
npm install
```

## File yang harus dibuat sendiri
File berikut tidak ada di repository karena berisi rahasia atau data pengguna.
1. `.env`, berisi satu baris: `TOKEN_SECRET=kalimat-rahasia-anda`
2. `data/users.json`, berisi data pengguna. Dapat dibuat dengan perintah
   `node buat-user.js <username> <password> <admin|editor|viewer>`
3. `data/api-keys.json`, berisi API key aplikasi client (isi sesuai format milik Anda)

## Menjalankan server
```bash
node --watch --env-file=.env server.js
```

## Versi API yang tersedia
| Versi | Alamat                        | Status                            |
|-------|-------------------------------|-----------------------------------|
| v1    | /v1/destinations              | Deprecated, berakhir 30 Juni 2027 |
| v2    | /v2/destinations, /v2/regions | Aktif                             |

Alamat tanpa awalan versi dapat dipakai dengan header `x-api-version: 1` atau `2`.
GraphQL tersedia di `/graphql` dan tidak memakai nomor versi.

## Tanggal berakhirnya v1
30 Juni 2027. Setiap response v1 memuat header `Sunset` berisi tanggal tersebut.