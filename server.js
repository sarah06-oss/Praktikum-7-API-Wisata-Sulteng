console.log(`Kadek Dwi Mahardika    F5512520049
Moh. Zulfikar Pulukadang     F5512520052
Pasha Abdul Qadir            F5512520069
Sabina Rahayu                F5512520071
`);

const http = require('http');
const fs = require('fs/promises');
const path = require('path');
const crypto = require('crypto');
const { buildSchema, graphql } = require('graphql');


// Lokasi File Data
const DATA_FILE = path.join(__dirname, 'data', 'destinations.json');
const REGION_FILE = path.join(__dirname, 'data', 'regions.json');
const KEY_FILE = path.join(__dirname, 'data', 'api-keys.json');
const USER_FILE = path.join(__dirname, 'data', 'users.json');
const TOKEN_SECRET = process.env.TOKEN_SECRET;
const MASA_TOKEN = 3600;
const V1_BERAKHIR = '2027-06-30T00:00:00Z';
if (!TOKEN_SECRET) {
  console.error('TOKEN_SECRET belum diatur. Jalankan: node --env-file=.env server.js');
  process.exit(1);
}
// Eksperimen 3: batas percobaan login
const BATAS_GAGAL = 3;
const DURASI_KUNCI = 60; // detik
const catatanLogin = new Map(); // username -> { gagal, kunciSampai }

// --- Helper Respons ---
function kirimJSON(res, status, data) {
    res.writeHead(status, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(data));
}

function kirimError(res, status, pesan) {
    kirimJSON(res, status, { error: pesan });
}

// --- Helper Data ---
async function bacaData() {
    try {
        const isi = await fs.readFile(DATA_FILE, 'utf8');
        return JSON.parse(isi);
    } catch {
        return [];
    }
}

async function simpanData(data) {
    await fs.writeFile(DATA_FILE, JSON.stringify(data, null, 2), 'utf8');
}

async function bacaRegions() {
    try {
        const isi = await fs.readFile(REGION_FILE, 'utf8');
        return JSON.parse(isi);
    } catch {
        return [];
    }
}

// --- Helper Request ---
function buatError(status, pesan) {
    const error = new Error(pesan);
    error.status = status;
    return error;
}

async function bacaBody(req) {
    return new Promise((resolve, reject) => {
        let body = '';
        req.on('data', chunk => body += chunk);
        req.on('end', () => {
            try {
                resolve(body ? JSON.parse(body) : null);
            } catch {
                reject(buatError(400, 'Format JSON pada body tidak valid'));
            }
        });
        req.on('error', err => reject(err));
    });
}

// ---------- keamanan ----------
async function periksaApiKey(req) {
 const kunci = req.headers['x-api-key'];
 if (!kunci) {
 throw buatError(401, 'API key tidak disertakan. Kirim melalui header x-api-key');
 }
 const isi = await fs.readFile(KEY_FILE, 'utf8');
 const pemilik = JSON.parse(isi).find((k) => k.key === kunci);
 if (!pemilik) {
 throw buatError(401, 'API key tidak dikenal');
 }
 return pemilik;
}

function samaAman(a, b) {
 const x = Buffer.from(a);
 const y = Buffer.from(b);
 return x.length === y.length && crypto.timingSafeEqual(x, y);
}
function passwordCocok(password, user) {
 const hash = crypto.scryptSync(password, user.salt, 32).toString('hex');
 return samaAman(hash, user.passwordHash);
}
function keBase64Url(data) {
 return Buffer.from(JSON.stringify(data)).toString('base64url');
}
function tandaTangan(teks) {
 return crypto.createHmac('sha256', TOKEN_SECRET).update(teks).digest('base64url');
}
function buatToken(user) {
 const header = keBase64Url({ alg: 'HS256', typ: 'JWT' });
 const payload = keBase64Url({
 sub: String(user.id),
 username: user.username,
 role: user.role,
 exp: Math.floor(Date.now() / 1000) + MASA_TOKEN
 });
 const ttd = tandaTangan(`${header}.${payload}`);
 return `${header}.${payload}.${ttd}`;
}

function bacaToken(token) {
 const bagian = token.split('.');
 if (bagian.length !== 3) {
 throw buatError(401, 'Format token tidak valid');
 }
 const [header, payload, ttd] = bagian;
 if (!samaAman(ttd, tandaTangan(`${header}.${payload}`))) {
 throw buatError(401, 'Tanda tangan token tidak cocok');
 }
 const isi = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
 if (isi.exp < Math.floor(Date.now() / 1000)) {
 throw buatError(401, 'Token sudah kedaluwarsa, silakan login kembali');
 }
 return isi;
}
function bacaPengguna(req) {
 const nilai = req.headers['authorization'];
 if (!nilai || !nilai.startsWith('Bearer ')) {
 return null;
 }
 return bacaToken(nilai.slice(7));
}
function wajibLogin(pengguna) {
 if (!pengguna) {
 throw buatError(401, 'Anda belum login. Kirim token melalui header Authorization');
 }
 return pengguna;
}
function wajibRole(pengguna, roleYangBoleh) {
 wajibLogin(pengguna);
 if (!roleYangBoleh.includes(pengguna.role)) {
 throw buatError(403, `Role ${pengguna.role} tidak berhak melakukan tindakan ini`);
 }
 return pengguna;
}
const ROLE_UBAH = ['admin', 'editor'];
const ROLE_HAPUS = ['admin'];
function periksaKunciLogin(username) {
    const catatan = catatanLogin.get(username);
    if (!catatan || !catatan.kunciSampai) return;
    const sisa = Math.ceil((catatan.kunciSampai - Date.now()) / 1000);
    if (sisa <= 0) {
        catatanLogin.delete(username); // masa kunci selesai, hitungan dimulai dari nol
        return;
    }
    const error = buatError(429, `Terlalu banyak percobaan login gagal untuk ${username}. Coba lagi dalam ${sisa} detik`);
    error.retryAfter = sisa;
    throw error;
}

function catatLoginGagal(username) {
    const catatan = catatanLogin.get(username) || { gagal: 0, kunciSampai: 0 };
    catatan.gagal += 1;
    if (catatan.gagal >= BATAS_GAGAL) {
        catatan.kunciSampai = Date.now() + DURASI_KUNCI * 1000;
    }
    catatanLogin.set(username, catatan);
}



// --- Logika Destinasi ---
async function periksaDestinasi(input) {
    if (input == null || typeof input !== 'object' || Array.isArray(input)) {
        throw buatError(400, 'Data destinasi harus berupa object');
    }
    const kurang = ['name', 'category'].filter(
        (field) => typeof input[field] !== 'string' || input[field].trim() === ''
    );
    if (kurang.length > 0) {
        throw buatError(400, `Field wajib belum diisi: ${kurang.join(', ')}`);
    }

    const regionId = Number(input.regionId);
    const regions = await bacaRegions();
    if (!regions.some((r) => r.id === regionId)) {
        throw buatError(400, 'regionId wajib diisi dengan id region yang tersedia');
    }

    return {
        name: input.name.trim(),
        category: input.category.trim(),
        regionId: regionId
    };
}

async function buatDestinasi(input) {
    const bersih = await periksaDestinasi(input);
    const data = await bacaData();
    const idBaru = data.length === 0 ? 1 : Math.max(...data.map((d) => d.id)) + 1;
    const item = { id: idBaru, ...bersih };
    data.push(item);
    await simpanData(data);
    return item;
}

async function hapusDestinasiData(id) {
    const data = await bacaData();
    const index = data.findIndex((d) => d.id === id);
    if (index === -1) return null;
    const dihapus = data.splice(index, 1)[0];
    await simpanData(data);
    return dihapus;
}

// ---------- versi ----------
async function bentukKeluar(versi, item) {
  if (versi === 'v2') {
    return item;
  }

  const regions = await bacaRegions();
  const region = regions.find((r) => r.id === item.regionId);
  return {
    id: item.id,
    name: item.name,
    region: region ? region.name : null,
    category: item.category
  };
}

async function bentukMasuk(versi, input) {
  if (versi === 'v2' || input === null || typeof input !== 'object') {
    return input;
  }

  const regions = await bacaRegions();
  const region = regions.find((r) => r.name === input.region);
  if (!region) {
    throw buatError(400, 'region wajib diisi dengan nama region yang tersedia');
  }
  return {
    name: input.name,
    category: input.category,
    regionId: region.id
  };
}

// --- Handler REST API ---
async function daftarDestinasi(req, res, url, versi) {
  let data = await bacaData();
  const kategori = url.searchParams.get('category');
  if (kategori) {
    data = data.filter((item) => item.category === kategori);
  }
  if (versi === 'v2') {
  const regionIdParam = url.searchParams.get('regionId');
  if (regionIdParam !== null) {
    const regionId = Number(regionIdParam);
    if (!Number.isInteger(regionId) || regionId < 1) {
      return kirimError(res, 400, 'regionId harus berupa bilangan bulat positif');
    }
    data = data.filter((item) => item.regionId === regionId);
  }
}

  const hasil = [];
  for (const item of data) {
    hasil.push(await bentukKeluar(versi, item));
  }
  kirimJSON(res, 200, hasil);
}

async function detailDestinasi(req, res, id, versi) {
  const data = await bacaData();
  const item = data.find((d) => d.id === id);
  if (!item) {
    return kirimError(res, 404, `Destinasi dengan id ${id} tidak ditemukan`);
  }
  kirimJSON(res, 200, await bentukKeluar(versi, item));
}

async function tambahDestinasi(req, res, versi) {
  const input = await bentukMasuk(versi, await bacaBody(req));
  const item = await buatDestinasi(input);
  res.setHeader('Location', `/${versi}/destinations/${item.id}`);
  kirimJSON(res, 201, await bentukKeluar(versi, item));
}

async function ubahDestinasi(req, res, id, versi) {
  const body = await bacaBody(req);
  const data = await bacaData();
  const index = data.findIndex((d) => d.id === id);
  if (index === -1) {
    return kirimError(res, 404, `Destinasi dengan id ${id} tidak ditemukan`);
  }

  const bersih = await periksaDestinasi(await bentukMasuk(versi, body));
  data[index] = { id: id, ...bersih };
  await simpanData(data);
  kirimJSON(res, 200, await bentukKeluar(versi, data[index]));
}

async function hapusDestinasi(req, res, id) {
    const item = await hapusDestinasiData(id);
    if (!item) {
        return kirimError(res, 404, `Destinasi dengan id ${id} tidak ditemukan`);
    }
    res.writeHead(204);
    res.end();
}

async function tanganiRegions(req, res, segmen) {
    if (req.method !== 'GET') {
        res.setHeader('Allow', 'GET');
        return kirimError(res, 405, `Method ${req.method} tidak didukung pada endpoint ini`);
    }
    const regions = await bacaRegions();
    if (segmen.length === 1) {
        return kirimJSON(res, 200, regions);
    }
    const item = regions.find((r) => r.id === Number(segmen[1]));
    if (!item) {
        return kirimError(res, 404, `Region dengan id ${segmen[1]} tidak ditemukan`);
    }
    kirimJSON(res, 200, item);
}


async function tanganiLogin(req, res) {
    if (req.method !== 'POST') {
        res.setHeader('Allow', 'POST');
        return kirimError(res, 405, 'Endpoint /login hanya menerima method POST');
    }
    const input = await bacaBody(req);
    const lengkap = input !== null
        && typeof input.username === 'string'
        && typeof input.password === 'string';
    if (!lengkap) {
        return kirimError(res, 400, 'Body harus memuat username dan password');
    }

    // Eksperimen 3: username yang sedang dikunci ditolak sebelum password diperiksa
    periksaKunciLogin(input.username);

    const isi = await fs.readFile(USER_FILE, 'utf8');
    const user = JSON.parse(isi).find((u) => u.username === input.username);
    if (!user || !passwordCocok(input.password, user)) {
        catatLoginGagal(input.username); // Eksperimen 3: catat kegagalan
        return kirimError(res, 401, 'Username atau password salah');
    }

    catatanLogin.delete(input.username); // Eksperimen 3: login berhasil, hitungan dikosongkan
    kirimJSON(res, 200, {
        token: buatToken(user),
        tokenType: 'Bearer',
        expiresIn: MASA_TOKEN
    });
}
// Eksperimen 2: GET /me, seluruh nilai diambil dari payload token
async function tanganiProfil(req, res) {
    if (req.method !== 'GET') {
        res.setHeader('Allow', 'GET');
        return kirimError(res, 405, 'Endpoint /me hanya menerima method GET');
    }
    const pengguna = wajibLogin(bacaPengguna(req));
    kirimJSON(res, 200, {
        id: Number(pengguna.sub),
        username: pengguna.username,
        role: pengguna.role,
        sisaDetik: pengguna.exp - Math.floor(Date.now() / 1000)
    });
}

// --- GraphQL: Schema (Termasuk Eksperimen 1, 2, dan 4) ---
const schema = buildSchema(`
type Destination {
    id: ID!
    name: String!
    category: String
    region: Region
}

type Region {
    id: ID!
    name: String!
    weather: Weather
    destinations: [Destination]
}

type Weather {
    temperature: Float
    windSpeedKmh: Float
    windSpeed: Float @deprecated(reason: "Gunakan windSpeedKmh")    humidity: Float
    time: String
}

type Query {
    destinations(category: String): [Destination]
    destination(id: ID!): Destination
    regions: [Region]
    region(id: ID!): Region
}

type Mutation {
    createDestination(
        name: String!
        category: String!
        regionId: ID!
    ): Destination
    updateDestination(
        id: ID!
        name: String!
        category: String!
        regionId: ID!
    ): Destination
    deleteDestination(id: ID!): ID
}
`);

// --- Fungsi Pelengkap (Resolver Relasi & Public API) ---
async function ambilCuaca(region) {
    const url = `https://api.open-meteo.com/v1/forecast?latitude=${region.latitude}&longitude=${region.longitude}&current=temperature_2m,wind_speed_10m,relative_humidity_2m&timezone=Asia/Makassar`;
    console.log(`memanggil Open-Meteo untuk: ${region.name}`);
    const res = await fetch(url, { signal: AbortSignal.timeout(5000) });
    if (!res.ok) {
        throw new Error(`Open-Meteo menjawab dengan status ${res.status}`);
    }
    const hasil = await res.json();
    return {
        temperature: hasil.current.temperature_2m,
        windSpeed: hasil.current.wind_speed_10m,
        windSpeedKmh: hasil.current.wind_speed_10m,
        humidity: hasil.current.relative_humidity_2m, // Eksperimen 4
        time: hasil.current.time
    };
}

function lengkapiRegion(region) {
    return {
        ...region,
        weather: () => ambilCuaca(region),
        destinations: async () => {
            const data = await bacaData();
            return data.filter((d) => d.regionId === region.id).map(lengkapiDestinasi);
        }
    };
}

function lengkapiDestinasi(item) {
    return {
        ...item,
        region: async () => {
            console.log(`resolver region dijalankan untuk: ${item.name}`);
            const regions = await bacaRegions();
            const region = regions.find((r) => r.id === item.regionId);
            return region ? lengkapiRegion(region) : null;
        }
    };
}

// --- GraphQL: Resolver (Termasuk Eksperimen 1, 2, dan 3) ---
const resolver = {
    destinations: async (args) => {
        let data = await bacaData();

        if (args.category) {
            data = data.filter((d) =>
                d.category.toLowerCase() === args.category.toLowerCase()
            );
        }

        return data.map(lengkapiDestinasi);
    },

    destination: async (args) => {
        const data = await bacaData();
        const item = data.find((d) => d.id === Number(args.id));

        if (!item) {
            throw new Error(`Destinasi dengan id ${args.id} tidak ditemukan`);
        }

        return lengkapiDestinasi(item);
    },

    regions: async () => {
        const regions = await bacaRegions();
        return regions.map(lengkapiRegion);
    },

    region: async (args) => {
        const regions = await bacaRegions();
        const region = regions.find((r) => r.id === Number(args.id));

        if (!region) {
            throw new Error(`Region dengan id ${args.id} tidak ditemukan`);
        }

        return lengkapiRegion(region);
    },

    createDestination: async (args, context) => {
        wajibRole(context.pengguna, ROLE_UBAH);

        const item = await buatDestinasi(args);

        return lengkapiDestinasi(item);
    },

        updateDestination: async (args, context) => {
        wajibRole(context.pengguna, ROLE_UBAH);
        const id = Number(args.id);
        const data = await bacaData();
        const index = data.findIndex((d) => d.id === id);

        if (index === -1) {
            throw new Error(`Destinasi dengan id ${id} tidak ditemukan`);
        }

        const bersih = await periksaDestinasi(args);
        data[index] = { id: id, ...bersih };
        await simpanData(data);

        return lengkapiDestinasi(data[index]);
    },

        deleteDestination: async (args, context) => {
        wajibRole(context.pengguna, ROLE_HAPUS);
        const id = Number(args.id);
        const item = await hapusDestinasiData(id);

        if (!item) {
            throw new Error(`Destinasi dengan id ${id} tidak ditemukan`);
        }

        return id;
    }
};

// ---------- graphql: handler ----------
async function tanganiGraphQL(req, res) {
 if (req.method !== 'POST') {
 res.setHeader('Allow', 'POST');
 return kirimError(res, 405, 'Endpoint /graphql hanya menerima method POST');
 }
 const pengguna = bacaPengguna(req);
 const body = await bacaBody(req);
 if (body === null || typeof body.query !== 'string') {
 return kirimError(res, 400, 'Body harus berupa JSON yang memiliki field query');
 }
 const hasil = await graphql({
 schema: schema,
 source: body.query,
 rootValue: resolver,
 contextValue: { pengguna: pengguna }
 });
 kirimJSON(res, 200, hasil);
}


// ---------- router ----------
async function router(req, res) {
  const url = new URL(req.url, 'http://localhost');
  const segmen = url.pathname.split('/').filter(Boolean);

// Eksperimen 3: dokumentasi boleh dibaca siapa saja, tanpa API key
if (req.method === 'GET' && segmen.length === 1 && segmen[0] === 'openapi.yaml') {
  const isi = await fs.readFile(path.join(__dirname, 'openapi.yaml'), 'utf8');
  res.writeHead(200, { 'Content-Type': 'text/yaml' });
  return res.end(isi);
}

  const aplikasi = await periksaApiKey(req);
  console.log(`  aplikasi: ${aplikasi.client}`);

  if (segmen[0] === 'login' && segmen.length === 1) {
    return tanganiLogin(req, res);
  }

  if (segmen[0] === 'graphql' && segmen.length === 1) {
    return tanganiGraphQL(req, res);
  }

  // Alamat REST wajib diawali versi: /v1/... atau /v2/...
    let versi;
  let alamat;
  if (segmen[0] === 'v1' || segmen[0] === 'v2') {
    versi = segmen[0];
    alamat = segmen.slice(1);
  } else {
    const headerVersi = req.headers['x-api-version'];
    if (headerVersi === '1' || headerVersi === '2') {
      versi = 'v' + headerVersi;
      alamat = segmen;
    } else {
      return kirimError(res, 400, 'Versi API wajib disebutkan, lewat awalan alamat (/v1 atau /v2) atau header x-api-version bernilai 1 atau 2');
    }
  }

  if (versi === 'v1') {
    res.setHeader('Sunset', new Date(V1_BERAKHIR).toUTCString());
  }

  if (versi === 'v2' && alamat[0] === 'regions' && alamat.length <= 2) {
    return tanganiRegions(req, res, alamat);
  }

  if (alamat[0] !== 'destinations' || alamat.length > 2) {
    return kirimError(res, 404, 'Endpoint tidak ditemukan');
  }

  // Endpoint koleksi: /v1/destinations dan /v2/destinations
  if (alamat.length === 1) {
    if (req.method === 'GET') return daftarDestinasi(req, res, url, versi);
    if (req.method === 'POST') {
      wajibLogin(bacaPengguna(req));
      return tambahDestinasi(req, res, versi);
    }
    res.setHeader('Allow', 'GET, POST');
    return kirimError(res, 405, `Method ${req.method} tidak didukung pada endpoint ini`);
  }

  // Endpoint item: /v1/destinations/:id dan /v2/destinations/:id
  const id = Number(alamat[1]);
  if (!Number.isInteger(id) || id < 1) {
    return kirimError(res, 400, 'id harus berupa bilangan bulat positif');
  }

  if (req.method === 'GET') return detailDestinasi(req, res, id, versi);
  if (req.method === 'PUT') {
    wajibLogin(bacaPengguna(req));
    return ubahDestinasi(req, res, id, versi);
  }
  if (req.method === 'DELETE') {
    wajibRole(bacaPengguna(req), ['admin']);
    return hapusDestinasi(req, res, id);
  }
  res.setHeader('Allow', 'GET, PUT, DELETE');
  return kirimError(res, 405, `Method ${req.method} tidak didukung pada endpoint ini`);
}

// --- Server ---
const server = http.createServer(async (req, res) => {
    try {
        console.log(`${new Date().toISOString()} ${req.method} ${req.url}`);
        await router(req, res);
        } catch (err) {
        if (err.retryAfter) {
            res.setHeader('Retry-After', String(err.retryAfter));
        }
        const status = err.status || 500;
        kirimError(res, status, err.status ? err.message : 'Terjadi kesalahan pada server');
    }
});

const PORT = 3000;
server.listen(PORT, () => {
    console.log(`Server berjalan pada http://localhost:${PORT}`);
});