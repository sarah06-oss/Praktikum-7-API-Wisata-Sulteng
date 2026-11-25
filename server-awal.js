console.log(`Kadek Dwi Mahardika    F5512520049
Moh. Zulfikar Pulukadang     F5512520052
Pasha Abdul Qadir            F5512520069
Sabina Rahayu                F5512520071
`);

const http = require('http');
const server = http.createServer((req, res) => {
 console.log(req.method, req.url);
 res.statusCode = 200;
 res.setHeader('Content-Type', 'text/plain; charset=utf-8');
 res.end('Halo dari server Node.js pertama saya');
});
server.listen(3000, () => {
 console.log('Server berjalan di http://localhost:3000');
});