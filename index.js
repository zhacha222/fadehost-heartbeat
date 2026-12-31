const http = require('http');
const port = process.env.PORT || process.env.SERVER_PORT || 3000;
const started = new Date().toISOString();
console.log(`started ${started}`);
setInterval(() => console.log(`heartbeat ${new Date().toISOString()}`), 60 * 60 * 1000);
http.createServer((req, res) => {
  res.writeHead(200, {'Content-Type': 'text/plain'});
  res.end(`ok started ${started}\n`);
}).listen(port, () => console.log(`listening ${port}`));
