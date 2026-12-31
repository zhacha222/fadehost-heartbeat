// Heartbeat + VLESS (WS/XHTTP) app. Secrets only from env / node.env.
const http = require('http');
const fs = require('fs');
const path = require('path');
for (const name of ['node.env', '.env']) {
  try {
    for (const line of fs.readFileSync(path.join(__dirname, name), 'utf8').split('\n')) {
      const m = line.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)\s*$/);
      if (m && process.env[m[1]] === undefined) process.env[m[1]] = m[2].replace(/^["']|["']$/g, '');
    }
  } catch {}
}
const PORT = parseInt(process.env.PORT || process.env.SERVER_PORT || '8080', 10);
const STARTED = new Date().toISOString();
console.log(`started ${STARTED}`);
setInterval(() => console.log(`heartbeat ${new Date().toISOString()}`), 60 * 60 * 1000);
const net = require('net');
const crypto = require('crypto');
const NODE_UUID = (process.env.NODE_UUID || '').replace(/-/g, '').toLowerCase();
const NODE_PATH = process.env.NODE_PATH || '';

function wsFrame(payload, opcode = 2) {
  const len = payload.length;
  let head;
  if (len < 126) { head = Buffer.alloc(2); head[1] = len; }
  else if (len < 65536) { head = Buffer.alloc(4); head[1] = 126; head.writeUInt16BE(len, 2); }
  else { head = Buffer.alloc(10); head[1] = 127; head.writeBigUInt64BE(BigInt(len), 2); }
  head[0] = 0x80 | opcode;
  return Buffer.concat([head, payload]);
}

function handleVless(socket, initial) {
  let buf = initial && initial.length ? Buffer.from(initial) : Buffer.alloc(0);
  let remote = null, headerDone = false, closed = false;
  const send = (data) => { if (!closed && socket.writable) socket.write(wsFrame(data)); };
  const closeAll = () => { if (closed) return; closed = true; try { socket.destroy(); } catch {} if (remote) try { remote.destroy(); } catch {} };

  function tryHeader() {
    if (buf.length < 18) return;
    if (buf[0] !== 0) return closeAll();
    if (buf.subarray(1, 17).toString('hex') !== NODE_UUID) return closeAll();
    const addonLen = buf[17];
    const cmdOff = 18 + addonLen;
    if (buf.length < cmdOff + 4) return;
    const cmd = buf[cmdOff];
    if (cmd !== 1) return closeAll(); // TCP only
    const port = buf.readUInt16BE(cmdOff + 1);
    const addrType = buf[cmdOff + 3];
    let off = cmdOff + 4, host = null;
    if (addrType === 1) { if (buf.length < off + 4) return; host = [...buf.subarray(off, off + 4)].join('.'); off += 4; }
    else if (addrType === 2) { if (buf.length < off + 1) return; const l = buf[off]; if (buf.length < off + 1 + l) return; host = buf.toString('utf8', off + 1, off + 1 + l); off += 1 + l; }
    else if (addrType === 3) {
      if (buf.length < off + 16) return;
      const parts = []; for (let i = 0; i < 16; i += 2) parts.push(buf.readUInt16BE(off + i).toString(16));
      host = parts.join(':'); off += 16;
    } else return closeAll();
    headerDone = true;
    const rest = buf.subarray(off); buf = Buffer.alloc(0);
    remote = net.connect(port, host, () => {
      send(Buffer.from([0, 0]));
      if (rest.length) remote.write(rest);
    });
    remote.on('data', send);
    remote.on('error', closeAll);
    remote.on('close', closeAll);
  }

  let frameBuf = Buffer.alloc(0);
  socket.on('data', (chunk) => {
    frameBuf = Buffer.concat([frameBuf, chunk]);
    for (;;) {
      if (frameBuf.length < 2) return;
      const opcode = frameBuf[0] & 0x0f;
      const masked = (frameBuf[1] & 0x80) !== 0;
      let len = frameBuf[1] & 0x7f, off = 2;
      if (len === 126) { if (frameBuf.length < off + 2) return; len = frameBuf.readUInt16BE(off); off += 2; }
      else if (len === 127) { if (frameBuf.length < off + 8) return; len = Number(frameBuf.readBigUInt64BE(off)); off += 8; }
      let mask = null;
      if (masked) { if (frameBuf.length < off + 4) return; mask = frameBuf.subarray(off, off + 4); off += 4; }
      if (frameBuf.length < off + len) return;
      let payload = Buffer.from(frameBuf.subarray(off, off + len));
      frameBuf = frameBuf.subarray(off + len);
      if (mask) for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i & 3];
      if (opcode === 8) return closeAll();
      if (opcode === 9) { if (socket.writable) socket.write(wsFrame(payload, 10)); continue; }
      if (opcode === 10) continue;
      if (!headerDone) { buf = Buffer.concat([buf, payload]); tryHeader(); }
      else if (remote && remote.writable) remote.write(payload);
      else if (remote) remote.once('connect', () => remote.write(payload));
    }
  });
  socket.on('error', closeAll);
  socket.on('close', closeAll);
  if (buf.length) tryHeader();
}

// --- VLESS over XHTTP (packet-up / stream-up), for edges that break WS ---
const xSessions = new Map();
function xSession(sid) {
  let s = xSessions.get(sid);
  if (s) { s.touch(); return s; }
  s = {
    sid, buf: Buffer.alloc(0), remote: null, headerDone: false, closed: false,
    downRes: null, downQueue: [], nextSeq: 0, pending: new Map(), last: Date.now(),
    touch() { this.last = Date.now(); },
    send(data) {
      if (this.closed) return;
      if (this.downRes && this.downRes.writable) this.downRes.write(data);
      else this.downQueue.push(data);
    },
    close() {
      if (this.closed) return; this.closed = true;
      xSessions.delete(this.sid);
      if (this.remote) try { this.remote.destroy(); } catch {}
      if (this.downRes) try { this.downRes.end(); } catch {}
    },
    feed(data) {
      this.touch();
      if (this.closed || !data.length) return;
      if (!this.headerDone) { this.buf = Buffer.concat([this.buf, data]); this.tryHeader(); }
      else if (this.remote && this.remote.writable) this.remote.write(data);
      else if (this.remote) this.remote.once('connect', () => this.remote.write(data));
    },
    tryHeader() {
      const buf = this.buf;
      if (buf.length < 18) return;
      if (buf[0] !== 0) return this.close();
      if (buf.subarray(1, 17).toString('hex') !== NODE_UUID) return this.close();
      const cmdOff = 18 + buf[17];
      if (buf.length < cmdOff + 4) return;
      if (buf[cmdOff] !== 1) return this.close();
      const port = buf.readUInt16BE(cmdOff + 1);
      const addrType = buf[cmdOff + 3];
      let off = cmdOff + 4, host = null;
      if (addrType === 1) { if (buf.length < off + 4) return; host = [...buf.subarray(off, off + 4)].join('.'); off += 4; }
      else if (addrType === 2) { if (buf.length < off + 1) return; const l = buf[off]; if (buf.length < off + 1 + l) return; host = buf.toString('utf8', off + 1, off + 1 + l); off += 1 + l; }
      else if (addrType === 3) {
        if (buf.length < off + 16) return;
        const parts = []; for (let i = 0; i < 16; i += 2) parts.push(buf.readUInt16BE(off + i).toString(16));
        host = parts.join(':'); off += 16;
      } else return this.close();
      this.headerDone = true;
      const rest = buf.subarray(off); this.buf = Buffer.alloc(0);
      this.remote = net.connect(port, host, () => {
        this.send(Buffer.from([0, 0]));
        if (rest.length) this.remote.write(rest);
      });
      this.remote.on('data', (d) => { this.touch(); this.send(d); });
      this.remote.on('error', () => this.close());
      this.remote.on('close', () => this.close());
    },
  };
  xSessions.set(sid, s);
  return s;
}
setInterval(() => {
  const now = Date.now();
  for (const s of [...xSessions.values()]) if (now - s.last > 180000) s.close();
}, 30000);

function handleXhttp(req, res, pathname) {
  const rest = pathname.slice(NODE_PATH.length + 1);
  const parts = rest.split('/').filter(Boolean);
  if (!parts.length) { res.writeHead(404); return res.end(); }
  const sid = parts[0];
  const s = xSession(sid);
  if (req.method === 'GET') {
    res.writeHead(200, {
      'Content-Type': 'application/octet-stream',
      'Cache-Control': 'no-cache, no-store',
      'X-Accel-Buffering': 'no',
    });
    s.downRes = res;
    for (const d of s.downQueue.splice(0)) res.write(d);
    req.on('close', () => { if (s.downRes === res) s.downRes = null; });
    return;
  }
  if (req.method === 'POST') {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks);
      if (parts.length >= 2 && /^\d+$/.test(parts[1])) {
        const seq = parseInt(parts[1], 10);
        s.pending.set(seq, body);
        while (s.pending.has(s.nextSeq)) { s.feed(s.pending.get(s.nextSeq)); s.pending.delete(s.nextSeq); s.nextSeq++; }
      } else {
        s.feed(body);
      }
      res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Cache-Control': 'no-store' });
      res.end();
    });
    req.on('error', () => { try { res.end(); } catch {} });
    return;
  }
  res.writeHead(405); res.end();
}

const server = http.createServer((req, res) => {
  const pathname = (req.url || '').split('?')[0];
  if (NODE_UUID && NODE_PATH && pathname.startsWith(NODE_PATH + '/')) return handleXhttp(req, res, pathname);
  res.writeHead(200, { 'Content-Type': 'text/plain' });
  res.end(`ok started ${STARTED}\n`);
});
server.on('upgrade', (req, socket, head) => {
  const pathname = (req.url || '').split('?')[0];
  if (!NODE_UUID || !NODE_PATH || pathname !== NODE_PATH) { socket.destroy(); return; }
  const key = req.headers['sec-websocket-key'];
  if (!key) { socket.destroy(); return; }
  const accept = crypto.createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
  socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
    `Sec-WebSocket-Accept: ${accept}\r\n\r\n`);
  let initial = head && head.length ? head : Buffer.alloc(0);
  const proto = req.headers['sec-websocket-protocol'];
  if (proto) {
    try { initial = Buffer.concat([Buffer.from(proto.split(',')[0].trim(), 'base64url'), initial]); } catch {}
  }
  handleVless(socket, initial);
});
server.listen(PORT, '0.0.0.0', () => console.log(`listening ${PORT}`));
