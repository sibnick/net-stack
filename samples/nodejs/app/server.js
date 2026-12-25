'use strict';

const http = require('node:http');

const port = Number(process.env.PORT || 3000);
const host = process.env.HOST || '::';

const server = http.createServer((req, res) => {
  const { method, url } = req;
  if (method === 'GET') {
    if (url === '/') {
      res.writeHead(200, { 'Content-Length': '0' });
      res.end();
      return;
    }
    if (url && url.startsWith('/user/')) {
      const name = url.slice(6);
      if (name.length > 0 && name.indexOf('/') === -1) {
        const len = Buffer.byteLength(name);
        res.writeHead(200, {
          'Content-Type': 'text/plain',
          'Content-Length': String(len),
        });
        res.end(name);
        return;
      }
    }
  } else if (method === 'POST' && url === '/user') {
    res.writeHead(200, { 'Content-Length': '0' });
    res.end();
    return;
  }
  res.writeHead(404, { 'Content-Length': '0' });
  res.end();
});

server.keepAliveTimeout = 60000;
server.headersTimeout = 65000;

server.listen(port, host, () => {
  const addr = server.address();
  console.log(`netkraft-nodejs: listening on [${addr.address}]:${addr.port} (dual-stack)`);
});
