// Exercise the Wasm server from Node's own HTTP stack on the same event loop.
globalThis.testHttp = (tls, h2) => {
  const data = Buffer.from([97, 0, 98]);
  const options = {host: '127.0.0.1', port: 19383, rejectUnauthorized: false};
  globalThis.httpResult = 0;
  let session;
  const receive = (response, status) => {
    const chunks = [];
    response.on('data', chunk => chunks.push(chunk));
    response.on('end', () => {
      if (session) session.close();
      globalThis.httpResult = status === 200 && Buffer.concat(chunks).equals(data) ? 1 : -1;
    });
  };
  if (h2) {
    const url = (tls ? 'https' : 'http') + '://127.0.0.1:19383';
    session = require('node:http2').connect(url, options);
    const req = session.request({':method': 'POST', ':path': '/echo', 'content-length': data.length});
    req.on('response', headers => receive(req, headers[':status']));
    req.end(data);
  } else {
    const http = tls ? require('node:https') : require('node:http');
    const req = http.request({...options, method: 'POST', path: '/echo', agent: false},
                             res => receive(res, res.statusCode));
    req.end(data);
  }
};
