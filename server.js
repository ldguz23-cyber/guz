// Mini Browser proxy server (Node.js 18+, no dependencies).
// Put this file next to mini-browser.html, run `node server.js`, open http://localhost:3000
const http = require('http'), fs = require('fs'), path = require('path');
const dns = require('dns').promises, net = require('net');

const PORT = process.env.PORT || 3000;
const HOST = process.env.HOST || (process.env.RENDER ? '0.0.0.0' : '127.0.0.1');
const PASSWORD = process.env.PASSWORD || '';

// A public proxy with no password would be an open proxy for anyone, so refuse to start that way.
if (HOST !== '127.0.0.1' && !PASSWORD) {
  console.error('Set a PASSWORD environment variable before hosting this publicly.');
  process.exit(1);
}

function authed(req) {
  if (!PASSWORD) return true;
  const h = req.headers.authorization || '';
  if (!h.startsWith('Basic ')) return false;
  const pass = Buffer.from(h.slice(6), 'base64').toString().split(':').slice(1).join(':');
  return pass === PASSWORD;
}
const UA = 'Mozilla/5.0 (compatible; MiniBrowser/1.0)';

function isPrivate(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127);
  }
  const x = ip.toLowerCase();
  if (x.startsWith('::ffff:')) return isPrivate(x.slice(7));
  return x === '::1' || x === '::' || x.startsWith('fc') || x.startsWith('fd') || x.startsWith('fe80');
}

async function allowed(u) {
  if (!/^https?:$/.test(u.protocol)) return false;
  const addrs = await dns.lookup(u.hostname, { all: true });
  return addrs.length > 0 && !addrs.some(a => isPrivate(a.address));
}

const esc = s => s.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;');
const j = v => JSON.stringify(v).replace(/</g, '\\u003c');

// Added to every proxied HTML page: fixes relative links and keeps navigation inside the proxy.
function injection(base, origin) {
  return '<base href="' + esc(base) + '"><script>(function(){' +
    'var O=' + j(origin) + ',B=' + j(base) + ';' +
    'function px(u){return O+"/proxy?url="+encodeURIComponent(u)}' +
    'try{parent.postMessage({nav:B},"*")}catch(e){}' +
    'document.addEventListener("click",function(e){' +
      'var a=e.target.closest&&e.target.closest("a[href]");if(!a)return;' +
      'var h=a.getAttribute("href");' +
      'if(!h||h.charAt(0)=="#"||/^(javascript|mailto|tel):/i.test(h))return;' +
      'if(a.target=="_blank")a.target="_self";' +
      'e.preventDefault();location.href=px(a.href)},true);' +
    'document.addEventListener("submit",function(e){' +
      'var f=e.target;if((f.method||"get").toLowerCase()!="get")return;' +
      'e.preventDefault();var u=new URL(f.getAttribute("action")||B,B);' +
      'new FormData(f).forEach(function(v,k){if(typeof v=="string")u.searchParams.set(k,v)});' +
      'location.href=px(u.href)},true);' +
  '})();</script>';
}

function page() {
  const html = fs.readFileSync(path.join(__dirname, 'mini-browser.html'), 'utf8');
  return html.replace('</head>', '<script>window.PROXY=true</script></head>');
}

http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  if (!authed(req)) {
    res.writeHead(401, { 'www-authenticate': 'Basic realm="Mini Browser"' });
    return res.end('Password required');
  }
  if (url.pathname === '/') {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    return res.end(page());
  }
  if (url.pathname !== '/proxy') {
    res.writeHead(404);
    return res.end('Not found');
  }
  try {
    const target = new URL(url.searchParams.get('url'));
    if (!(await allowed(target))) {
      res.writeHead(400);
      return res.end('That address is not allowed.');
    }
    const r = await fetch(target, {
      redirect: 'manual',
      headers: { 'user-agent': UA, 'accept-language': req.headers['accept-language'] || 'en' },
      signal: AbortSignal.timeout(15000)
    });
    const loc = r.headers.get('location');
    if (r.status >= 300 && r.status < 400 && loc) {
      const next = new URL(loc, target).href;
      res.writeHead(302, { location: '/proxy?url=' + encodeURIComponent(next) });
      return res.end();
    }
    const body = Buffer.from(await r.arrayBuffer());
    if (body.length > 25e6) {
      res.writeHead(413);
      return res.end('Too large');
    }
    const type = r.headers.get('content-type') || 'application/octet-stream';
    let out = body;
    let outType = type;
    if (/text\/html/i.test(type)) {
      const tag = injection(target.href, (String(req.headers['x-forwarded-proto'] || 'http').split(',')[0]) + '://' + req.headers.host);
      const head = /<head[^>]*>/i;
      let html = body.toString('utf8');
      html = head.test(html) ? html.replace(head, m => m + tag) : tag + html;
      out = Buffer.from(html);
      outType = 'text/html; charset=utf-8';
    }
    // Framing and CSP headers are deliberately not forwarded; that is what lets the page load here.
    res.writeHead(r.status, { 'content-type': outType });
    res.end(out);
  } catch (e) {
    res.writeHead(502, { 'content-type': 'text/plain; charset=utf-8' });
    res.end('Could not load that page: ' + e.message);
  }
}).listen(PORT, HOST, () => console.log('Mini Browser running at http://' + HOST + ':' + PORT));
