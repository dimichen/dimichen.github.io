/**
 * 微信 JS-SDK 签名服务 + 静态托管（零依赖，Node 18+）
 *
 * 用法：
 *   1) 安装 Node 18 以上
 *   2) 复制 .env.example 为 .env 并填入公众号的 AppID / AppSecret
 *   3) node server.js
 *   4) 用内网穿透（如 cpolar / ngrok）把 3000 端口映射到 https 域名，
 *      把该域名填进公众号后台「JS接口安全域名」
 *
 * 安全提醒：AppSecret 只放服务端，绝不能出现在前端代码或前端仓库里。
 */

const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

/* ---------------- 配置 ---------------- */
// 优先读环境变量；没有 .env 文件也能直接 export 后运行
function loadEnv(file) {
  try {
    const txt = fs.readFileSync(file, 'utf8');
    txt.split(/\r?\n/).forEach(line => {
      const m = line.match(/^\s*([A-Z_]+)\s*=\s*(.*)\s*$/);
      if (m && !process.env[m[1]]) process.env[m[1]] = m[2].replace(/^["']|["']$/g, '');
    });
  } catch (e) { /* 没有 .env 就跳过 */ }
}
loadEnv(path.join(__dirname, '.env'));

const APPID = process.env.WX_APPID || '';
const APPSECRET = process.env.WX_APPSECRET || '';
const PORT = Number(process.env.PORT || 3000);
const ROOT = __dirname;
const TICKET_CACHE_FILE = path.join(__dirname, '.ticket-cache.json');

/* ---------------- 缓存 ----------------
   微信的 access_token 和 jsapi_ticket 均有 7200 秒有效期，
   且有调用频率限制，必须全局缓存，不能每次请求都去拉。
   这里用「内存 + 本地文件」双层缓存，进程重启也不会打爆频率。 */
const cache = {
  token: null, tokenExp: 0,
  ticket: null, ticketExp: 0
};

function restoreCache() {
  try {
    const j = JSON.parse(fs.readFileSync(TICKET_CACHE_FILE, 'utf8'));
    const now = Date.now();
    if (j.ticket && j.ticketExp > now + 60000) {
      cache.ticket = j.ticket;
      cache.ticketExp = j.ticketExp;
    }
    if (j.token && j.tokenExp > now + 60000) {
      cache.token = j.token;
      cache.tokenExp = j.tokenExp;
    }
  } catch (e) { /* 无缓存文件 */ }
}
function saveCache() {
  try {
    fs.writeFileSync(TICKET_CACHE_FILE, JSON.stringify(cache), 'utf8');
  } catch (e) { /* 忽略写盘失败 */ }
}
restoreCache();

/* ---------------- 请求微信接口 ---------------- */
function get(url) {
  return new Promise((resolve, reject) => {
    https.get(url, res => {
      let buf = '';
      res.on('data', c => buf += c);
      res.on('end', () => {
        try { resolve(JSON.parse(buf)); }
        catch (e) { reject(new Error('微信返回非 JSON：' + buf.slice(0, 200))); }
      });
    }).on('error', reject);
  });
}

// 提前 5 分钟过期，避免边界情况拿到刚失效的凭证
const SKEW = 5 * 60 * 1000;

async function getAccessToken() {
  if (cache.token && cache.tokenExp - SKEW > Date.now()) return cache.token;
  const url = `https://api.weixin.qq.com/cgi-bin/token?grant_type=client_credential&appid=${APPID}&secret=${APPSECRET}`;
  const r = await get(url);
  if (!r.access_token) throw new Error('获取 access_token 失败：' + JSON.stringify(r));
  cache.token = r.access_token;
  cache.tokenExp = Date.now() + r.expires_in * 1000;
  saveCache();
  return cache.token;
}

async function getJsapiTicket() {
  if (cache.ticket && cache.ticketExp - SKEW > Date.now()) return cache.ticket;
  const token = await getAccessToken();
  const url = `https://api.weixin.qq.com/cgi-bin/ticket/getticket?access_token=${token}&type=jsapi`;
  const r = await get(url);
  if (r.errcode !== 0 || !r.ticket) {
    // token 可能被其他服务刷掉，清掉重试一次
    cache.token = null; cache.tokenExp = 0;
    const token2 = await getAccessToken();
    const r2 = await get(`https://api.weixin.qq.com/cgi-bin/ticket/getticket?access_token=${token2}&type=jsapi`);
    if (r2.errcode !== 0 || !r2.ticket) throw new Error('获取 jsapi_ticket 失败：' + JSON.stringify(r2));
    cache.ticket = r2.ticket;
    cache.ticketExp = Date.now() + r2.expires_in * 1000;
    saveCache();
    return cache.ticket;
  }
  cache.ticket = r.ticket;
  cache.ticketExp = Date.now() + r.expires_in * 1000;
  saveCache();
  return cache.ticket;
}

/* ---------------- 签名 ----------------
   规则（微信官方）：
   1. 参与签名字段：jsapi_ticket、noncestr、timestamp、url
   2. 按字段名 ASCII 升序拼成 key1=value1&key2=value2
   3. 全部小写字段名，值不做 URL 转义
   4. sha1 后得到 signature
   5. url 必须是调用页面完整 URL 去掉 # 及之后部分 */
async function sign(rawUrl) {
  const ticket = await getJsapiTicket();
  const nonceStr = crypto.randomBytes(8).toString('hex');
  const timestamp = String(Math.floor(Date.now() / 1000));
  const url = String(rawUrl || '').split('#')[0];

  const string1 = `jsapi_ticket=${ticket}&noncestr=${nonceStr}&timestamp=${timestamp}&url=${url}`;
  const signature = crypto.createHash('sha1').update(string1, 'utf8').digest('hex');

  return { appId: APPID, timestamp, nonceStr, signature };
}

/* ---------------- 静态文件 ---------------- */
const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.mp3': 'audio/mpeg',
  '.m4a': 'audio/mp4',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.png': 'image/png',
  '.webp': 'image/webp',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon'
};

function serveStatic(req, res, pathname) {
  let rel = decodeURIComponent(pathname);
  if (rel === '/' || rel === '') rel = '/index.html';

  // 防目录穿越
  const abs = path.join(ROOT, path.normalize(rel).replace(/^(\.\.[\\/])+/, ''));
  if (!abs.startsWith(ROOT)) {
    res.writeHead(403); return res.end('Forbidden');
  }

  fs.readFile(abs, (err, data) => {
    if (err) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('404 Not Found: ' + rel);
    }
    const ext = path.extname(abs).toLowerCase();
    res.writeHead(200, {
      'Content-Type': MIME[ext] || 'application/octet-stream',
      // 音频/图片允许缓存，html 不缓存方便调试
      'Cache-Control': ext === '.html' ? 'no-cache' : 'public, max-age=86400'
    });
    res.end(data);
  });
}

/* ---------------- 路由 ---------------- */
const server = http.createServer(async (req, res) => {
  const u = new URL(req.url, `http://${req.headers.host}`);
  const pathname = u.pathname;

  // 健康检查
  if (pathname === '/healthz') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ ok: true, appid: APPID ? '已配置' : '未配置' }));
  }

  // 签名接口
  if (pathname === '/api/wx-signature') {
    const target = u.searchParams.get('url') || '';
    if (!APPID || !APPSECRET) {
      res.writeHead(500, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: 'WX_APPID / WX_APPSECRET 未配置' }));
    }
    try {
      const data = await sign(target);
      res.writeHead(200, {
        'Content-Type': 'application/json',
        'Cache-Control': 'no-store',
        'Access-Control-Allow-Origin': '*'
      });
      res.end(JSON.stringify(data));
    } catch (e) {
      console.error('[sign]', e.message);
      res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: e.message }));
    }
    return;
  }

  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.writeHead(405); return res.end('Method Not Allowed');
  }

  serveStatic(req, res, pathname);
});

server.listen(PORT, () => {
  console.log(`\n  服务已启动： http://127.0.0.1:${PORT}`);
  console.log(`  签名接口：   /api/wx-signature?url=当前页面url`);
  console.log(`  AppID：      ${APPID || '⚠ 未配置，请创建 .env'}`);
  console.log(`  素材目录：   把 bgm.mp3 / 图片 / share-cover.jpg 放进 assets/ 即可\n`);
});
