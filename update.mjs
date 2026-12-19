// update.mjs — نسخهٔ IPv4 اشتراک ECH با آدرس‌های تمیز کلادفلر
// ریپوی اصلی (ech-sub-live) دست‌نخورده می‌ماند؛ این نسخه فقط کانفیگ‌های
// IPv4 را نگه می‌دارد (بدون IPv6 و بدون فرگمنت 127.0.0.1) و آدرس سرور
// را با آدرس‌های تمیز کلادفلر جایگزین می‌کند تا روی ISPهای سخت‌گیر
// (مثل افرانت) که آدرس پیش‌فرض upstream را مسدود کرده‌اند کار کند.
//
// منبع آدرس تمیز: NiREvil/vless (هر ~۳ ساعت با GitHub Actions تازه می‌شود).
// نکته: «تمیز» بودن آنجا از نود خارجی سنجیده می‌شود، نه از داخل ایران؛
// برای همین هر نود با چند آدرس متفاوت تکثیر می‌شود تا شانس باز بودن
// دست‌کم چندتای آن‌ها روی ISP مقصد بالا برود. تست نهایی با کاربر است.

import { writeFileSync, readFileSync, existsSync } from 'node:fs';

import { buildHttpsQuery, extractEchConfigListBase64 } from './src/dns.js';

const SUB_URL =
  process.env.SUB_URL ||
  'https://raw.githubusercontent.com/patterniha/Free-Configs/main/configs.txt';

const CLEAN_IP_URL =
  process.env.CLEAN_IP_URL ||
  'https://raw.githubusercontent.com/NiREvil/vless/main/sub/Cf-ipv4.json';

const OUT = process.env.OUT || 'subscription.txt';

// برای هر نود چند آدرس تمیز متفاوت ساخته شود
const IPS_PER_NODE = process.env.IPS_PER_NODE ? Number(process.env.IPS_PER_NODE) : null;

// آدرس پیش‌فرض upstream که روی افرانت مسدود است؛ در خروجی نگه داشته نمی‌شود
const BLOCKED = new Set(['188.114.98.0']);

async function echViaDoh() {
  const resp = await fetch('https://cloudflare-dns.com/dns-query', {
    method: 'POST',
    headers: {
      'content-type': 'application/dns-message',
      accept: 'application/dns-message',
    },
    body: buildHttpsQuery('cloudflare-ech.com'),
  });
  if (!resp.ok) throw new Error(`DoH status ${resp.status}`);
  const wire = new Uint8Array(await resp.arrayBuffer());
  return extractEchConfigListBase64(wire);
}

function echViaTcp() {
  return new Promise((resolve, reject) => {
    import('node:net')
      .then(({ default: net }) => {
        const query = buildHttpsQuery('cloudflare-ech.com');
        const len = Buffer.alloc(2);
        len.writeUInt16BE(query.length);
        const sock = net.connect(53, '1.1.1.1');
        const chunks = [];
        const timer = setTimeout(() => {
          sock.destroy();
          reject(new Error('DNS-TCP timeout'));
        }, 6000);
        sock.on('connect', () =>
          sock.write(Buffer.concat([len, Buffer.from(query)])),
        );
        sock.on('data', (d) => {
          chunks.push(d);
          const total = Buffer.concat(chunks);
          if (total.length >= 2 && total.length >= 2 + total.readUInt16BE(0)) {
            clearTimeout(timer);
            sock.end();
            resolve(
              extractEchConfigListBase64(
                total.subarray(2, 2 + total.readUInt16BE(0)),
              ),
            );
          }
        });
        sock.on('error', (e) => {
          clearTimeout(timer);
          reject(e);
        });
      })
      .catch(reject);
  });
}

async function fetchEchBase64() {
  let b64 = null;
  try {
    b64 = await echViaDoh();
  } catch (err) {
    console.warn(`DoH failed (${err.message}); falling back to DNS-over-TCP`);
  }
  if (!b64) b64 = await echViaTcp();
  if (!b64) throw new Error('ECH param not found in HTTPS record');
  return b64;
}

async function fetchCleanIps() {
  // اگر فایل محلی clean-ips.txt باشد (آدرس‌های اسکن‌شده روی ISP مقصد،
  // مثل افرانت) همان ملاک است؛ وگرنه از منبع خودکار گرفته می‌شود.
  if (existsSync('clean-ips.txt')) {
    const ips = readFileSync('clean-ips.txt', 'utf8')
      .split(/\r?\n/)
      .map((l) => l.trim().replace(/:\d+$/, ''))
      .filter((ip) => /^\d{1,3}(\.\d{1,3}){3}$/.test(ip) && !BLOCKED.has(ip));
    if (ips.length) return [...new Set(ips)];
  }
  const resp = await fetch(CLEAN_IP_URL, {
    headers: { accept: 'application/json' },
  });
  if (!resp.ok) throw new Error(`clean-ip source ${resp.status}`);
  const list = await resp.json();
  const ips = [];
  const seenSubnet = new Set();
  // کم‌تأخیرترین‌ها اول، ولی از هر /24 فقط یکی تا تنوع زیرشبکه حفظ شود
  for (const item of list) {
    const ip = item?.ip;
    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip || '')) continue;
    if (BLOCKED.has(ip)) continue;
    const subnet = ip.split('.').slice(0, 3).join('.');
    if (seenSubnet.has(subnet)) continue;
    seenSubnet.add(subnet);
    ips.push(ip);
    if (ips.length >= 60) break;
  }
  if (ips.length === 0) throw new Error('no clean IPs parsed');
  return ips;
}

// فقط خط‌های vless/trojan با TLS و آدرس IPv4 واقعی (نه IPv6، نه 127.0.0.1)
export function ipv4TlsLines(text) {
  return text
    .split(/\r?\n/)
    .filter((line) => /^(vless|trojan):\/\//.test(line))
    .filter((line) => /[?&]security=tls(&|#|$)/.test(line))
    .filter((line) => {
      const m = line.match(/@(\d{1,3}(?:\.\d{1,3}){3}):\d+/);
      return m && m[1] !== '127.0.0.1';
    });
}

export function buildIpv4Subscription(text, echB64, cleanIps) {
  const enc = encodeURIComponent(echB64);
  const nodes = ipv4TlsLines(text);
  const perNode = IPS_PER_NODE ?? Math.max(1, Math.ceil(cleanIps.length / nodes.length));
  const out = [];
  nodes.forEach((line, nodeIdx) => {
    // ech تازه روی هر خط
    let base = /[?&]ech=/.test(line)
      ? line.replace(/ech=[^&#]*/g, `ech=${enc}`)
      : (() => {
          const hash = line.indexOf('#');
          const b = hash === -1 ? line : line.slice(0, hash);
          const frag = hash === -1 ? '' : line.slice(hash);
          const sep = b.includes('?') ? '&' : '?';
          return `${b}${sep}ech=${enc}${frag}`;
        })();

    const hash = base.indexOf('#');
    const name = hash === -1 ? '' : decodeURIComponent(base.slice(hash + 1));
    const body = hash === -1 ? base : base.slice(0, hash);

    for (let k = 0; k < perNode; k++) {
      const idx = nodeIdx * perNode + k;
      if (!IPS_PER_NODE && idx >= cleanIps.length) break;
      const ip = cleanIps[idx % cleanIps.length];
      const replaced = body.replace(
        /@\d{1,3}(?:\.\d{1,3}){3}:/,
        `@${ip}:`,
      );
      const label = `${name || 'node'} | clean-${k + 1} ${ip}`;
      out.push(`${replaced}#${encodeURIComponent(label)}`);
    }
  });
  return out.join('\n') + '\n';
}

const [subResp, echB64, cleanIps] = await Promise.all([
  fetch(SUB_URL, { headers: { accept: 'text/plain,*/*' } }),
  fetchEchBase64(),
  fetchCleanIps(),
]);

if (!subResp.ok) throw new Error(`upstream ${subResp.status}`);

const sub = await subResp.text();
const out = buildIpv4Subscription(sub, echB64, cleanIps);

const lines = out.split(/\r?\n/).filter(Boolean);
const withEch = lines.filter((l) => /ech=[A-Za-z0-9%+/=]{40,}/.test(l)).length;
const bad = lines.filter(
  (l) => l.includes('@[') || l.includes('@127.0.0.1') || [...BLOCKED].some((b) => l.includes(`@${b}:`)),
).length;

if (lines.length === 0) throw new Error('no IPv4 configs built');
if (withEch === 0) throw new Error('no ech configs rewritten');
if (bad > 0) throw new Error(`${bad} bad lines (ipv6/fragment/blocked) leaked`);

writeFileSync(OUT, out);
console.log(
  `OK: ${lines.length} IPv4 configs, ${withEch} ech, clean pool=${cleanIps.length}`,
);
