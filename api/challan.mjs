// Vercel serverless function — encrypted e-challan relay (Mumbai / bom1).
//
// Aapki PHP website (videsh) challan_secure.php se yahaan sealed request bhejti hai.
// Yeh function decrypt karta hai, asli MPOnline call karta hai (Indian IP se),
// aur response wapas seal karke bhejta hai.
//
// Vercel project me ek Environment Variable set karein:
//   CHALLAN_SECURE_SECRET = <wahi secret jo PHP ke CHALLAN_SECURE_SECRET me hai>
// (purane naam SEARCH_SECRET / RELAY_SECRET bhi chal jaayenge.)

import crypto from 'node:crypto';

const LABEL = 'challan-secure-v1';
const TARGET = 'https://echallan.mponline.gov.in';
const ALLOWED = new Set(['/', '/new-captcha', '/api/get-challans-details']);
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124 Safari/537.36';

function encKey(secret) {
    return crypto.createHmac('sha256', secret).update(LABEL + '|enc').digest();
}
function ctEqual(a, b) {
    const ba = Buffer.from(String(a)), bb = Buffer.from(String(b));
    return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}
function seal(secret, value) {
    const plain = JSON.stringify(value);
    const iv = crypto.randomBytes(16);
    const c = crypto.createCipheriv('aes-256-cbc', encKey(secret), iv);
    const ct = Buffer.concat([c.update(plain, 'utf8'), c.final()]);
    const ctB64 = Buffer.concat([iv, ct]).toString('base64');
    const ts = String(Math.floor(Date.now() / 1000));
    const nonce = crypto.randomBytes(16).toString('hex');
    const mac = crypto.createHmac('sha256', secret).update([LABEL, ts, nonce, ctB64].join('\n')).digest('hex');
    return { v: 1, ts, nonce, ct: ctB64, mac };
}
function open(secret, env) {
    if (typeof env === 'string') env = JSON.parse(env);
    if (!env || typeof env !== 'object') throw new Error('envelope JSON object nahi hai');
    if (parseInt(env.v, 10) !== 1) throw new Error('unsupported version');
    const ts = String(env.ts || ''), nonce = String(env.nonce || ''), ct = String(env.ct || ''), mac = String(env.mac || '');
    if (!/^\d{9,12}$/.test(ts) || !/^[0-9a-f]{32}$/.test(nonce)) throw new Error('malformed header');
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(ct) || !/^[0-9a-f]{64}$/.test(mac)) throw new Error('malformed body');
    const expected = crypto.createHmac('sha256', secret).update([LABEL, ts, nonce, ct].join('\n')).digest('hex');
    if (!ctEqual(expected, mac)) throw new Error('bad signature');
    if (Math.abs(Math.floor(Date.now() / 1000) - parseInt(ts, 10)) > 300) throw new Error('timestamp window');
    const raw = Buffer.from(ct, 'base64');
    if (raw.length < 32 || (raw.length - 16) % 16 !== 0) throw new Error('ciphertext length');
    const d = crypto.createDecipheriv('aes-256-cbc', encKey(secret), raw.subarray(0, 16));
    const plain = Buffer.concat([d.update(raw.subarray(16)), d.final()]).toString('utf8');
    return JSON.parse(plain);
}

function readRaw(req) {
    return new Promise((resolve, reject) => {
        let data = '';
        req.on('data', (c) => { data += c; if (data.length > 2_000_000) req.destroy(); });
        req.on('end', () => resolve(data));
        req.on('error', reject);
    });
}

export default async function handler(req, res) {
    const secret = process.env.CHALLAN_SECURE_SECRET || process.env.SEARCH_SECRET || process.env.RELAY_SECRET || '';

    const fail = (msg, http = 200) => {
        try { res.status(http).json(seal(secret, { ok: false, error: msg, region: process.env.VERCEL_REGION || '' })); }
        catch (_) { res.status(500).json({ error: 'fatal' }); }
    };

    try {
        if (req.method !== 'POST') return fail('POST only', 405);
        if (!secret || secret.length < 16) return res.status(500).json({ error: 'CHALLAN_SECURE_SECRET set nahi hai (min 16 chars).' });

        let body = req.body;
        if (body === undefined || body === null || body === '') body = await readRaw(req);
        const request = open(secret, body);

        const path = String(request.path || '');
        if (!ALLOWED.has(path)) return fail('path not allowed: ' + path);

        const method = request.method === 'POST' ? 'POST' : 'GET';
        const cookies = (request.cookies && typeof request.cookies === 'object') ? request.cookies : {};

        const headers = { 'User-Agent': UA, 'Referer': TARGET + '/', 'Origin': TARGET };
        const pairs = Object.entries(cookies).map(([k, v]) => `${k}=${v}`);
        if (pairs.length) headers['Cookie'] = pairs.join('; ');

        const opts = { method, headers, redirect: 'manual' };
        if (method === 'POST') {
            headers['Content-Type'] = 'application/x-www-form-urlencoded; charset=UTF-8';
            headers['X-Requested-With'] = 'XMLHttpRequest';
            opts.body = new URLSearchParams(request.fields && typeof request.fields === 'object' ? request.fields : {}).toString();
        }

        const r = await fetch(TARGET + path, opts);
        const buf = Buffer.from(await r.arrayBuffer());

        let setCookie = [];
        if (typeof r.headers.getSetCookie === 'function') setCookie = r.headers.getSetCookie();
        else if (typeof r.headers.raw === 'function') setCookie = r.headers.raw()['set-cookie'] || [];
        const newCookies = {};
        for (const line of setCookie) {
            const pair = String(line).split(';')[0];
            const i = pair.indexOf('=');
            if (i > 0) newCookies[pair.slice(0, i).trim()] = pair.slice(i + 1).trim();
        }

        res.status(200).json(seal(secret, {
            ok: true,
            code: r.status,
            body: buf.toString('base64'),
            cookies: newCookies,
            region: process.env.VERCEL_REGION || '',
        }));
    } catch (e) {
        return fail('relay error: ' + (e && e.message ? e.message : String(e)));
    }
}
