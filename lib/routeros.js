// 미크로틱 RouterOS API (기본 8728 포트, api-ssl 은 8729) 로 WireGuard 피어 조회 / 시작 / 정지
//
// 라우터마다 아래 환경변수를 넣습니다. (X = A 또는 B)
//   ROUTER_X_HOST         14.56.44.252
//   ROUTER_X_PORT         8728 (기본). api-ssl 이면 8729
//   ROUTER_X_TLS          1 이면 api-ssl(암호화) 로 접속
//   ROUTER_X_USER         API 전용 계정
//   ROUTER_X_PASS         비밀번호
//   ROUTER_X_IFACE        WireGuard 인터페이스 (기본 wg0)
//   ROUTER_X_RANGE        이 페이지에서 보여줄 IP 대역 (A 기본 172.16.10.61-100, B 기본 172.16.10.151-200)
//                         피어의 allowed-address IP 로 고릅니다. RANGE_BY=name 이면 peerN 번호로 고릅니다.
//   ROUTER_X_NAME         메뉴에 보일 회선 이름 (기본 "A 회선")
//   ROUTER_X_FINGERPRINT  api-ssl 일 때 라우터 인증서 SHA-256 지문 (자체 서명 인증서면 필수)
const tls = require("tls");
const net = require("net");
const crypto = require("crypto");

const KEYS = ["a", "b"];
const DEFAULT_RANGE = { a: "172.16.10.61-100", b: "172.16.10.151-200" };
const TIMEOUT_MS = 15000;

// "172.16.10.61-100", "172.16.10.61-172.16.10.100" → { prefix: "172.16.10.", lo: 61, hi: 100 }
// 숫자만 쓴 "61-100" 은 대역 없이 끝자리만 비교
function parseRange(s) {
  s = String(s || "").trim();
  let m = s.match(/^(\d+\.\d+\.\d+\.)(\d+)\s*-\s*(?:(\d+\.\d+\.\d+\.))?(\d+)$/);
  if (m) {
    if (m[3] && m[3] !== m[1]) return null;
    const lo = Number(m[2]), hi = Number(m[4]);
    return { prefix: m[1], lo: Math.min(lo, hi), hi: Math.max(lo, hi) };
  }
  m = s.match(/^(\d+)\s*-\s*(\d+)$/);
  if (m) { const lo = Number(m[1]), hi = Number(m[2]); return { prefix: "", lo: Math.min(lo, hi), hi: Math.max(lo, hi) }; }
  return null;
}

function normFp(s) {
  return String(s || "").replace(/[^0-9a-f]/gi, "").toUpperCase();
}

function routerConf(key) {
  key = String(key || "").toLowerCase();
  if (!KEYS.includes(key)) return null;
  const K = key.toUpperCase();
  const env = (n) => process.env[`ROUTER_${K}_${n}`];
  let host = env("HOST");
  let port = env("PORT");
  if (!host && env("URL")) {
    // 예전 형식(ROUTER_X_URL)도 받아 줌: 주소만 쓰고 포트는 API 포트로
    try { host = new URL(env("URL").includes("://") ? env("URL") : "x://" + env("URL")).hostname; } catch (e) {}
  }
  if (!host) return null;
  const useTls = env("TLS") === "1" || env("TLS") === "true";
  return {
    key,
    name: env("NAME") || `${K} 회선`,
    host,
    port: Number(port || (useTls ? 8729 : 8728)),
    tls: useTls,
    user: env("USER") || "",
    pass: env("PASS") || "",
    iface: env("IFACE") || "wg0",
    range: parseRange(env("RANGE") || DEFAULT_RANGE[key]) || parseRange(DEFAULT_RANGE[key]),
    fingerprint: normFp(env("FINGERPRINT")),
  };
}

function allRouters() {
  return KEYS.map(routerConf).filter(Boolean);
}

function missingRouterEnv() {
  const out = [];
  for (const key of KEYS) {
    const K = key.toUpperCase();
    if (!process.env[`ROUTER_${K}_HOST`] && !process.env[`ROUTER_${K}_URL`]) out.push(`ROUTER_${K}_HOST`);
    for (const n of ["USER", "PASS"]) if (!process.env[`ROUTER_${K}_${n}`]) out.push(`ROUTER_${K}_${n}`);
  }
  return out;
}

function describe(conf) {
  return `${conf.tls ? "api-ssl" : "api"}://${conf.host}:${conf.port}`;
}

// ---------- RouterOS API 프로토콜 (길이 + 단어, 빈 단어로 문장 끝) ----------
function encodeLength(n) {
  if (n < 0x80) return Buffer.from([n]);
  if (n < 0x4000) return Buffer.from([(n >> 8) | 0x80, n & 0xff]);
  if (n < 0x200000) return Buffer.from([(n >> 16) | 0xc0, (n >> 8) & 0xff, n & 0xff]);
  if (n < 0x10000000) return Buffer.from([(n >> 24) | 0xe0, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff]);
  return Buffer.from([0xf0, (n >> 24) & 0xff, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff]);
}

function encodeSentence(words) {
  const parts = [];
  for (const w of words) {
    const b = Buffer.from(String(w), "utf8");
    parts.push(encodeLength(b.length), b);
  }
  parts.push(Buffer.from([0]));
  return Buffer.concat(parts);
}

// buf 의 off 위치에서 단어 하나를 읽음. 데이터가 모자라면 null
function readWord(buf, off) {
  if (off >= buf.length) return null;
  const c = buf[off];
  let len, hdr;
  if ((c & 0x80) === 0) { len = c; hdr = 1; }
  else if ((c & 0xc0) === 0x80) { if (off + 2 > buf.length) return null; len = ((c & 0x3f) << 8) | buf[off + 1]; hdr = 2; }
  else if ((c & 0xe0) === 0xc0) { if (off + 3 > buf.length) return null; len = ((c & 0x1f) << 16) | (buf[off + 1] << 8) | buf[off + 2]; hdr = 3; }
  else if ((c & 0xf0) === 0xe0) { if (off + 4 > buf.length) return null; len = ((c & 0x0f) * 0x1000000) + (buf[off + 1] << 16) + (buf[off + 2] << 8) + buf[off + 3]; hdr = 4; }
  else { if (off + 5 > buf.length) return null; len = buf.readUInt32BE(off + 1); hdr = 5; }
  if (off + hdr + len > buf.length) return null;
  return { word: buf.slice(off + hdr, off + hdr + len).toString("utf8"), next: off + hdr + len };
}

class ApiConnection {
  constructor(socket) {
    this.socket = socket;
    this.buf = Buffer.alloc(0);
    this.sentence = [];
    this.queue = [];      // 완성된 문장들
    this.waiter = null;
    this.error = null;
    socket.on("data", (d) => { this.buf = Buffer.concat([this.buf, d]); this._parse(); });
    socket.on("error", (e) => this._fail(e));
    socket.on("close", () => this._fail(new Error("connection_closed")));
  }
  _fail(e) {
    if (!this.error) this.error = e;
    if (this.waiter) { const w = this.waiter; this.waiter = null; w.reject(this.error); }
  }
  _parse() {
    let off = 0;
    for (;;) {
      const r = readWord(this.buf, off);
      if (!r) break;
      off = r.next;
      if (r.word === "") { this.queue.push(this.sentence); this.sentence = []; }
      else this.sentence.push(r.word);
    }
    this.buf = this.buf.slice(off);
    if (this.waiter && this.queue.length) { const w = this.waiter; this.waiter = null; w.resolve(this.queue.shift()); }
  }
  _next() {
    if (this.queue.length) return Promise.resolve(this.queue.shift());
    if (this.error) return Promise.reject(this.error);
    return new Promise((resolve, reject) => { this.waiter = { resolve, reject }; });
  }
  // 명령 하나 실행 → !re 레코드 배열. !trap / !fatal 이면 에러
  async run(words) {
    this.socket.write(encodeSentence(words));
    const rows = [];
    let trap = null;
    let done = null;
    for (;;) {
      const s = await this._next();
      const type = s[0];
      const attrs = {};
      for (const w of s.slice(1)) {
        if (w[0] !== "=") continue;
        const i = w.indexOf("=", 1);
        attrs[w.slice(1, i)] = w.slice(i + 1);
      }
      if (type === "!re") rows.push(attrs);
      else if (type === "!trap") trap = trap || attrs;
      else if (type === "!fatal") { const e = new Error(s.slice(1).join(" ") || "fatal"); throw e; }
      else if (type === "!done") { done = attrs; break; }
    }
    if (trap) { const e = new Error(trap.message || "trap"); e.trap = trap; throw e; }
    rows.done = done;
    return rows;
  }
  close() { try { this.socket.end(); this.socket.destroy(); } catch (e) {} }
}

function openSocket(conf) {
  return new Promise((resolve, reject) => {
    const opts = { host: conf.host, port: conf.port };
    let s;
    const timer = setTimeout(() => { if (s) s.destroy(); reject(new Error("timeout")); }, TIMEOUT_MS);
    const ok = () => { clearTimeout(timer); resolve(s); };
    const bad = (e) => { clearTimeout(timer); reject(e); };
    if (conf.tls) {
      s = tls.connect({ ...opts, rejectUnauthorized: !conf.fingerprint, servername: net.isIP(conf.host) ? undefined : conf.host });
      s.once("secureConnect", () => {
        if (conf.fingerprint) {
          const got = normFp(s.getPeerCertificate().fingerprint256);
          if (got !== conf.fingerprint) {
            s.destroy();
            const e = new Error("cert_mismatch"); e.observed = got; return bad(e);
          }
        }
        ok();
      });
    } else {
      s = net.connect(opts);
      s.once("connect", ok);
    }
    s.once("error", bad);
  });
}

// 접속 → 로그인 → fn(api) → 종료
async function withApi(conf, fn) {
  const sock = await openSocket(conf);
  sock.setTimeout(TIMEOUT_MS, () => sock.destroy(new Error("timeout")));
  const api = new ApiConnection(sock);
  try {
    const r = await api.run(["/login", `=name=${conf.user}`, `=password=${conf.pass}`]);
    if (r.done && r.done.ret) {
      // RouterOS 6.43 이전 방식 (챌린지)
      const chal = Buffer.from(r.done.ret, "hex");
      const md5 = crypto.createHash("md5").update(Buffer.concat([Buffer.from([0]), Buffer.from(conf.pass, "utf8"), chal])).digest("hex");
      await api.run(["/login", `=name=${conf.user}`, `=response=00${md5}`]);
    }
    return await fn(api);
  } catch (e) {
    if (e.trap && /login|password|invalid user/i.test(e.message)) e.message = "login_failed: " + e.message;
    throw e;
  } finally {
    api.close();
  }
}

// api-ssl 이고 지문을 안 넣었을 때, 라우터 인증서 지문만 읽어 옴 (계정 정보는 보내지 않음)
function observeFingerprint(conf) {
  if (!conf.tls) return Promise.resolve(null);
  return new Promise((resolve) => {
    const s = tls.connect({ host: conf.host, port: conf.port, rejectUnauthorized: false, servername: net.isIP(conf.host) ? undefined : conf.host });
    const timer = setTimeout(() => { s.destroy(); resolve(null); }, TIMEOUT_MS);
    s.once("secureConnect", () => {
      clearTimeout(timer);
      const c = s.getPeerCertificate();
      s.end();
      resolve(c && c.fingerprint256 ? c.fingerprint256 : null);
    });
    s.once("error", () => { clearTimeout(timer); resolve(null); });
  });
}

async function systemResource(conf) {
  return withApi(conf, async (api) => (await api.run(["/system/resource/print"]))[0] || {});
}

// "1w2d3h4m5s", "1m5s", "500ms", "00:01:05" → 초
function parseDuration(s) {
  if (s === undefined || s === null || s === "") return null;
  s = String(s).trim();
  const hms = s.match(/^(?:(\d+)d\s*)?(\d+):(\d+):(\d+)/);
  if (hms) return (Number(hms[1] || 0) * 86400) + Number(hms[2]) * 3600 + Number(hms[3]) * 60 + Number(hms[4]);
  const units = { w: 604800, d: 86400, h: 3600, m: 60, s: 1, ms: 0.001 };
  let total = 0, found = false;
  const re = /(\d+(?:\.\d+)?)(ms|w|d|h|m|s)/g;
  let m;
  while ((m = re.exec(s))) { total += Number(m[1]) * units[m[2]]; found = true; }
  return found ? Math.floor(total) : null;
}

// allowed-address 의 첫 IPv4 주소 끝자리 (예: 10.0.0.61/32 → 61)
function ipOctet(p) {
  const m = String(p["allowed-address"] || "").match(/(\d+)\.(\d+)\.(\d+)\.(\d+)/);
  return m ? Number(m[4]) : null;
}

function peerNumber(p) {
  const src = `${p.name || ""} ${p.comment || ""}`;
  const m = src.match(/peer\s*0*(\d+)/i);
  return m ? Number(m[1]) : null;
}

function toBool(v) {
  return v === true || v === "true" || v === "yes";
}

function shapePeer(p) {
  return {
    id: p[".id"],
    name: p.name || p.comment || p[".id"],
    num: process.env.RANGE_BY === "name" ? peerNumber(p) : ipOctet(p),
    peerNum: peerNumber(p),
    ip: (String(p["allowed-address"] || "").match(/\d+\.\d+\.\d+\.\d+/) || [""])[0],
    ips: String(p["allowed-address"] || "").match(/\d+\.\d+\.\d+\.\d+/g) || [],
    comment: p.comment || "",
    publicKey: p["public-key"] || "",
    allowedAddress: p["allowed-address"] || "",
    disabled: toBool(p.disabled),
    handshake: parseDuration(p["last-handshake"]),
    endpoint: p["current-endpoint-address"] || "",
    endpointPort: p["current-endpoint-port"] || "",
    rx: Number(p.rx || 0),
    tx: Number(p.tx || 0),
  };
}

function inRange(conf, peer) {
  const r = conf.range;
  if (process.env.RANGE_BY === "name") return peer.peerNum !== null && peer.peerNum >= r.lo && peer.peerNum <= r.hi;
  // allowed-address 중 대역에 맞는 IP 가 하나라도 있으면 이 회선 피어
  const hit = peer.ips.find((ip) => {
    if (r.prefix && !ip.startsWith(r.prefix)) return false;
    const o = Number(ip.split(".")[3]);
    return o >= r.lo && o <= r.hi;
  });
  if (!hit) return false;
  peer.ip = hit;
  peer.num = Number(hit.split(".")[3]);
  return true;
}

async function rawPeers(api, conf) {
  const list = await api.run(["/interface/wireguard/peers/print", `?interface=${conf.iface}`]);
  return list.filter((p) => (p.interface || "") === conf.iface);
}

async function listPeers(conf) {
  const raw = await withApi(conf, (api) => rawPeers(api, conf));
  return raw.map(shapePeer).filter((p) => inRange(conf, p)).map(({ ips, ...p }) => p).sort((a, b) => a.num - b.num);
}

const ID_RE = /^\*[0-9A-Fa-f]+$/;

// RouterOS 7.24.x 에서 disable → enable 한 피어가 통신을 못 하는 문제가 보고되어 있어,
// 시작할 때 responder 값을 한 번 바꿨다 되돌립니다. WG_ENABLE_FIX=0 이면 끕니다.
async function setDisabled(conf, id, disabled) {
  if (!ID_RE.test(String(id || ""))) { const e = new Error("bad_id"); e.status = 400; throw e; }
  return withApi(conf, async (api) => {
    const raw = (await rawPeers(api, conf)).find((p) => p[".id"] === id);
    if (!raw || !inRange(conf, shapePeer(raw))) { const e = new Error("peer_not_managed"); e.status = 404; throw e; }
    const set = (k, v) => api.run(["/interface/wireguard/peers/set", `=.id=${id}`, `=${k}=${v}`]);
    await set("disabled", disabled ? "yes" : "no");
    if (!disabled && process.env.WG_ENABLE_FIX !== "0") {
      const orig = toBool(raw.responder);
      try { await set("responder", orig ? "no" : "yes"); }
      finally { await set("responder", orig ? "yes" : "no"); }
    }
    const after = await api.run(["/interface/wireguard/peers/print", `?.id=${id}`]);
    return shapePeer(after[0] || { ...raw, disabled: disabled ? "true" : "false" });
  });
}

module.exports = {
  KEYS, routerConf, allRouters, missingRouterEnv, describe, listPeers, setDisabled, systemResource,
  observeFingerprint, parseDuration, shapePeer, encodeSentence, readWord,
};
