// GET /api/health  라우터 API 연결 확인. api-ssl 인데 지문(ROUTER_X_FINGERPRINT)이 없으면 라우터가 보낸 지문을 알려 줍니다.
const { guard, hasRedis, redisEnvNames } = require("../lib/common");
const { allRouters, systemResource, observeFingerprint, missingRouterEnv, describe } = require("../lib/routeros");

module.exports = async (req, res) => {
  if (!guard(req, res)) return;
  const routers = await Promise.all(allRouters().map(async (r) => {
    const row = { key: r.key, name: r.name, url: describe(r), tls: r.tls, iface: r.iface, range: r.range, pinned: Boolean(r.fingerprint) };
    if (r.tls && !r.fingerprint) row.observedFingerprint = await observeFingerprint(r);
    try {
      const sys = await systemResource(r);
      row.ok = true;
      row.version = sys && sys.version;
      row.board = sys && sys["board-name"];
      row.uptime = sys && sys.uptime;
    } catch (e) {
      row.ok = false;
      row.error = String(e.message || e);
      if (e.observed) row.observedFingerprint = e.observed;
    }
    return row;
  }));
  res.status(200).json({
    routers,
    storage: hasRedis() ? "ok" : "missing",
    redisEnv: redisEnvNames(),
    missing: missingRouterEnv(),
    enableFix: process.env.WG_ENABLE_FIX !== "0",
    autoExpire: process.env.AUTO_EXPIRE_STOP === "1",
  });
};
