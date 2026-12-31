const DISCORD_EPOCH = 1420070400000n;

function snowflake(id) {
  if (!/^\d{15,20}$/.test(id)) throw new Error('Snowflake must be 15-20 digits');
  const n = BigInt(id);
  if (n >= 1n << 64n) throw new Error('Snowflake exceeds 64 bits');
  return {
    id,
    created: new Date(Number((n >> 22n) + DISCORD_EPOCH)).toISOString(),
    worker: Number((n >> 17n) & 31n),
    process: Number((n >> 12n) & 31n),
    increment: Number(n & 4095n),
  };
}

function steam(input) {
  const BASE = 76561197960265728n;
  let m, acct;
  if ((m = /^\d{17}$/.exec(input))) acct = BigInt(input) - BASE;
  else if ((m = /^STEAM_[01]:([01]):(\d{1,10})$/i.exec(input))) acct = BigInt(m[2]) * 2n + BigInt(m[1]);
  else if ((m = /^\[?U:1:(\d{1,10})\]?$/i.exec(input))) acct = BigInt(m[1]);
  else throw new Error('Use SteamID64, STEAM_0:x:y or [U:1:n]');
  if (acct < 0n || acct > 0xffffffffn) throw new Error('Account number out of range');
  return {
    steamId64: String(BASE + acct),
    steamId2: `STEAM_0:${acct & 1n}:${acct >> 1n}`,
    steamId3: `[U:1:${acct}]`,
    profile: `https://steamcommunity.com/profiles/${BASE + acct}`,
  };
}

module.exports = { snowflake, steam };
