const crypto = require("node:crypto");
const { promisify } = require("node:util");

const scrypt = promisify(crypto.scrypt);
const SCRYPT_OPTIONS = { N: 16384, r: 8, p: 1 };
const PASSWORD_KEY_LENGTH = 64;

async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const derivedKey = await scrypt(password, salt, PASSWORD_KEY_LENGTH, SCRYPT_OPTIONS);
  return [
    "scrypt",
    SCRYPT_OPTIONS.N,
    SCRYPT_OPTIONS.r,
    SCRYPT_OPTIONS.p,
    salt.toString("base64url"),
    derivedKey.toString("base64url")
  ].join("$");
}

async function verifyPassword(password, storedHash) {
  const [algorithm, n, r, p, saltValue, keyValue] = storedHash.split("$");
  if (
    algorithm !== "scrypt"
    || Number(n) !== SCRYPT_OPTIONS.N
    || Number(r) !== SCRYPT_OPTIONS.r
    || Number(p) !== SCRYPT_OPTIONS.p
    || !saltValue
    || !keyValue
  ) {
    return false;
  }

  const salt = Buffer.from(saltValue, "base64url");
  const expectedKey = Buffer.from(keyValue, "base64url");
  if (salt.length !== 16 || expectedKey.length !== PASSWORD_KEY_LENGTH) {
    return false;
  }

  const actualKey = await scrypt(password, salt, expectedKey.length, SCRYPT_OPTIONS);
  return crypto.timingSafeEqual(actualKey, expectedKey);
}

function createSessionToken() {
  return crypto.randomBytes(32).toString("base64url");
}

function hashSessionToken(token) {
  return crypto.createHash("sha256").update(token).digest();
}

function getCookie(request, name) {
  const cookies = request.headers.cookie;
  if (!cookies) {
    return null;
  }

  const prefix = `${name}=`;
  const cookie = cookies.split(";").map((part) => part.trim()).find((part) => part.startsWith(prefix));
  return cookie ? cookie.slice(prefix.length) : null;
}

module.exports = {
  createSessionToken,
  getCookie,
  hashPassword,
  hashSessionToken,
  verifyPassword
};
