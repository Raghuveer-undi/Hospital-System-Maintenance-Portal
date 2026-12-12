const assert = require("node:assert/strict");
const test = require("node:test");
const {
  createSessionToken,
  getCookie,
  hashPassword,
  hashSessionToken,
  verifyPassword
} = require("./auth");

test("password hashes are salted and only verify the original password", async () => {
  const firstHash = await hashPassword("hospital-password-123");
  const secondHash = await hashPassword("hospital-password-123");

  assert.notEqual(firstHash, secondHash);
  assert.equal(await verifyPassword("hospital-password-123", firstHash), true);
  assert.equal(await verifyPassword("wrong-password", firstHash), false);
});

test("malformed password hashes fail closed", async () => {
  assert.equal(await verifyPassword("any-password", "not-a-password-hash"), false);
});

test("session tokens are random and stored as one-way hashes", () => {
  const firstToken = createSessionToken();
  const secondToken = createSessionToken();

  assert.match(firstToken, /^[A-Za-z0-9_-]{43}$/);
  assert.notEqual(firstToken, secondToken);
  assert.equal(hashSessionToken(firstToken).length, 32);
  assert.notEqual(hashSessionToken(firstToken).toString("hex"), firstToken);
});

test("cookie parser reads a named cookie without confusing partial names", () => {
  const request = {
    headers: {
      cookie: "other_maintenance_session=bad; maintenance_session=good-token"
    }
  };

  assert.equal(getCookie(request, "maintenance_session"), "good-token");
  assert.equal(getCookie({ headers: {} }, "maintenance_session"), null);
});
