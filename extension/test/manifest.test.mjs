// Guards the stable extension ID: the public "key" in manifest.json fixes
// the unpacked extension ID on every machine/folder, and the native-host
// installer allow-lists exactly that ID. If either drifts, autofill breaks
// silently, so pin both here.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";

const manifest = JSON.parse(
  readFileSync(new URL("../manifest.json", import.meta.url), "utf8"),
);

// Chrome's algorithm: SHA-256 of the DER public key, first 16 bytes,
// each nibble mapped to a-p.
function extensionIdFromKey(keyB64) {
  const der = Buffer.from(keyB64, "base64");
  const digest = createHash("sha256").update(der).digest().subarray(0, 16);
  let id = "";
  for (const byte of digest) {
    id += String.fromCharCode(97 + (byte >> 4));
    id += String.fromCharCode(97 + (byte & 0x0f));
  }
  return id;
}

test("manifest carries the stable public key and ID", () => {
  assert.equal(typeof manifest.key, "string");
  assert.ok(manifest.key.length > 100, "key looks like a DER public key");
  assert.equal(
    extensionIdFromKey(manifest.key),
    "lnmjggjahkpagcloodbhlmojfmgphgka",
  );
});

test("manifest permissions stay minimal", () => {
  assert.equal(manifest.manifest_version, 3);
  assert.deepEqual(manifest.permissions, [
    "activeTab",
    "scripting",
    "nativeMessaging",
    "storage",
  ]);
  assert.equal(manifest.host_permissions, undefined);
});
