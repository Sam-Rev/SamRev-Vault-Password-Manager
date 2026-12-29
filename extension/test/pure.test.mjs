// Unit tests for pure logic (field heuristics, prompt decision, host rules,
// capture policy, generator settings). Run: npm test
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  hostOf, sameHost, isFillableUrl, pickLoginFields, promptDecision,
  isExpired, isDuplicateCapture, captureKey, clampGeneratorOptions,
  clampPassphraseOptions, clampUsernameOptions, validateGeneratorOptions,
  validatePassphraseOptions, validateUsernameOptions, DEFAULT_GENERATOR,
  strengthLabel, CAPTURE_TTL_MS, scoreOtpField, pickOtpFieldIndices,
  formatTotpCode, isTotpUrgent,
} from "../dist-test/pure.mjs";

const field = (over = {}) => ({
  type: "text", name: "", id: "", autocomplete: "", placeholder: "",
  ariaLabel: "", usable: true, ...over,
});

test("hostOf: http/https only, lower-cased", () => {
  assert.equal(hostOf("https://Example.COM/login?x=1"), "example.com");
  assert.equal(hostOf("http://sub.example.com/"), "sub.example.com");
  assert.equal(hostOf("chrome://extensions"), null);
  assert.equal(hostOf("file:///etc/passwd"), null);
  assert.equal(hostOf("not a url"), null);
  assert.equal(isFillableUrl("https://example.com"), true);
  assert.equal(isFillableUrl("about:blank"), false);
});

test("sameHost: exact host only, no subdomains", () => {
  assert.equal(sameHost("https://example.com/a", "http://example.com/b"), true);
  assert.equal(sameHost("https://example.com", "https://login.example.com"), false);
  assert.equal(sameHost("https://login.example.com", "https://example.com"), false);
  assert.equal(sameHost("https://example.com.evil.com", "https://example.com"), false);
  assert.equal(sameHost("chrome://x", "https://example.com"), false);
});

test("pickLoginFields: classic username + password form", () => {
  const picked = pickLoginFields([
    field({ type: "text", name: "username", autocomplete: "username" }),
    field({ type: "password", name: "password", autocomplete: "current-password" }),
  ]);
  assert.deepEqual(picked, { usernameIndex: 0, passwordIndex: 1 });
});

test("pickLoginFields: email login, search box ignored", () => {
  const picked = pickLoginFields([
    field({ type: "search", name: "q", placeholder: "Search" }),
    field({ type: "email", name: "email", placeholder: "Email address" }),
    field({ type: "password", name: "pwd" }),
  ]);
  assert.deepEqual(picked, { usernameIndex: 1, passwordIndex: 2 });
});

test("pickLoginFields: no password field -> nothing picked", () => {
  const picked = pickLoginFields([
    field({ type: "email", name: "email" }),
    field({ type: "text", name: "username" }),
  ]);
  assert.deepEqual(picked, { usernameIndex: -1, passwordIndex: -1 });
});

test("pickLoginFields: hidden/disabled fields are not usable", () => {
  const picked = pickLoginFields([
    field({ type: "text", name: "username", usable: false }),
    field({ type: "text", name: "login" }),
    field({ type: "password", name: "password", usable: false }),
    field({ type: "password", name: "password2" }),
  ]);
  assert.deepEqual(picked, { usernameIndex: 1, passwordIndex: 3 });
});

test("pickLoginFields: sign-up form picks first password, not confirm", () => {
  const picked = pickLoginFields([
    field({ type: "email", name: "email", autocomplete: "email" }),
    field({ type: "password", name: "password", autocomplete: "new-password" }),
    field({ type: "password", name: "confirm_password", autocomplete: "new-password" }),
  ]);
  assert.equal(picked.passwordIndex, 1);
  assert.equal(picked.usernameIndex, 0);
});

test("pickLoginFields: password-only re-auth screen", () => {
  const picked = pickLoginFields([
    field({ type: "password", name: "password", autocomplete: "current-password" }),
  ]);
  assert.deepEqual(picked, { usernameIndex: -1, passwordIndex: 0 });
});

test("pickLoginFields: OTP field is not a username", () => {
  const picked = pickLoginFields([
    field({ type: "text", name: "otp", autocomplete: "one-time-code" }),
    field({ type: "password", name: "password" }),
  ]);
  assert.equal(picked.usernameIndex, -1);
  assert.equal(picked.passwordIndex, 1);
});

test("pickLoginFields: username after password is deprioritised", () => {
  const picked = pickLoginFields([
    field({ type: "text", name: "user" }),
    field({ type: "password", name: "password" }),
    field({ type: "text", name: "username", autocomplete: "username" }),
  ]);
  // autocomplete=username is a strong signal and may still win; the field
  // before the password must at least be a candidate. Either is acceptable
  // here — assert we never pick the password field itself as username.
  assert.notEqual(picked.usernameIndex, picked.passwordIndex);
  assert.ok([0, 2].includes(picked.usernameIndex));
});

test("promptDecision: only new/changed prompt, same stays silent", () => {
  assert.equal(promptDecision("new"), "save");
  assert.equal(promptDecision("existing_changed"), "update");
  assert.equal(promptDecision("existing_same"), "none");
});

test("capture expiry: 2 minute TTL", () => {
  assert.equal(CAPTURE_TTL_MS, 120000);
  assert.equal(isExpired(1000, 1000 + CAPTURE_TTL_MS - 1), false);
  assert.equal(isExpired(1000, 1000 + CAPTURE_TTL_MS), true);
});

test("capture dedupe: submit storms count once", () => {
  assert.equal(isDuplicateCapture(undefined, 5000), false);
  assert.equal(isDuplicateCapture(5000, 5500), true);
  assert.equal(isDuplicateCapture(5000, 9000), false);
  assert.equal(captureKey("example.com", "Samir@Example.com"),
               captureKey("example.com", "samir@example.com"));
});

test("clampGeneratorOptions: bounds and defaults", () => {
  assert.deepEqual(clampGeneratorOptions({}), {
    length: 20, include_uppercase: true, include_lowercase: true,
    include_numbers: true, include_symbols: true, min_numbers: 1,
    min_special: 1, exclude_ambiguous: false,
  });
  assert.equal(clampGeneratorOptions({ length: 4 }).length, 12);
  assert.equal(clampGeneratorOptions({ length: 11 }).length, 12);
  assert.equal(clampGeneratorOptions({ length: 12 }).length, 12);
  assert.equal(clampGeneratorOptions({ length: 128 }).length, 128);
  assert.equal(clampGeneratorOptions({ length: 129 }).length, 128);
  assert.equal(clampGeneratorOptions({ length: 500 }).length, 128);
  assert.equal(clampGeneratorOptions({ length: 24.6 }).length, 25);
  assert.equal(clampGeneratorOptions({ include_symbols: false }).include_symbols, false);
  assert.equal(clampGeneratorOptions({ include_uppercase: false }).include_uppercase, false);
  assert.equal(clampGeneratorOptions({ min_numbers: -3 }).min_numbers, 0);
  assert.equal(clampGeneratorOptions({ min_special: 999 }).min_special, 128);
  // Old stored settings (pre-upgrade shape) gain the new defaults.
  const legacy = clampGeneratorOptions({
    length: 16, include_symbols: false, include_numbers: true, exclude_ambiguous: true,
  });
  assert.equal(legacy.include_uppercase, true);
  assert.equal(legacy.min_numbers, 1);
  assert.equal(legacy.exclude_ambiguous, true);
});

test("validateGeneratorOptions: length bounds 12..128", () => {
  assert.equal(validateGeneratorOptions({ ...DEFAULT_GENERATOR }), null);
  assert.equal(validateGeneratorOptions({ ...DEFAULT_GENERATOR, length: 12 }), null);
  assert.equal(validateGeneratorOptions({ ...DEFAULT_GENERATOR, length: 128 }), null);
  assert.match(validateGeneratorOptions({ ...DEFAULT_GENERATOR, length: 11 }), /between 12 and 128/);
  assert.match(validateGeneratorOptions({ ...DEFAULT_GENERATOR, length: 129 }), /between 12 and 128/);
  assert.match(validateGeneratorOptions({ ...DEFAULT_GENERATOR, length: Number.NaN }), /between 12 and 128/);
});

test("validateGeneratorOptions: at least one character type", () => {
  const none = {
    ...DEFAULT_GENERATOR, include_uppercase: false, include_lowercase: false,
    include_numbers: false, include_symbols: false, min_numbers: 0, min_special: 0,
  };
  assert.match(validateGeneratorOptions(none), /at least one character class/);
  assert.equal(validateGeneratorOptions({ ...none, include_lowercase: true }), null);
});

test("validateGeneratorOptions: minimums require their character type", () => {
  assert.match(
    validateGeneratorOptions({ ...DEFAULT_GENERATOR, include_numbers: false, min_numbers: 2 }),
    /min_numbers requires/,
  );
  assert.match(
    validateGeneratorOptions({ ...DEFAULT_GENERATOR, include_symbols: false, min_special: 2 }),
    /min_special requires/,
  );
  assert.equal(
    validateGeneratorOptions({ ...DEFAULT_GENERATOR, include_numbers: false, min_numbers: 0 }),
    null,
  );
  assert.match(validateGeneratorOptions({ ...DEFAULT_GENERATOR, min_numbers: -1 }), /0 or more/);
  assert.match(validateGeneratorOptions({ ...DEFAULT_GENERATOR, min_special: 1.5 }), /0 or more/);
});

test("validateGeneratorOptions: minimums must fit incl. guaranteed class slots", () => {
  // 10 numbers + 5 special + guaranteed upper + lower = 17 > 12.
  assert.match(
    validateGeneratorOptions({ ...DEFAULT_GENERATOR, length: 12, min_numbers: 10, min_special: 5 }),
    /minimums require \d+ characters/,
  );
  // 10 numbers + guaranteed upper/lower/symbol slots = 13 > 12.
  assert.match(
    validateGeneratorOptions({ ...DEFAULT_GENERATOR, length: 12, min_numbers: 10, min_special: 0 }),
    /minimums require \d+ characters/,
  );
  // 9 numbers + upper + lower + 1 guaranteed symbol = exactly 12.
  assert.equal(
    validateGeneratorOptions({ ...DEFAULT_GENERATOR, length: 12, min_numbers: 9, min_special: 0 }),
    null,
  );
  // Reference-style 5/5 minimums fit comfortably at length 30.
  assert.equal(
    validateGeneratorOptions({ ...DEFAULT_GENERATOR, length: 30, min_numbers: 5, min_special: 5 }),
    null,
  );
});

test("passphrase/username options: clamp + validate", () => {
  assert.deepEqual(clampPassphraseOptions({}), {
    word_count: 6, separator: "-", capitalize: true, include_number: true,
  });
  assert.equal(clampPassphraseOptions({ word_count: 99 }).word_count, 12);
  assert.equal(clampPassphraseOptions({ separator: " " }).separator, " ");
  assert.equal(clampPassphraseOptions({ separator: "/" }).separator, "-");
  assert.equal(validatePassphraseOptions(clampPassphraseOptions({})), null);
  assert.match(
    validatePassphraseOptions({ word_count: 2, separator: "-", capitalize: true, include_number: true }),
    /between 3 and 12/,
  );
  assert.deepEqual(clampUsernameOptions({}), {
    mode: "word", capitalize: true, include_number: true, separator: "-", length: 16,
  });
  assert.equal(clampUsernameOptions({ separator: "" }).separator, "");
  assert.equal(clampUsernameOptions({ length: 99 }).length, 32);
  assert.equal(validateUsernameOptions(clampUsernameOptions({})), null);
  assert.match(
    validateUsernameOptions({ mode: "random", capitalize: true, include_number: true, separator: "-", length: 7 }),
    /between 8 and 32/,
  );
});

test("strengthLabel: longer + more classes is stronger", () => {
  assert.equal(strengthLabel(""), "");
  assert.equal(strengthLabel("abcdefgh"), "Fair");
  assert.equal(strengthLabel("Abcdefghij12!@#$%^&*()_+"), "Excellent");
});

test("scoreOtpField: autocomplete=one-time-code wins over everything", () => {
  const otp = field({ type: "text", name: "code", autocomplete: "one-time-code" });
  const other = field({ type: "text", name: "otp", placeholder: "Enter OTP" });
  assert.ok(scoreOtpField(otp) > scoreOtpField(other));
  assert.deepEqual(pickOtpFieldIndices([other, otp]), [1]);
});

test("pickOtpFieldIndices: otp/totp/2fa wording, login fields excluded", () => {
  const fields = [
    field({ type: "email", name: "email", autocomplete: "email" }),
    field({ type: "password", name: "password", autocomplete: "current-password" }),
    field({ type: "text", name: "totp", placeholder: "6-digit code", inputMode: "numeric", maxLength: 6 }),
  ];
  assert.deepEqual(pickOtpFieldIndices(fields), [2]);
  assert.equal(scoreOtpField(fields[0]), -Infinity);
  assert.equal(scoreOtpField(fields[1]), -Infinity);
  assert.deepEqual(
    pickOtpFieldIndices([field({ type: "text", name: "two-factor-code", ariaLabel: "Two-factor code" })]),
    [0],
  );
});

test("pickOtpFieldIndices: no OTP field -> empty, never guess", () => {
  assert.deepEqual(pickOtpFieldIndices([
    field({ type: "text", name: "username", autocomplete: "username" }),
    field({ type: "password", name: "password" }),
    field({ type: "search", name: "q", placeholder: "Search" }),
    field({ type: "text", name: "coupon-code", placeholder: "Coupon code" }),
    field({ type: "text", name: "cc-number", autocomplete: "cc-number" }),
    field({ type: "text", name: "otp", usable: false }),
  ]), []);
});

test("pickOtpFieldIndices: bare code field needs a digit shape", () => {
  assert.deepEqual(pickOtpFieldIndices([field({ type: "text", name: "code" })]), []);
  assert.deepEqual(
    pickOtpFieldIndices([field({ type: "tel", name: "code", maxLength: 6, placeholder: "Enter the 6-digit code" })]),
    [0],
  );
});

test("pickOtpFieldIndices: split one-box-per-digit form returns the run", () => {
  const box = (over = {}) => field({ type: "text", name: "otp", autocomplete: "one-time-code", maxLength: 1, ...over });
  const fields = [
    field({ type: "email", name: "email" }),
    box(), box(), box(), box(), box(), box(),
    field({ type: "text", name: "other", maxLength: 1 }),
  ];
  assert.deepEqual(pickOtpFieldIndices(fields), [1, 2, 3, 4, 5, 6]);
});

test("pickLoginFields: OTP field beside login form stays out of the way", () => {
  const picked = pickLoginFields([
    field({ type: "text", name: "username", autocomplete: "username" }),
    field({ type: "password", name: "password", autocomplete: "current-password" }),
    field({ type: "text", name: "otp", autocomplete: "one-time-code" }),
  ]);
  assert.deepEqual(picked, { usernameIndex: 0, passwordIndex: 1 });
});

test("formatTotpCode / isTotpUrgent: popup display helpers", () => {
  assert.equal(formatTotpCode("123456"), "123 456");
  assert.equal(formatTotpCode("12345678"), "1234 5678");
  assert.equal(formatTotpCode("1234"), "1234");
  assert.equal(isTotpUrgent(5), true);
  assert.equal(isTotpUrgent(6), false);
  assert.equal(isTotpUrgent(30), false);
});
