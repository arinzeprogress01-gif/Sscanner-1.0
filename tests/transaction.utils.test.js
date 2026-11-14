import test from "node:test";
import assert from "node:assert/strict";

import {
    isValidTransactionHash,
    isValidAmount,
    normalizeAddress
} from "../src/utils/transaction.utils.js";

test("accepts a 32-byte hexadecimal transaction hash", () => {
    assert.equal(isValidTransactionHash(`0x${"a".repeat(64)}`), true);
});

test("rejects malformed transaction hashes", () => {
    assert.equal(isValidTransactionHash("0x1234"), false);
    assert.equal(isValidTransactionHash(`0x${"g".repeat(64)}`), false);
    assert.equal(isValidTransactionHash(null), false);
});

test("accepts positive decimal amounts as strings", () => {
    assert.equal(isValidAmount("0.0001"), true);
    assert.equal(isValidAmount("100"), true);
});

test("rejects zero, negative, malformed and numeric amounts", () => {
    assert.equal(isValidAmount("0"), false);
    assert.equal(isValidAmount("0.000"), false);
    assert.equal(isValidAmount("-1"), false);
    assert.equal(isValidAmount("01"), false);
    assert.equal(isValidAmount("1."), false);
    assert.equal(isValidAmount(1), false);
});

test("normalizes wallet addresses for case-insensitive comparison", () => {
    assert.equal(normalizeAddress("0xAbC"), "0xabc");
    assert.equal(normalizeAddress(null), null);
});
