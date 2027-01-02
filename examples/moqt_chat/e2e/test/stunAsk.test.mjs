import assert from "node:assert/strict";
import { test } from "node:test";
import { bindingRequest, mappedAddress } from "../lib/stunAsk.mjs";

test("a binding request is a bare header with the cookie (RFC 8489 5)", () => {
	const b = bindingRequest();
	assert.equal(b.length, 20);
	assert.equal(b.subarray(0, 8).toString("hex"), "000100002112a442");
});

test("the mapped address of RFC 5769 2.2's IPv4 response", () => {
	// Its XOR-MAPPED-ADDRESS, put first: 192.0.2.1 port 32853.
	const b = Buffer.from(
		`0101000c2112a442b7e7a701bc34d686fa87dfae${"002000080001a147e112a643"}`,
		"hex",
	);
	assert.equal(mappedAddress(b), "192.0.2.1:32853");
});

test("no address in a request or a cut answer", () => {
	assert.equal(mappedAddress(bindingRequest()), null);
	assert.equal(mappedAddress(Buffer.alloc(31)), null);
});
