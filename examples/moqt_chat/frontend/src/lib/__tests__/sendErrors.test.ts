import { describe, expect, it } from "vitest";
import {
	NOT_CONNECTED,
	NotConnectedError,
	requireConnected,
	SEND_FAILURE_MESSAGE_MAX,
	SendFailedError,
	sendFailureText,
} from "../sendErrors";

describe("sendErrors", () => {
	it("requireConnected throws NotConnectedError on null and undefined", () => {
		expect(() => requireConnected(null)).toThrow(NotConnectedError);
		expect(() => requireConnected(undefined)).toThrow(NotConnectedError);
		expect(() => requireConnected(null)).toThrow(NOT_CONNECTED);
	});

	it("requireConnected returns the value unchanged", () => {
		const x = { a: 1 };
		expect(requireConnected(x)).toBe(x);
	});

	it("SendFailedError carries sent/total and the original cause", () => {
		const cause = new NotConnectedError();
		const err = new SendFailedError(12, 48, cause);
		expect(err).toBeInstanceOf(Error);
		expect(err.sent).toBe(12);
		expect(err.total).toBe(48);
		expect(err.cause).toBe(cause);
		expect(err.cause).toBeInstanceOf(NotConnectedError);
	});

	it("SendFailedError's own message describes the failure, for logs", () => {
		expect(new SendFailedError(12, 48, "x").message).toBe(
			"attachment send failed after 12 of 48 bytes",
		);
	});
});

// The one user-visible text per failed send (toast + history). Branches on
// the error's TYPE, never on message strings.
describe("sendFailureText", () => {
	it("not connected (nothing was sent)", () => {
		expect(sendFailureText(new NotConnectedError())).toBe(
			"Not sent: not connected",
		);
	});

	it("a mid-way failure names the bytes, in the total's unit", () => {
		expect(
			sendFailureText(new SendFailedError(12_300_000, 48_000_000, "x")),
		).toBe("Not sent: connection closed after 12.3 of 48.0 MB");
	});

	it("a failure before any byte still names the bytes", () => {
		expect(sendFailureText(new SendFailedError(0, 48_000_000, "x"))).toBe(
			"Not sent: connection closed after 0.00 of 48.0 MB",
		);
	});

	it("all bytes accepted but the final close failed", () => {
		expect(
			sendFailureText(new SendFailedError(48_000_000, 48_000_000, "x")),
		).toBe("Not sent: connection closed before the upload was confirmed");
	});

	it("any other error with a short message carries it", () => {
		expect(sendFailureText(new Error("transport gone"))).toBe(
			"Not sent: transport gone",
		);
	});

	it.each([
		["empty message", new Error("")],
		["very long message", new Error("x".repeat(SEND_FAILURE_MESSAGE_MAX + 1))],
		["not an Error at all", "boom"],
	])("%s falls back to the bare text", (_n, err) => {
		expect(sendFailureText(err)).toBe("Not sent");
	});

	it("a message exactly at the limit still carries it", () => {
		const msg = "y".repeat(SEND_FAILURE_MESSAGE_MAX);
		expect(sendFailureText(new Error(msg))).toBe(`Not sent: ${msg}`);
	});
});
