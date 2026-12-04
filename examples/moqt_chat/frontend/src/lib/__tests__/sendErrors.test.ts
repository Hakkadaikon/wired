import { describe, expect, it } from "vitest";
import {
	NOT_CONNECTED,
	NotConnectedError,
	requireConnected,
	SendFailedError,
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
});
