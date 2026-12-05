// Send-failure types shared by MoqtChatClient and its callers, and the
// mapping from a caught error to the one user-visible failure text.

import { formatBytesOf } from "./sendProgress";

/** The rejection message of any send attempted without a transport. */
export const NOT_CONNECTED = "not connected";

/** A send attempted without a transport (nothing was written).
 * sendFailureText branches on the class, not the message text. */
export class NotConnectedError extends Error {
	constructor() {
		super(NOT_CONNECTED);
		this.name = "NotConnectedError";
	}
}

/** An attachment send that failed mid-way: `sent` / `total` are the data
 * bytes written before the failure and the whole message's attachment bytes;
 * `cause` is the original error. */
export class SendFailedError extends Error {
	readonly sent: number;
	readonly total: number;
	constructor(sent: number, total: number, cause: unknown) {
		super(`attachment send failed after ${sent} of ${total} bytes`, { cause });
		this.name = "SendFailedError";
		this.sent = sent;
		this.total = total;
	}
}

/** The value, or the NotConnectedError every sender shares. */
export function requireConnected<T>(x: T | null | undefined): T {
	if (x == null) throw new NotConnectedError();
	return x;
}

/** An unknown error's message longer than this (a stack-like blob, a JSON
 * dump) is dropped from the failure text rather than flooding the toast. */
export const SEND_FAILURE_MESSAGE_MAX = 80;

function shortMessage(err: unknown): string {
	const msg = err instanceof Error ? err.message : "";
	return msg.length > 0 && msg.length <= SEND_FAILURE_MESSAGE_MAX
		? `: ${msg}`
		: "";
}

/** The one user-visible text for a failed send (toast + history), branching
 * on the error's type, never on message strings. */
export function sendFailureText(err: unknown): string {
	if (err instanceof NotConnectedError) return "Not sent: not connected";
	if (err instanceof SendFailedError)
		return err.sent === err.total
			? "Not sent: connection closed before the upload was confirmed"
			: `Not sent: connection closed after ${formatBytesOf(err.sent, err.total)}`;
	return `Not sent${shortMessage(err)}`;
}
