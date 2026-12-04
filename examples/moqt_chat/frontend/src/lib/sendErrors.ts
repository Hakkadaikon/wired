// Send-failure types shared by MoqtChatClient and its callers. Task 5 maps
// SendFailedError's sent/total/cause to the user-visible failure text.

/** The rejection message of any send attempted without a transport. */
export const NOT_CONNECTED = "not connected";

/** A send attempted without a transport (nothing was written). Task 5
 * branches on the class, not the message text. */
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
		super("message send failed", { cause });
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
