// MoqtVoiceClient's test stand-ins, shared by moqtVoiceClient.test.ts and
// moqtVoiceHold.test.ts. Minimal fake: createUnidirectionalStream and (when
// maxDatagramSize is given) wt.datagrams are what sendOpusFrame exercises;
// the fake writers just record what they were written. No maxDatagramSize
// models a transport without a usable datagram path, so the stream-path
// tests double as the fallback-path coverage. Not a .test file, so vitest
// does not collect it.
import { vi } from "vitest";
import type { MoqtChatClient } from "../moqtClient";

export function fakeWebTransport(
	opts: { maxDatagramSize?: number; onDatagramWrite?: () => void } = {},
) {
	const writes: Uint8Array[] = [];
	const datagramWrites: Uint8Array[] = [];
	let closed = false;
	const writer = {
		write: vi.fn(async (chunk: Uint8Array) => {
			writes.push(chunk);
		}),
		close: vi.fn(async () => {
			closed = true;
		}),
	};
	const stream = { getWriter: () => writer };
	const createUnidirectionalStream = vi.fn(async () => stream);
	const datagrams =
		opts.maxDatagramSize === undefined
			? undefined
			: {
					maxDatagramSize: opts.maxDatagramSize,
					outgoingMaxAge: null as number | null,
					writable: {
						getWriter: () => ({
							write: async (chunk: Uint8Array) => {
								datagramWrites.push(chunk);
								opts.onDatagramWrite?.();
							},
						}),
					},
				};
	return {
		webTransport: {
			createUnidirectionalStream,
			datagrams,
		} as unknown as WebTransport,
		createUnidirectionalStream,
		writer,
		writes,
		datagramWrites,
		get closed() {
			return closed;
		},
	};
}

export function fakeChatClient(
	wt: ReturnType<typeof fakeWebTransport>,
): MoqtChatClient {
	return {
		localId: "user1",
		webTransport: wt.webTransport,
		publishTrack: vi.fn(async () => true),
		dataStreamEnded: vi.fn(),
		dataStreamFailed: vi.fn(),
	} as unknown as MoqtChatClient;
}
