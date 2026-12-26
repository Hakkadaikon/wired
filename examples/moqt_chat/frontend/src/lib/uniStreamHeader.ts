// What an incoming uni stream is (draft-ietf-moq-transport-23 6.4.1, 11.3,
// 11.4): its type and header, in however many reads they arrive.

import {
	classifyStreamType,
	concatBytes,
	decodeFetchHeader,
	decodeSubgroupHeader,
	decodeVarint,
	MoqtTruncatedError,
} from "./moqtWire";

function decodeUniStreamHeader(bytes: Uint8Array) {
	switch (classifyStreamType(decodeVarint(bytes).value)) {
		case "control":
			// SETUP's Type is the stream type: the message starts at byte 0.
			return { kind: "control" as const, len: 0 };
		case "fetch":
			return { kind: "fetch" as const, ...decodeFetchHeader(bytes) };
		default: // throws on any type but a SUBGROUP_HEADER's
			return { kind: "subgroup" as const, ...decodeSubgroupHeader(bytes) };
	}
}

/** Reads until the stream's header is whole: the header, and every byte read
 * so far (the content starts at `len`). Undefined when the stream ends first,
 * or is none this client reads (then cancelled). At most 36 bytes are held
 * while waiting: no header is longer than four 9-byte varints and a byte. */
export async function readUniStreamHeader(
	reader: ReadableStreamDefaultReader<Uint8Array>,
) {
	let bytes: Uint8Array = new Uint8Array(0);
	for (;;) {
		const { value, done } = await reader.read();
		if (done) return undefined;
		// A header whole in the first chunk copies nothing.
		bytes = bytes.length > 0 ? concatBytes([bytes, value]) : value;
		try {
			return { ...decodeUniStreamHeader(bytes), bytes };
		} catch (err) {
			if (err instanceof MoqtTruncatedError) continue;
			reader.cancel().catch(() => {});
			return undefined;
		}
	}
}
