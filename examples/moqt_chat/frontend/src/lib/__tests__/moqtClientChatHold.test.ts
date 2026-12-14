// Finding 6's chat half: on a transport switch the new session is current
// from the swap, but until its chat PUBLISH is answered the hub has no
// subscribers attached to the track -- an Object written in that window is
// relayed to nobody and lost (Round 2 run 2: s40:user1:5). A connect that
// publishes nothing (the switch path) therefore holds every outgoing uni
// stream until publishChat settles; close() releases the held sends so
// they fail as "not connected" instead of hanging.
import { afterEach, describe, expect, it, vi } from "vitest";
import { decodeTextPartMessage } from "../moqtAttachmentWire";
import { MoqtChatClient } from "../moqtClient";
import {
	concatBytes,
	decodeSubgroupHeader,
	decodeSubgroupObject,
} from "../moqtWire";
import { NOT_CONNECTED } from "../sendErrors";
import {
	FakeWebTransport,
	MSG_PUBLISH,
	requestOk,
	stubWebTransport,
} from "./fakeWebTransport";

const flush = () => vi.advanceTimersByTimeAsync(0);

async function connectWithoutPublish() {
	vi.useFakeTimers();
	const fake = new FakeWebTransport();
	// The test answers the PUBLISH itself.
	fake.autoAnswer = () => undefined;
	stubWebTransport(() => fake);
	const client = new MoqtChatClient("user1", "room1", {
		onStatusChange: () => {},
		onMessage: () => {},
	});
	const ready = client.connect("https://hub.example/", [], false);
	fake.startControl();
	fake.resolveReady();
	await ready;
	await flush();
	return { fake, client };
}

const textOf = (rec: { written: Uint8Array[] }) => {
	const wire = concatBytes(rec.written);
	const { header, len } = decodeSubgroupHeader(wire);
	const { object } = decodeSubgroupObject(
		wire,
		len,
		header.flags.properties,
		0n,
		true,
	);
	return decodeTextPartMessage(object.payload).text;
};

afterEach(() => {
	vi.unstubAllGlobals();
	vi.useRealTimers();
});

describe("MoqtChatClient: sends while the chat PUBLISH is unanswered", () => {
	it("holds them, then writes them in order once the PUBLISH is answered", async () => {
		const { fake, client } = await connectWithoutPublish();
		const one = client.sendMessage("one", []);
		const two = client.sendMessage("two", []);
		await flush();
		// uniStreams[0] is the client's control stream: nothing was sent.
		expect(fake.uniStreams).toHaveLength(1);
		const published = client.publishChat();
		await flush();
		fake.requestsOf(MSG_PUBLISH)[0].replies.push(requestOk());
		await expect(published).resolves.toBe(true);
		await one;
		await two;
		expect(fake.uniStreams.slice(1).map(textOf)).toEqual(["one", "two"]);
	});

	it("a refused PUBLISH rejects the held send: nothing rides the refused session", async () => {
		const { fake, client } = await connectWithoutPublish();
		const held = client.sendMessage("x", []);
		const published = client.publishChat();
		await flush();
		fake.requestsOf(MSG_PUBLISH)[0].replies.end(); // no REQUEST_OK
		await expect(published).resolves.toBe(false);
		// Deterministic: the UI's Retry owns it (a write released here would
		// race keep()'s close of this session and could resolve as sent).
		await expect(held).rejects.toThrow(NOT_CONNECTED);
		expect(fake.uniStreams).toHaveLength(1); // the control stream only
	});

	it("close() releases a held send as a not-connected failure, not a hang", async () => {
		const { client } = await connectWithoutPublish();
		const held = client.sendMessage("x", []);
		client.close();
		await expect(held).rejects.toThrow(NOT_CONNECTED);
	});

	it("a plain connect holds nothing (the PUBLISH was part of the connect)", async () => {
		vi.useFakeTimers();
		const fake = new FakeWebTransport();
		stubWebTransport(() => fake);
		const client = new MoqtChatClient("user1", "room1", {
			onStatusChange: () => {},
			onMessage: () => {},
		});
		const ready = client.connect("https://hub.example/", []);
		fake.startControl();
		fake.resolveReady();
		await ready;
		await client.sendMessage("now", []);
		expect(fake.uniStreams.length).toBeGreaterThan(1);
	});
});
