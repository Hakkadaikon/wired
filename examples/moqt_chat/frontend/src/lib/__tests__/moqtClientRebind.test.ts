// MoqtChatClient's side of the make-before-break transport switch
// (transportSwitch.ts): a connect that publishes nothing, the live
// subscriptions to replay, and the transport the session runs on.
import { afterEach, describe, expect, it, vi } from "vitest";
import { MoqtChatClient } from "../moqtClient";
import {
	bytesToUtf8,
	encodeControlFrame,
	encodeSubscribeOk,
	utf8ToBytes,
} from "../moqtWire";
import {
	FakeWebTransport,
	MSG_PUBLISH,
	MSG_SUBSCRIBE,
	stubWebTransport,
} from "./fakeWebTransport";

const flush = () => vi.advanceTimersByTimeAsync(0);

async function connect(publish?: boolean) {
	vi.useFakeTimers();
	const fake = new FakeWebTransport();
	stubWebTransport(() => fake);
	const client = new MoqtChatClient("user1", "room1", {
		onStatusChange: () => {},
		onMessage: () => {},
	});
	const ready = client.connect("https://hub.example/", [], publish);
	fake.startControl();
	fake.resolveReady();
	await ready;
	await flush();
	return { fake, client };
}

const subscribeOk = () =>
	encodeControlFrame(
		0x4n,
		encodeSubscribeOk({ trackAlias: 9n, parameters: [], trackProperties: [] }),
	);

afterEach(() => {
	vi.unstubAllGlobals();
	vi.useRealTimers();
});

describe("MoqtChatClient for a transport switch", () => {
	it("connect without publish sends no PUBLISH; publishChat sends it", async () => {
		const { fake, client } = await connect(false);
		expect(fake.requestsOf(MSG_PUBLISH)).toHaveLength(0);
		void client.publishChat();
		await flush();
		expect(fake.requestsOf(MSG_PUBLISH)).toHaveLength(1);
	});

	it("a plain connect still publishes the chat track", async () => {
		const { fake } = await connect();
		expect(fake.requestsOf(MSG_PUBLISH)).toHaveLength(1);
	});

	it("subscriptions lists the established labels with their track names", async () => {
		const { fake, client } = await connect();
		const done = client.subscribeTrack(utf8ToBytes("user2/audio"), "a2");
		void client.subscribeTrack(utf8ToBytes("user3/audio"), "a3"); // no answer yet
		await flush();
		fake.requestsOf(MSG_SUBSCRIBE)[0].replies.push(subscribeOk());
		await done;
		expect(client.subscriptions.map(([l, n]) => [l, bytesToUtf8(n)])).toEqual([
			["a2", "user2/audio"],
		]);
		client.unsubscribe("a2");
		expect(client.subscriptions).toEqual([]);
	});

	it("transportKind names the transport that won", async () => {
		const { client } = await connect();
		expect(client.transportKind).toBe("webtransport");
	});
});
