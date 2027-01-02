// MoqtChatClient's side of the make-before-break transport switch
// (transportSwitch.ts): a connect that publishes nothing, the live
// subscriptions to replay, and the transport the session runs on. Also the
// dynamic Groups of draft-ietf-moq-transport-23 9.19.19 / 10.6 over the same
// fake session.
import { afterEach, describe, expect, it, vi } from "vitest";
import { MoqtChatClient } from "../moqtClient";
import {
	bytesToHex,
	bytesToUtf8,
	concatBytes,
	decodePublish,
	encodeControlFrame,
	encodeRequestError,
	encodeSubscribeOk,
	hexToBytes,
	utf8ToBytes,
} from "../moqtWire";
import {
	FakeWebTransport,
	MSG_PUBLISH,
	MSG_SUBSCRIBE,
	OWN_ALIAS,
	requestOk,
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

const subscribeOk = (dynamicGroups?: bigint) =>
	encodeControlFrame(
		0x4n,
		encodeSubscribeOk({
			trackAlias: OWN_ALIAS,
			parameters: [],
			trackProperties:
				dynamicGroups === undefined
					? []
					: [{ type: 0x30n, num: dynamicGroups }],
		}),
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

describe("a publisher with dynamic Groups", () => {
	// REQUEST_UPDATE (0x02), Length (vi64, 9), the hub's odd Request ID 1, then either
	// NEW_GROUP_REQUEST (0x32) = 6 or SUBSCRIBER_PRIORITY (0x20) = 5.
	const NEW_GROUP_6 = hexToBytes("020401013206");
	const PRIORITY_5 = hexToBytes("020401012005");
	const REQUEST_OK = "070100";

	async function published(onNewGroupRequest?: (group: bigint) => void) {
		const { fake, client } = await connect(false);
		await client.publishTrack(utf8ToBytes("user1/x"), 7n, onNewGroupRequest);
		return { fake, req: fake.requestsOf(MSG_PUBLISH)[0] };
	}
	const answers = (req: { written: Uint8Array[] }) =>
		bytesToHex(concatBytes(req.written.slice(1)));

	it("advertises DYNAMIC_GROUPS 1 only for a track that serves the request", async () => {
		const props = async (cb?: () => void) =>
			decodePublish((await published(cb)).req.request.body).trackProperties;
		expect(await props(() => {})).toMatchObject([{ type: 0x30n, num: 1n }]);
		expect(await props()).toEqual([]);
	});

	it("tells the hub how long it may keep the Objects (MAX_CACHE_DURATION)", async () => {
		const props = async (cb?: () => void) => {
			const { fake, client } = await connect(false);
			await client.publishTrack(utf8ToBytes("user1/x"), 7n, cb, 10_000n);
			const [{ request }] = fake.requestsOf(MSG_PUBLISH);
			return decodePublish(request.body).trackProperties;
		};
		expect(await props()).toMatchObject([{ type: 0x04n, num: 10_000n }]);
		expect(await props(() => {})).toMatchObject([
			{ type: 0x04n, num: 10_000n },
			{ type: 0x30n, num: 1n },
		]);
	});

	it("hands NEW_GROUP_REQUEST on and answers each update once", async () => {
		const asked = vi.fn();
		const { req } = await published(asked);
		req.replies.push(NEW_GROUP_6);
		await flush();
		expect(asked.mock.calls).toEqual([[6n]]);
		expect(answers(req)).toBe(REQUEST_OK);
		req.replies.push(PRIORITY_5);
		await flush();
		expect(asked).toHaveBeenCalledTimes(1);
		expect(answers(req)).toBe(REQUEST_OK + REQUEST_OK);
	});

	it("anything else on the PUBLISH stream gets no answer; a malformed update closes the session", async () => {
		const { fake, req } = await published(() => {});
		req.replies.push(requestOk());
		await flush();
		expect(answers(req)).toBe("");
		req.replies.push(hexToBytes("02050101320600"));
		await flush();
		expect(fake.closeCalls).toBe(1);
	});
});

describe("requestNewGroup", () => {
	async function subscribed(dynamicGroups?: bigint) {
		const { fake, client } = await connect(false);
		const done = client.subscribeTrack(utf8ToBytes("user2/camera"), "x");
		await flush();
		const req = fake.requestsOf(MSG_SUBSCRIBE)[0];
		req.replies.push(subscribeOk(dynamicGroups));
		await done;
		return { client, req };
	}
	const updates = (req: { written: Uint8Array[] }) =>
		req.written.slice(1).map(bytesToHex);

	it("sends a REQUEST_UPDATE with a fresh Request ID on the SUBSCRIBE's stream", async () => {
		const { client, req } = await subscribed(1n);
		await client.requestNewGroup("x", 6n);
		expect(updates(req)).toEqual(["020402013206"]);
	});

	it("keeps one update outstanding: the next goes out after the answer, OK or error", async () => {
		const { client, req } = await subscribed(1n);
		await client.requestNewGroup("x", 6n);
		await client.requestNewGroup("x", 0n);
		expect(updates(req)).toHaveLength(1);
		req.replies.push(requestOk());
		await flush();
		await client.requestNewGroup("x", 0n);
		expect(updates(req)[1]).toBe("020404013200");
		req.replies.push(
			encodeControlFrame(
				0x5n,
				encodeRequestError({
					errorCode: 0n,
					retryInterval: 0n,
					errorReason: new Uint8Array(0),
				}),
			),
		);
		await flush();
		await client.requestNewGroup("x", 0n);
		expect(updates(req)).toHaveLength(3);
	});

	it("sends nothing for a track without DYNAMIC_GROUPS 1 (9.19.19 MUST NOT) or an unknown label", async () => {
		for (const dynamicGroups of [undefined, 0n]) {
			const { client, req } = await subscribed(dynamicGroups);
			await client.requestNewGroup("x", 6n);
			await client.requestNewGroup("nobody", 6n);
			expect(updates(req)).toEqual([]);
		}
	});
});
