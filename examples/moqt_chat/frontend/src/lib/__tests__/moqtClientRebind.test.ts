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

describe("a hub with room for two tracks", () => {
	async function crowded(spares: number) {
		const { fake, client } = await connect(false);
		let room = 2;
		fake.autoAnswer = () => {
			if (room === 0) return refusal();
			room--;
			return requestOk();
		};
		const names = () =>
			fake
				.requestsOf(MSG_PUBLISH)
				.map((r) => bytesToUtf8(decodePublish(r.request.body).trackName));
		const onGiveWay = vi.fn(async () => {});
		const taken: Promise<boolean>[] = [];
		for (let i = 0; i < spares; i++)
			taken.push(
				client.publishSpareTrack(utf8ToBytes(`s${i}`), 8n, 1n, onGiveWay),
			);
		await flush();
		/** The hub sees the resets and ends its side. */
		const letGo = async () => {
			for (const r of fake.requestsOf(MSG_PUBLISH))
				if (r.aborted) {
					room++;
					r.replies.end();
				}
			await flush();
		};
		const publish = (name: string) =>
			client.publishTrack(utf8ToBytes(name), 7n);
		return { fake, client, names, onGiveWay, taken, letGo, publish };
	}
	const refusal = () =>
		encodeControlFrame(
			0x5n,
			encodeRequestError({
				errorCode: 0n,
				retryInterval: 0n,
				errorReason: new Uint8Array(0),
			}),
		);

	it("the spare ones give way to another, once the hub let go of them", async () => {
		const t = await crowded(2);
		expect(await Promise.all(t.taken)).toEqual([true, true]);
		const camera = t.publish("camera");
		await flush();
		expect(t.onGiveWay).toHaveBeenCalledOnce();
		expect(t.names()).toEqual(["s0", "s1", "camera"]); // not yet again
		await t.letGo();
		expect(t.names()).toEqual(["s0", "s1", "camera", "camera"]);
		expect(await camera).toBe(true);
	});

	it("they still stand while their last word goes out", async () => {
		const t = await crowded(2);
		let said = () => {};
		t.onGiveWay.mockReturnValue(new Promise((r) => (said = () => r())));
		void t.publish("camera");
		await flush();
		const aborted = () => t.fake.requestsOf(MSG_PUBLISH).map((r) => r.aborted);
		expect(aborted()).toEqual([false, false, false]);
		said();
		await flush();
		expect(aborted()).toEqual([true, true, false]);
	});

	it("two refused at once: the spare ones end once, each is tried again", async () => {
		const t = await crowded(2);
		const both = Promise.all([t.publish("camera"), t.publish("screen")]);
		await flush();
		await t.letGo();
		expect(await both).toEqual([true, true]);
		expect(t.onGiveWay).toHaveBeenCalledOnce();
		expect(t.names().slice(4)).toEqual(["camera", "screen"]);
	});

	it("still refused after that: no third try, and none for a later one", async () => {
		const t = await crowded(2);
		t.fake.autoAnswer = () => refusal();
		const camera = t.publish("camera");
		await flush();
		await t.letGo();
		expect(await camera).toBe(false);
		expect(await t.publish("screen")).toBe(false);
		expect(t.names()).toEqual(["s0", "s1", "camera", "camera", "screen"]);
	});

	it("a refusal that comes in when they are gone still counts", async () => {
		const t = await crowded(2);
		const answer = t.fake.autoAnswer;
		t.fake.autoAnswer = () => undefined;
		const late = t.publish("screen");
		await flush();
		t.fake.autoAnswer = answer;
		const camera = t.publish("camera");
		await flush();
		await t.letGo();
		expect(await camera).toBe(true);
		t.fake.requestsOf(MSG_PUBLISH)[2].replies.push(refusal());
		expect(await late).toBe(true);
		expect(t.onGiveWay).toHaveBeenCalledOnce();
	});

	it("those of an earlier session do not count", async () => {
		const t = await crowded(2);
		const fake = new FakeWebTransport();
		stubWebTransport(() => fake);
		const ready = t.client.connect("https://hub.example/", [], false);
		fake.startControl();
		fake.resolveReady();
		await ready;
		fake.autoAnswer = () => refusal();
		expect(await t.publish("camera")).toBe(false);
		expect(t.onGiveWay).not.toHaveBeenCalled();
	});

	it("without spare ones a refusal is final", async () => {
		const t = await crowded(0);
		t.fake.autoAnswer = () => refusal();
		expect(await t.publish("camera")).toBe(false);
		expect(t.names()).toEqual(["camera"]);
	});

	it("a PUBLISH that ends unanswered leaves them alone", async () => {
		const t = await crowded(1);
		t.fake.autoAnswer = () => undefined;
		const camera = t.publish("camera");
		await flush();
		t.fake.requestsOf(MSG_PUBLISH)[1].replies.end();
		expect(await camera).toBe(false);
		expect(t.onGiveWay).not.toHaveBeenCalled();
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
