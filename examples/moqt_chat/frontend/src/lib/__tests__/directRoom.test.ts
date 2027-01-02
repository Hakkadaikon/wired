import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { GATHER_CAP_MS } from "../directLink";
import { createDirectRoom, LINK_BURST, LINK_EVERY_MS } from "../directRoom";
import type { SignalBody } from "../rtcSignal";
import { FakePc, SDP, settle } from "./fakePeerConnection";

const HELLO: SignalBody = { t: "hello" };
const frame = () =>
	({ close: vi.fn() }) as unknown as VideoFrame & {
		close: ReturnType<typeof vi.fn>;
	};

function setup(localId = "user1") {
	const pcs: FakePc[] = [];
	const sent: [string, SignalBody][] = [];
	const playback = {
		attach: vi.fn(),
		setAudioOpen: vi.fn(),
		level: vi.fn(() => 0),
		detach: vi.fn(),
		close: vi.fn(),
	};
	const on = { draw: vi.fn(), onPath: vi.fn() };
	const room = createDirectRoom({
		localId,
		createPc: () => {
			const pc = new FakePc();
			pcs.push(pc);
			return pc as unknown as RTCPeerConnection;
		},
		send: (peer, m) => void sent.push([peer, m]),
		playback,
		...on,
	});
	const ticks = async (ms: number, each: () => void = () => {}) => {
		for (let t = 0; t < ms; t += 20) {
			await vi.advanceTimersByTimeAsync(20);
			each();
			room.tick(performance.now());
		}
	};
	return {
		room,
		pcs,
		sent,
		playback,
		...on,
		ticks,
		paths: () => sent.filter(([, m]) => m.t === "path"),
	};
}
type Setup = ReturnType<typeof setup>;

// `peer` is a member with a connected link.
async function link(s: Setup, peer: string) {
	s.room.addPeer(peer);
	s.room.onSignal(peer, HELLO, true);
	await vi.advanceTimersByTimeAsync(GATHER_CAP_MS);
	const m = s.sent.findLast(([p, b]) => p === peer && b.t === "offer")?.[1];
	if (m?.t !== "offer") throw new Error("no offer");
	s.room.onSignal(peer, { t: "answer", gen: m.gen, sdp: SDP }, false);
	await settle();
	const pc = s.pcs[s.pcs.length - 1];
	pc.become("connected");
	return pc;
}

const reports = (camera: "direct" | "hub"): SignalBody => ({
	t: "path",
	audio: "hub",
	camera,
	screen: "hub",
});

// Plays one more audio packet per tick.
function talker(pc: FakePc) {
	let ts = 0;
	return () => {
		ts += 960;
		pc.played(ts);
	};
}

beforeEach(() => void vi.useFakeTimers());
afterEach(() => void vi.useRealTimers());

describe("directRoom links", () => {
	it("the lower id offers", async () => {
		const s = setup("user2");
		for (const p of ["user1", "user3"]) {
			s.room.addPeer(p);
			s.room.onSignal(p, HELLO, true);
		}
		await vi.advanceTimersByTimeAsync(GATHER_CAP_MS);
		expect(s.sent.map(([p, m]) => [p, m.t])).toEqual([["user3", "offer"]]);
	});

	it("nothing from somebody who is not a member does anything", async () => {
		const s = setup("user2");
		s.room.onSignal("user1", HELLO, true);
		s.room.onSignal("user1", { t: "offer", gen: 1, sdp: SDP }, false);
		s.room.onSignal("user1", reports("direct"), false);
		await vi.advanceTimersByTimeAsync(GATHER_CAP_MS);
		expect(s.pcs).toHaveLength(0);
	});

	it("a member's hellos make no more connections than the burst", async () => {
		const s = setup();
		const flood = () => {
			for (let i = 0; i < 3 * LINK_BURST; i++) {
				s.room.addPeer("user2");
				s.room.onSignal("user2", HELLO, true);
				s.room.removePeer("user2"); // leaving gives no new burst
			}
		};
		flood();
		expect(s.pcs).toHaveLength(LINK_BURST);
		await vi.advanceTimersByTimeAsync(LINK_EVERY_MS);
		flood();
		expect(s.pcs).toHaveLength(LINK_BURST + 1);
		// another member is not held up
		s.room.addPeer("user3");
		s.room.onSignal("user3", HELLO, true);
		expect(s.pcs).toHaveLength(LINK_BURST + 2);
	});

	it("a member's offers make no more connections than the burst", async () => {
		const s = setup("user2");
		s.room.addPeer("user1");
		s.room.onSignal("user1", HELLO, true);
		for (let gen = 1; gen <= 3 * LINK_BURST; gen++)
			s.room.onSignal("user1", { t: "offer", gen, sdp: SDP }, false);
		await settle();
		expect(s.pcs).toHaveLength(LINK_BURST);
		expect(s.pcs.every((pc) => pc.closed)).toBe(true);
	});

	it("an offer before the member's hello makes no connection", async () => {
		const s = setup("user2");
		s.room.addPeer("user1");
		s.room.onSignal("user1", { t: "offer", gen: 1, sdp: SDP }, false);
		await settle();
		expect(s.pcs).toHaveLength(0);
	});

	it("a rejoined peer gets a new link; a repeated hello does not", async () => {
		const s = setup();
		const pc = await link(s, "user2");
		s.room.onSignal("user2", HELLO, false);
		expect(s.pcs).toHaveLength(1);
		s.room.onSignal("user2", HELLO, true);
		await settle();
		expect(pc.closed).toBe(true);
		expect(s.pcs).toHaveLength(2);
	});

	it.each([
		["leaves", (s: Setup) => s.room.removePeer("user2")],
		["says bye", (s: Setup) => s.room.onSignal("user2", { t: "bye" }, false)],
	])(
		"a peer that %s is closed at once and plays from the hub",
		async (_, act) => {
			const s = setup();
			const pc = await link(s, "user2");
			await s.ticks(400, talker(pc));
			expect(s.room.pathOf("user2", "audio")).toBe("direct");
			act(s);
			expect(pc.closed).toBe(true);
			expect(s.playback.detach).toHaveBeenCalledWith("user2");
			expect(s.room.pathOf("user2", "audio")).toBe("hub");
			expect(s.onPath).toHaveBeenLastCalledWith("user2", "audio", "hub");
			await vi.advanceTimersByTimeAsync(600_000);
			expect(s.pcs).toHaveLength(1);
		},
	);

	it("after a bye, a hello starts over", async () => {
		const s = setup();
		await link(s, "user2");
		s.room.onSignal("user2", { t: "bye" }, false);
		s.room.onSignal("user2", HELLO, false);
		await settle();
		expect(s.pcs).toHaveLength(2);
	});

	it("close says bye to everybody and closes everything", async () => {
		const s = setup();
		await link(s, "user2");
		await link(s, "user3");
		s.sent.splice(0);
		s.room.close();
		expect(s.sent).toEqual([
			["user2", { t: "bye" }],
			["user3", { t: "bye" }],
		]);
		expect(s.pcs.every((pc) => pc.closed)).toBe(true);
		expect(s.playback.close).toHaveBeenCalled();
	});
});

describe("directRoom sending", () => {
	const mic = { id: "mic" } as unknown as MediaStreamTrack;

	it("gives every link the tracks, also one that comes later", async () => {
		const s = setup();
		const a = await link(s, "user2");
		s.room.setTrack("audio", mic);
		const b = await link(s, "user3");
		await settle();
		expect(a.transceivers[0].sender.track).toBe(mic);
		expect(b.transceivers[0].sender.track).toBe(mic);
		s.room.setTrack("audio", null);
		await settle();
		expect(a.transceivers[0].sender.track).toBeNull();
	});

	it("shares the video uplink among the connected peers", async () => {
		const s = setup();
		const a = await link(s, "user2");
		await settle();
		const caps = (pc: FakePc) =>
			pc.transceivers.map((t) => t.sender.parameters.encodings[0].maxBitrate);
		expect(caps(a)).toEqual([undefined, 1_500_000, 2_500_000]);
		const b = await link(s, "user3");
		await settle();
		expect(caps(a)).toEqual([undefined, 750_000, 1_250_000]);
		expect(caps(b)).toEqual([undefined, 750_000, 1_250_000]);
		s.room.removePeer("user3");
		await settle();
		expect(caps(a)).toEqual([undefined, 1_500_000, 2_500_000]);
	});

	it("the hub's copy goes on until every peer reports direct", async () => {
		const s = setup();
		expect(s.room.hubActive("camera")).toBe(true); // nobody there
		const a = await link(s, "user2");
		await link(s, "user3");
		s.room.onSignal("user2", reports("direct"), false);
		expect(s.room.hubActive("camera")).toBe(true);
		s.room.onSignal("user3", reports("direct"), false);
		expect(s.room.hubActive("camera")).toBe(false);
		expect(s.room.hubActive("screen")).toBe(true);
		// A peer without a link, a link that is not up, a peer back on the hub.
		s.room.addPeer("user4");
		expect(s.room.hubActive("camera")).toBe(true);
		s.room.removePeer("user4");
		expect(s.room.hubActive("camera")).toBe(false);
		a.become("disconnected");
		expect(s.room.hubActive("camera")).toBe(true);
		a.become("connected");
		expect(s.room.hubActive("camera")).toBe(false);
		s.room.onSignal("user3", reports("hub"), false);
		expect(s.room.hubActive("camera")).toBe(true);
	});

	it("a report about an earlier connection does not count for the next", async () => {
		const s = setup();
		const a = await link(s, "user2");
		s.room.onSignal("user2", reports("direct"), false);
		a.become("failed");
		await vi.advanceTimersByTimeAsync(1000 + GATHER_CAP_MS);
		const offer = s.sent.findLast(([, m]) => m.t === "offer")?.[1];
		if (offer?.t !== "offer") throw new Error("no offer");
		s.room.onSignal("user2", { ...offer, t: "answer" }, false);
		await settle();
		s.pcs[1].become("connected");
		expect(s.room.hubActive("camera")).toBe(true);
	});
});

describe("directRoom receiving", () => {
	it("voice: hands over to the direct link once it delivers, and back", async () => {
		const s = setup();
		const pc = await link(s, "user2");
		const talk = talker(pc);
		const heard: boolean[] = [];
		const hubVoice = () => heard.push(s.room.takeHubVoice("user2"));
		await s.ticks(400, () => {
			talk();
			hubVoice();
		});
		expect(s.room.pathOf("user2", "audio")).toBe("direct");
		expect(heard[0]).toBe(true);
		expect(heard[heard.length - 1]).toBe(false);
		expect(s.playback.setAudioOpen.mock.calls).toEqual([["user2", true]]);
		expect(s.paths()).toEqual([
			["user2", { t: "path", audio: "direct", camera: "hub", screen: "hub" }],
		]);
		await s.ticks(400, hubVoice); // the direct packets stopped
		expect(s.room.pathOf("user2", "audio")).toBe("hub");
		expect(s.playback.setAudioOpen).toHaveBeenLastCalledWith("user2", false);
		expect(s.paths()).toHaveLength(2);
	});

	it("video: draws the frames of a direct kind, closes the others", async () => {
		const s = setup();
		await link(s, "user2");
		await s.ticks(40);
		const first = frame();
		s.room.onDirectFrame("user2", "camera", first);
		expect(s.draw).not.toHaveBeenCalled();
		expect(first.close).toHaveBeenCalledTimes(1);
		await s.ticks(20);
		expect(s.room.pathOf("user2", "camera")).toBe("direct");
		expect(s.onPath).toHaveBeenLastCalledWith("user2", "camera", "direct");
		const second = frame();
		s.room.onDirectFrame("user2", "camera", second);
		expect(s.draw.mock.calls).toEqual([["user2", "camera", second]]);
		expect(second.close).not.toHaveBeenCalled(); // draw's job
		await s.ticks(1600);
		expect(s.room.pathOf("user2", "camera")).toBe("hub");
	});

	it("a frame of nobody's is closed", () => {
		const s = setup();
		const f = frame();
		s.room.onDirectFrame("user2", "camera", f);
		expect(f.close).toHaveBeenCalledTimes(1);
	});

	it("a lost connection is on the hub with the next tick", async () => {
		const s = setup();
		const pc = await link(s, "user2");
		await s.ticks(400, talker(pc));
		pc.become("disconnected");
		await s.ticks(20);
		expect(s.room.pathOf("user2", "audio")).toBe("hub");
	});

	it("plays the hub for a peer without a link", () => {
		const s = setup();
		expect(s.room.takeHubVoice("user2")).toBe(true);
		s.room.addPeer("user2");
		expect(s.room.takeHubVoice("user2")).toBe(true);
		expect(s.room.pathOf("user2", "camera")).toBe("hub");
	});

	it("gives a new connection's tracks to the playback, gate shut", async () => {
		const s = setup();
		const pc = await link(s, "user2");
		expect(s.playback.attach).toHaveBeenCalledWith("user2", {
			audio: pc.transceivers[0].receiver.track,
			camera: pc.transceivers[1].receiver.track,
			screen: pc.transceivers[2].receiver.track,
		});
	});
});
