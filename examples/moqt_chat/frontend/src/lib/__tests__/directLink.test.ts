import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
	CONNECT_TIMEOUT_MS,
	createDirectLink,
	type DirectLinkDeps,
	directCodecs,
	GATHER_CAP_MS,
	RETRY_LOST_MS,
	RETRY_MAX_MS,
	RETRY_MS,
} from "../directLink";
import type { SignalBody } from "../rtcSignal";
import { FakePc, SDP, settle } from "./fakePeerConnection";

const track = (id: string) => ({ id }) as unknown as MediaStreamTrack;

function setup(offerer: boolean, more: Partial<DirectLinkDeps> = {}) {
	const pcs: FakePc[] = [];
	const sent: SignalBody[] = [];
	const on = { onOpen: vi.fn(), onState: vi.fn() };
	const link = createDirectLink({
		offerer,
		createPc: () => {
			const pc = new FakePc();
			pcs.push(pc);
			return pc as unknown as RTCPeerConnection;
		},
		send: (m: SignalBody) => void sent.push(m),
		...on,
		...more,
	});
	return {
		link,
		pcs,
		sent,
		on,
		get pc() {
			return pcs[pcs.length - 1];
		},
		get gen() {
			const m = sent.findLast((s) => s.t === "offer");
			return m?.t === "offer" ? m.gen : -1;
		},
	};
}

async function offering() {
	const s = setup(true);
	s.link.start();
	await settle();
	s.pc.gathered();
	await settle();
	return s;
}

async function connected() {
	const s = await offering();
	s.link.onSignal({ t: "answer", gen: s.gen, sdp: SDP });
	await settle();
	s.pc.become("connected");
	return s;
}

beforeEach(() => void vi.useFakeTimers());
afterEach(() => void vi.useRealTimers());

describe("directLink, the offering end", () => {
	it("offers audio, camera and screen, both ways, from the start", async () => {
		const s = await offering();
		expect(s.pc.transceivers.map((t) => t.kind)).toEqual([
			"audio",
			"video",
			"video",
		]);
		expect(s.sent).toEqual([{ t: "offer", gen: expect.any(Number), sdp: SDP }]);
	});

	it("waits for gathering, at most GATHER_CAP_MS", async () => {
		const s = setup(true);
		s.link.start();
		await vi.advanceTimersByTimeAsync(GATHER_CAP_MS - 1);
		expect(s.sent).toHaveLength(0);
		await vi.advanceTimersByTimeAsync(1);
		expect(s.sent).toHaveLength(1);
	});

	it("leaves out feedback lines for codecs the m-line does not have", async () => {
		const s = setup(true);
		s.link.start();
		const lines = (...video: string[]) =>
			["v=0", "m=audio 9 X 109", "a=rtcp-fb:109 nack", "m=video 9 X 120 124"]
				.concat(video)
				.concat(["m=video 9 X 120", "a=rtcp-fb:* ccm fir", ""])
				.join("\r\n");
		const kept = ["a=rtcp-fb:120 nack pli", "a=rtpmap:120 VP8/90000"];
		s.pc.localSdp = lines(...kept, "a=rtcp-fb:121 nack", "a=rtcp-fb:12 nack");
		await vi.advanceTimersByTimeAsync(GATHER_CAP_MS);
		expect(s.sent).toEqual([expect.objectContaining({ sdp: lines(...kept) })]);
	});

	it("applies the answer and reports the connection", async () => {
		const s = await connected();
		expect(s.pc.remote).toEqual([{ type: "answer", sdp: SDP }]);
		expect(s.on.onState.mock.calls).toEqual([[true]]);
	});

	it.each([
		["of an older attempt", -1, SDP],
		["of an attempt never made", 1, SDP],
		["with other m-lines", 0, `${SDP}m=application 9 X 1\r\n`],
		["without m-lines", 0, "v=0\r\n"],
	])("ignores an answer %s", async (_, off, sdp) => {
		const s = await offering();
		s.link.onSignal({ t: "answer", gen: s.gen + off, sdp });
		await settle();
		expect(s.pc.remote).toEqual([]);
	});

	it("ignores a second answer and any offer", async () => {
		const s = await connected();
		s.link.onSignal({ t: "answer", gen: s.gen, sdp: SDP });
		s.link.onSignal({ t: "offer", gen: s.gen + 9, sdp: SDP });
		await settle();
		expect(s.pc.remote).toHaveLength(1);
		expect(s.pcs).toHaveLength(1);
	});

	it("gives up after CONNECT_TIMEOUT_MS and offers anew later, ever later", async () => {
		const s = await offering();
		const first = s.gen;
		await vi.advanceTimersByTimeAsync(CONNECT_TIMEOUT_MS - 1);
		expect(s.pc.closed).toBe(false);
		await vi.advanceTimersByTimeAsync(1);
		expect(s.pc.closed).toBe(true);
		await vi.advanceTimersByTimeAsync(RETRY_MS - 1);
		expect(s.pcs).toHaveLength(1);
		await vi.advanceTimersByTimeAsync(1);
		expect(s.pcs).toHaveLength(2);
		await vi.advanceTimersByTimeAsync(GATHER_CAP_MS);
		expect(s.gen).toBeGreaterThan(first);
		expect(s.on.onState).not.toHaveBeenCalled();
		await vi.advanceTimersByTimeAsync(CONNECT_TIMEOUT_MS + RETRY_MS);
		expect(s.pcs).toHaveLength(2);
		await vi.advanceTimersByTimeAsync(RETRY_MS);
		expect(s.pcs).toHaveLength(3);
		await vi.advanceTimersByTimeAsync(
			10 * (RETRY_MAX_MS + CONNECT_TIMEOUT_MS + GATHER_CAP_MS),
		);
		expect(s.pcs.length).toBeGreaterThan(10);
		expect(s.pcs.slice(0, -1).every((pc) => pc.closed)).toBe(true);
	});

	it("an answer the browser refuses counts as a failed attempt", async () => {
		const s = await offering();
		s.pc.refuses = true;
		s.link.onSignal({ t: "answer", gen: s.gen, sdp: SDP });
		await settle();
		expect(s.pc.closed).toBe(true);
		await vi.advanceTimersByTimeAsync(RETRY_MS);
		expect(s.pcs).toHaveLength(2);
	});

	it("a peer connection that cannot be made does not throw", async () => {
		const s = setup(true, {
			createPc: () => {
				throw new Error("disabled");
			},
		});
		expect(() => s.link.start()).not.toThrow();
		await settle();
		expect(s.sent).toEqual([]);
	});

	it("reports disconnected at once, and lets the link heal itself", async () => {
		const s = await connected();
		s.pc.become("disconnected");
		expect(s.on.onState).toHaveBeenLastCalledWith(false);
		await vi.advanceTimersByTimeAsync(CONNECT_TIMEOUT_MS - 1);
		s.pc.become("connected");
		expect(s.on.onState).toHaveBeenLastCalledWith(true);
		await vi.advanceTimersByTimeAsync(CONNECT_TIMEOUT_MS * 2);
		expect(s.pcs).toHaveLength(1);
		expect(s.pc.closed).toBe(false);
	});

	it.each(["failed", "disconnected"])(
		"replaces a link that stays %s, soon",
		async (state) => {
			const s = await connected();
			s.pc.become(state);
			await vi.advanceTimersByTimeAsync(CONNECT_TIMEOUT_MS + RETRY_LOST_MS);
			expect(s.pcs).toHaveLength(2);
			expect(s.pcs[0].closed).toBe(true);
			expect(s.on.onState.mock.calls).toEqual([[true], [false]]);
			expect(s.on.onOpen).toHaveBeenCalledTimes(2);
		},
	);

	it("close ends everything", async () => {
		const s = await connected();
		s.link.close();
		expect(s.pc.closed).toBe(true);
		await vi.advanceTimersByTimeAsync(RETRY_MAX_MS * 2);
		expect(s.pcs).toHaveLength(1);
		s.link.start();
		expect(s.pcs).toHaveLength(1);
	});

	it("close while gathering sends nothing", async () => {
		const s = setup(true);
		s.link.start();
		await settle();
		s.link.close();
		await vi.advanceTimersByTimeAsync(RETRY_MAX_MS * 2);
		expect(s.sent).toEqual([]);
	});
});

describe("directLink, the answering end", () => {
	it("never offers", async () => {
		const s = setup(false);
		s.link.start();
		await vi.advanceTimersByTimeAsync(RETRY_MAX_MS);
		expect(s.pcs).toHaveLength(0);
	});

	it("answers under the offer's gen, sending on every m-line", async () => {
		const s = setup(false);
		s.link.onSignal({ t: "offer", gen: 5, sdp: SDP });
		await settle();
		s.pc.gathered();
		await settle();
		expect(s.pc.remote).toEqual([{ type: "offer", sdp: SDP }]);
		expect(s.pc.transceivers.map((t) => t.direction)).toEqual(
			Array(3).fill("sendrecv"),
		);
		expect(s.sent).toEqual([{ t: "answer", gen: 5, sdp: SDP }]);
	});

	it("a newer offer replaces the link; an older or equal one does not", async () => {
		const s = setup(false);
		for (const gen of [5, 5, 4]) {
			s.link.onSignal({ t: "offer", gen, sdp: SDP });
			await settle();
		}
		expect(s.pcs).toHaveLength(1);
		s.link.onSignal({ t: "offer", gen: 6, sdp: SDP });
		await settle();
		expect(s.pcs.map((pc) => pc.closed)).toEqual([true, false]);
		await vi.advanceTimersByTimeAsync(GATHER_CAP_MS);
		expect(s.sent).toEqual([{ t: "answer", gen: 6, sdp: SDP }]);
	});

	it("an offer with other m-lines makes no peer connection", async () => {
		const s = setup(false);
		const sdp = `${SDP}m=video 9 X 1\r\n`;
		s.link.onSignal({ t: "offer", gen: 5, sdp });
		await settle();
		expect(s.pcs).toHaveLength(0);
	});

	it("an offer with a flood of candidates makes no peer connection", async () => {
		const s = setup(false);
		const sdp =
			SDP + "a=candidate:1 1 udp 1 192.0.2.1 9 typ host\r\n".repeat(99);
		s.link.onSignal({ t: "offer", gen: 5, sdp });
		await settle();
		expect(s.pcs).toHaveLength(0);
	});

	it("closes an attempt that does not connect, and takes the next offer", async () => {
		const s = setup(false);
		s.link.onSignal({ t: "offer", gen: 5, sdp: SDP });
		await vi.advanceTimersByTimeAsync(GATHER_CAP_MS + CONNECT_TIMEOUT_MS);
		expect(s.pc.closed).toBe(true);
		await vi.advanceTimersByTimeAsync(RETRY_MAX_MS);
		expect(s.pcs).toHaveLength(1);
		s.link.onSignal({ t: "offer", gen: 6, sdp: SDP });
		await settle();
		expect(s.pcs).toHaveLength(2);
	});
});

describe("directLink media", () => {
	it("hands out the remote tracks with each new peer connection", async () => {
		const s = await offering();
		expect(s.on.onOpen).toHaveBeenCalledTimes(1);
		const [tracks] = s.on.onOpen.mock.calls[0];
		expect(tracks).toEqual({
			audio: s.pc.transceivers[0].receiver.track,
			camera: s.pc.transceivers[1].receiver.track,
			screen: s.pc.transceivers[2].receiver.track,
		});
	});

	it("replaces tracks and never renegotiates", async () => {
		const s = await connected();
		const mic = track("mic");
		s.link.setTrack("audio", mic);
		s.link.setTrack("screen", track("screen"));
		s.link.setTrack("audio", null);
		await settle();
		const [audio, , screen] = s.pc.transceivers;
		expect(audio.sender.replaceTrack.mock.calls).toEqual([[mic], [null]]);
		expect(screen.sender.track).toEqual({ id: "screen" });
		expect(s.sent).toHaveLength(1);
		expect(s.pcs).toHaveLength(1);
	});

	it("a track set before, or during an outage, goes out on the next link", async () => {
		const s = setup(false);
		s.link.setTrack("camera", track("cam"));
		s.link.onSignal({ t: "offer", gen: 5, sdp: SDP });
		await settle();
		expect(s.pc.transceivers[1].sender.track).toEqual({ id: "cam" });
		expect(s.pc.transceivers[2].sender.track).toBeNull();
	});

	it("caps the bitrate, now and on the next link", async () => {
		const s = await connected();
		s.link.setMaxBitrate("camera", 500_000);
		await settle();
		const cap = () =>
			s.pc.transceivers[1].sender.parameters.encodings[0].maxBitrate;
		expect(cap()).toBe(500_000);
		s.pc.become("failed");
		await vi.advanceTimersByTimeAsync(RETRY_LOST_MS + GATHER_CAP_MS);
		s.link.onSignal({ t: "answer", gen: s.gen, sdp: SDP });
		await settle();
		s.pc.become("connected");
		await settle();
		expect(s.pcs).toHaveLength(2);
		expect(cap()).toBe(500_000);
	});

	it("switches a sender without a track off, for Firefox", async () => {
		const s = await connected();
		const active = () =>
			s.pc.transceivers.map((t) => t.sender.parameters.encodings[0].active);
		await settle();
		expect(active()).toEqual([false, false, false]);
		s.link.setTrack("camera", track("cam"));
		await settle();
		expect(active()).toEqual([false, true, false]);
		s.link.setTrack("camera", null);
		await settle();
		expect(active()).toEqual([false, false, false]);
	});

	it("what is asked for while a sender is being set follows, the newest last", async () => {
		const s = await connected();
		const camera = { id: "cam" } as unknown as MediaStreamTrack;
		s.link.setMaxBitrate("camera", 1);
		s.link.setMaxBitrate("camera", 500_000);
		s.link.setTrack("camera", null);
		s.link.setTrack("camera", camera);
		s.link.setMaxBitrate("screen", 700_000);
		await settle();
		const [, cam, scr] = s.pc.transceivers.map((t) => t.sender.parameters);
		expect(cam.encodings[0]).toEqual({ active: true, maxBitrate: 500_000 });
		expect(scr.encodings[0]).toEqual({ active: false, maxBitrate: 700_000 });
		s.link.setTrack("camera", null);
		await settle();
		const after = s.pc.transceivers[1].sender.parameters;
		expect(after.encodings[0].active).toBe(false);
	});

	it("a change the browser refuses does not stop the next one", async () => {
		const s = await connected();
		await settle();
		const { sender } = s.pc.transceivers[1];
		vi.spyOn(sender, "setParameters").mockRejectedValueOnce(new Error("no"));
		s.link.setMaxBitrate("camera", 1);
		await settle();
		s.link.setMaxBitrate("camera", 500_000);
		await settle();
		expect(sender.parameters.encodings[0].maxBitrate).toBe(500_000);
	});

	it("short of bandwidth the camera keeps its frame rate, the screen gives way", async () => {
		const s = await connected();
		await settle();
		expect(
			s.pc.transceivers.map((t) => t.sender.parameters.degradationPreference),
		).toEqual([undefined, "maintain-framerate", undefined]);
	});

	it("prefers the given codecs, per m-line kind", async () => {
		const codecs = vi.fn((kind: string) => [{ mimeType: `${kind}/x` }]);
		const s = setup(true, { codecs: codecs as never });
		s.link.start();
		await settle();
		expect(
			s.pc.transceivers.map((t) => t.setCodecPreferences.mock.calls),
		).toEqual([
			[[[{ mimeType: "audio/x" }]]],
			[[[{ mimeType: "video/x" }]]],
			[[[{ mimeType: "video/x" }]]],
		]);
	});

	it("counts the audio packets played, by their timestamps", async () => {
		const s = await connected();
		expect(s.link.audioPackets(1000)).toBe(0);
		s.pc.played(48_000);
		expect(s.link.audioPackets(1020)).toBe(1);
		expect(s.link.audioPackets(1040)).toBe(0);
		s.pc.played(48_000 + 2 * 960); // one look missed
		expect(s.link.audioPackets(1080)).toBe(2);
		// After a pause the timestamp jumps: no more than the time allows.
		s.pc.played(48_000 + 500 * 960);
		expect(s.link.audioPackets(1100)).toBe(2);
		// It wraps at 2^32.
		s.pc.played(2 ** 32 - 960);
		s.link.audioPackets(1120);
		s.pc.played(0);
		expect(s.link.audioPackets(1140)).toBe(1);
	});

	it("reads the counts of the connection that is up, by m-line", async () => {
		const s = await connected();
		const stats = [
			{ type: "inbound-rtp", mid: "2", packetsReceived: 7 },
			{ type: "inbound-rtp", mid: "0", packetsReceived: 9 },
		];
		s.pc.stats = stats;
		const read = async () =>
			(await s.link.stats()).map((r) => [r.kind, r.dir, r.packets]);
		expect(await read()).toEqual([
			["audio", "in", 9],
			["screen", "in", 7],
		]);
		s.pc.become("disconnected");
		expect(await read()).toEqual([]);
	});

	it("counts nothing without a peer connection", () => {
		expect(setup(false).link.audioPackets(1)).toBe(0);
	});
});

describe("directCodecs", () => {
	const browserHas = (...mimeTypes: string[]) =>
		vi.stubGlobal("RTCRtpReceiver", {
			getCapabilities: () => ({
				codecs: mimeTypes.map((mimeType) => ({ mimeType })),
			}),
		});
	const chosen = (kind: "audio" | "video") =>
		directCodecs(kind)?.map((c) => c.mimeType);
	afterEach(() => void vi.unstubAllGlobals());

	it("prefers RED to plain Opus, and takes Opus alone", () => {
		browserHas("audio/opus", "audio/red", "audio/G722");
		expect(chosen("audio")).toEqual(["audio/red", "audio/opus"]);
		browserHas("audio/opus", "audio/G722");
		expect(chosen("audio")).toEqual(["audio/opus"]);
	});

	it("video: VP8 and its retransmissions", () => {
		browserHas("video/rtx", "video/H264", "video/VP8");
		expect(chosen("video")).toEqual(["video/VP8", "video/rtx"]);
	});

	it("leaves the choice to a browser that has none of them", () => {
		browserHas("audio/PCMU");
		expect(chosen("audio")).toBeUndefined();
	});
});
