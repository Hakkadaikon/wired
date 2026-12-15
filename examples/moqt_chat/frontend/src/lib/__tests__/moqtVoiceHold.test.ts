// Finding 6's voice half: the hub retires the old session's track the
// moment it processes the new session's PUBLISH, so a frame written to the
// old session between PUBLISH and PUBLISH_OK is dropped (measured: seq 249,
// e2e-s40-probe2). From the PUBLISH on, frames are held (bounded) and then
// written to the new session in order; the old send stream's FIN is awaited
// so its last writes flush before switchTransport closes the session.
import { describe, expect, it, vi } from "vitest";
import { MoqtVoiceClient, VOICE_SWITCH_HELD_FRAMES } from "../moqtVoiceClient";
import { decodeVoiceObjectStream } from "../moqtVoiceWire";
import { concatBytes, decodeSubgroupHeader } from "../moqtWire";
import { fakeChatClient, fakeWebTransport } from "./fakeVoiceTransport";

const seqsOn = (wt: ReturnType<typeof fakeWebTransport>) => {
	const wire = concatBytes(wt.writes);
	if (wire.length === 0) return [];
	const { len } = decodeSubgroupHeader(wire);
	return decodeVoiceObjectStream(wire, len, false).map((p) => p.seq);
};

// A client that already sent one frame (seq 0) on wt1, mid-rebind to wt2
// with the new session's PUBLISH held pending until the test settles it.
async function midPublish() {
	const wt1 = fakeWebTransport();
	const client = new MoqtVoiceClient(fakeChatClient(wt1), {
		onOpusFrame: vi.fn(),
	});
	await client.publishAudioTrack();
	await client.sendOpusFrame(new Uint8Array([1])); // seq 0, old session
	const wt2 = fakeWebTransport();
	const chat2 = fakeChatClient(wt2);
	let ok = (_v: boolean) => {};
	let fail = (_e: Error) => {};
	chat2.publishTrack = vi.fn(
		() =>
			new Promise<boolean>((resolve, reject) => {
				ok = resolve;
				fail = reject;
			}),
	) as unknown as typeof chat2.publishTrack;
	client.rebind(chat2);
	const published = client.publishAudioTrack();
	return {
		client,
		wt1,
		wt2,
		published,
		ok: () => ok(true),
		refuse: () => ok(false),
		fail: (e: Error) => fail(e),
	};
}

describe("MoqtVoiceClient: frames while the new PUBLISH is in flight", () => {
	it("holds them off the old session, then sends them on the new one in order", async () => {
		const { client, wt1, wt2, published, ok } = await midPublish();
		await client.sendOpusFrame(new Uint8Array([2])); // seq 1: held
		await client.sendOpusFrame(new Uint8Array([3])); // seq 2: held
		expect(seqsOn(wt1)).toEqual([0]); // nothing joined the old session
		expect(wt2.writes).toEqual([]); // and nothing beat the PUBLISH_OK
		ok();
		await published;
		expect(seqsOn(wt2)).toEqual([1, 2]);
	});

	it("keeps at most VOICE_SWITCH_HELD_FRAMES frames, shedding the oldest", async () => {
		const { client, wt2, published, ok } = await midPublish();
		for (let i = 0; i <= VOICE_SWITCH_HELD_FRAMES + 1; i++)
			await client.sendOpusFrame(new Uint8Array([i])); // seqs 1..N+2
		ok();
		await published;
		// 7 frames held, the oldest 2 shed: the newest 5 go out.
		expect(seqsOn(wt2)).toEqual([3, 4, 5, 6, 7]);
	});

	it("awaits the old stream's FIN before flushing to the new session", async () => {
		const { client, wt1, wt2, published, ok } = await midPublish();
		let finFlushed = () => {};
		wt1.writer.close.mockImplementation(
			() =>
				new Promise<void>((r) => {
					finFlushed = r;
				}),
		);
		await client.sendOpusFrame(new Uint8Array([2])); // seq 1: held
		ok();
		await Promise.resolve(); // let publishAudioTrack proceed to the FIN
		await Promise.resolve();
		expect(wt1.writer.close).toHaveBeenCalledOnce();
		expect(wt2.writes).toEqual([]); // the flush waits for the old FIN
		finFlushed();
		await published;
		expect(seqsOn(wt2)).toEqual([1]);
	});

	it("a failed PUBLISH sheds the held frames and resumes on the old session", async () => {
		const { client, wt1, wt2, published, fail } = await midPublish();
		await client.sendOpusFrame(new Uint8Array([2])); // seq 1: held, shed
		fail(new Error("gone"));
		await expect(published).rejects.toThrow("gone");
		await client.sendOpusFrame(new Uint8Array([3])); // seq 2: old again
		expect(seqsOn(wt1)).toEqual([0, 2]);
		expect(wt2.writes).toEqual([]);
	});

	it("a refused PUBLISH sheds the held frames and resumes on the old session", async () => {
		const { client, wt1, wt2, published, refuse } = await midPublish();
		await client.sendOpusFrame(new Uint8Array([2])); // seq 1: held, shed
		refuse();
		await expect(published).rejects.toThrow("refused");
		await client.sendOpusFrame(new Uint8Array([3])); // seq 2: old again
		expect(seqsOn(wt1)).toEqual([0, 2]);
		expect(wt2.writes).toEqual([]);
	});
});
