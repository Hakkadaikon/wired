// directLink.ts's and directRoom.ts's test stand-in for RTCPeerConnection:
// it records what it is told, and the test moves its state. Not a .test
// file, so vitest does not collect it.
import { vi } from "vitest";

export const SDP = "v=0\r\nm=audio 9 X 1\r\nm=video 9 X 1\r\nm=video 9 X 1\r\n";

type Source = { rtpTimestamp: number };

function fakeTransceiver(kind: string, mid: string, direction = "sendrecv") {
	let isBusy = false;
	const sender = {
		track: null as unknown,
		parameters: {
			encodings: [{}] as {
				active?: boolean;
				maxBitrate?: number;
			}[],
			degradationPreference: undefined as string | undefined,
		},
		replaceTrack: vi.fn(async (t: unknown) => {
			sender.track = t;
		}),
		getParameters: () => structuredClone(sender.parameters),
		// As in Chrome: refused while the one before is on its way.
		setParameters: vi.fn(async (p: typeof sender.parameters) => {
			if (isBusy) throw new DOMException("busy", "InvalidStateError");
			isBusy = true;
			await null;
			isBusy = false;
			sender.parameters = p;
		}),
	};
	return {
		kind,
		mid,
		direction,
		sender,
		receiver: {
			track: { kind, id: `remote-${kind}` },
			sources: [] as Source[],
			getSynchronizationSources() {
				return this.sources;
			},
		},
		setCodecPreferences: vi.fn(),
	};
}

export class FakePc extends EventTarget {
	connectionState = "new";
	iceGatheringState = "new";
	signalingState = "stable";
	localDescription: { type: string; sdp: string } | null = null;
	remote: { type: string; sdp: string }[] = [];
	transceivers: ReturnType<typeof fakeTransceiver>[] = [];
	closed = false;
	/** What the browser writes. */
	localSdp = SDP;
	/** Set: setRemoteDescription rejects. */
	refuses = false;
	/** What getStats() reports. */
	stats: object[] = [];

	addTransceiver(kind: string) {
		const t = fakeTransceiver(kind, String(this.transceivers.length));
		this.transceivers.push(t);
		return t;
	}
	async getStats() {
		return new Map(this.stats.entries());
	}
	getTransceivers() {
		return this.transceivers;
	}
	async setLocalDescription() {
		const answer = this.signalingState === "have-remote-offer";
		this.signalingState = answer ? "stable" : "have-local-offer";
		this.localDescription = {
			type: answer ? "answer" : "offer",
			sdp: this.localSdp,
		};
		this.iceGatheringState = "gathering";
	}
	async setRemoteDescription(d: { type: string; sdp: string }) {
		if (this.refuses) throw new Error("bad SDP");
		this.remote.push(d);
		if (d.type === "answer") {
			this.signalingState = "stable";
			return;
		}
		this.signalingState = "have-remote-offer";
		for (const [i, k] of ["audio", "video", "video"].entries())
			this.transceivers.push(fakeTransceiver(k, String(i), "recvonly"));
	}
	close() {
		this.closed = true;
		this.signalingState = "closed";
		this.connectionState = "closed"; // and no event, as in a browser
	}

	gathered() {
		this.iceGatheringState = "complete";
		this.dispatchEvent(new Event("icegatheringstatechange"));
	}
	become(state: string) {
		this.connectionState = state;
		this.dispatchEvent(new Event("connectionstatechange"));
	}
	/** The audio receiver plays the packet with this timestamp. */
	played(rtpTimestamp: number) {
		this.transceivers[0].receiver.sources = [{ rtpTimestamp }];
	}
}

/** Lets promises settle under fake timers. */
export const settle = () => vi.advanceTimersByTimeAsync(0);
