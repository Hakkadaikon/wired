// directLink.ts's and directRoom.ts's test stand-in for RTCPeerConnection:
// it records what it is told, and the test moves its state. Not a .test
// file, so vitest does not collect it.
import { vi } from "vitest";

export const SDP = "v=0\r\nm=audio 9 X 1\r\nm=video 9 X 1\r\nm=video 9 X 1\r\n";

type Source = { rtpTimestamp: number };

function fakeTransceiver(kind: string, direction = "sendrecv") {
	const sender = {
		track: null as unknown,
		parameters: {
			encodings: [{}] as {
				active?: boolean;
				maxBitrate?: number;
			}[],
		},
		replaceTrack: vi.fn(async (t: unknown) => {
			sender.track = t;
		}),
		getParameters: () => structuredClone(sender.parameters),
		setParameters: vi.fn(async (p: typeof sender.parameters) => {
			sender.parameters = p;
		}),
	};
	return {
		kind,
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

	addTransceiver(kind: string) {
		const t = fakeTransceiver(kind);
		this.transceivers.push(t);
		return t;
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
		for (const k of ["audio", "video", "video"])
			this.transceivers.push(fakeTransceiver(k, "recvonly"));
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
