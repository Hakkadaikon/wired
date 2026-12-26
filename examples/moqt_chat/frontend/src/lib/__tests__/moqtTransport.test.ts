import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { MoqtChatClient } from "../moqtClient";
import {
	type MoqtTransport,
	openTransport,
	QMUX_FALLBACK_DELAY_MS,
	QMUX_SUBPROTOCOL,
	sendOrderOf,
	TRACK_PRIORITY,
	type TrackKind,
	wssUrlFor,
} from "../moqtTransport";
import { MoqtVoiceClient } from "../moqtVoiceClient";
import { bytesToHex } from "../moqtWire";
import { FakeWebTransport, stubWebTransport } from "./fakeWebTransport";

// MoqtChatClient dials @moq/qmux itself (default deps): its Session is a
// FakeQmux whose construction the test sees.
const qmuxSessions = vi.hoisted(
	() => [] as { url: string; opts: unknown; t: unknown }[],
);
vi.mock("@moq/qmux", () => ({
	Session: function Session(url: string, opts: unknown) {
		const t = new FakeQmux();
		qmuxSessions.push({ url, opts, t });
		return t;
	},
}));

const URL_ = "https://hub.example:4433/";
const OPTS = {} as WebTransportOptions;

// A @moq/qmux Session stand-in: FakeWebTransport's ready/closed plus the
// library's datagrams, whose outgoingMaxAge throws for any non-null value.
class FakeQmux extends FakeWebTransport {
	datagramWrites: Uint8Array[] = [];
	override readonly datagrams = (() => {
		const writes = this.datagramWrites;
		return {
			maxDatagramSize: 1200,
			readable: {},
			writable: {
				getWriter: () => ({
					write: async (c: Uint8Array) => void writes.push(c),
				}),
			},
			get outgoingMaxAge(): number | null {
				return null;
			},
			set outgoingMaxAge(v: number | null) {
				if (v !== null)
					throw new DOMException("Datagram expiry", "NotSupportedError");
			},
		};
	})() as unknown as FakeWebTransport["datagrams"];
}

function setup() {
	const wts: FakeWebTransport[] = [];
	const qmuxes: { t: FakeQmux; url: string; opts: unknown }[] = [];
	const deps = {
		makeWebTransport: vi.fn((_u: string, _o: WebTransportOptions) => {
			const t = new FakeWebTransport();
			wts.push(t);
			return t as unknown as MoqtTransport;
		}),
		makeQmux: vi.fn((url: string, opts: unknown) => {
			const t = new FakeQmux();
			qmuxes.push({ t, url, opts });
			return t as never;
		}),
	};
	return { wts, qmuxes, deps };
}

beforeEach(() => vi.useFakeTimers());
afterEach(() => vi.useRealTimers());

describe("openTransport", () => {
	it("auto uses webtransport when it becomes ready first", async () => {
		const { wts, deps } = setup();
		const p = openTransport("auto", URL_, OPTS, deps);
		wts[0].resolveReady();
		const r = await p;
		expect(r.kind).toBe("webtransport");
		expect(r.t).toBe(wts[0]);
		await vi.advanceTimersByTimeAsync(QMUX_FALLBACK_DELAY_MS * 2);
		expect(deps.makeQmux).not.toHaveBeenCalled();
	});

	it("auto falls back to qmux when webtransport rejects", async () => {
		const { wts, qmuxes, deps } = setup();
		const p = openTransport("auto", URL_, OPTS, deps);
		wts[0].rejectReady(new Error("udp blocked"));
		wts[0].rejectClosed(new Error("udp blocked"));
		await vi.advanceTimersByTimeAsync(0);
		expect(qmuxes).toHaveLength(1); // no wait for the delay
		qmuxes[0].t.resolveReady();
		expect((await p).kind).toBe("qmux-ws");
	});

	it("auto falls back to qmux when the WebTransport constructor throws", async () => {
		const { qmuxes, deps } = setup();
		deps.makeWebTransport.mockImplementation(() => {
			throw new SyntaxError("not https");
		});
		const p = openTransport("auto", "wss://hub.example:8443/", OPTS, deps);
		await vi.advanceTimersByTimeAsync(0);
		qmuxes[0].t.resolveReady();
		expect((await p).kind).toBe("qmux-ws");
	});

	it("auto starts qmux after QMUX_FALLBACK_DELAY_MS and keeps the first ready, closing the other", async () => {
		const { wts, qmuxes, deps } = setup();
		const p = openTransport("auto", URL_, OPTS, deps);
		await vi.advanceTimersByTimeAsync(QMUX_FALLBACK_DELAY_MS - 1);
		expect(qmuxes).toHaveLength(0);
		await vi.advanceTimersByTimeAsync(1);
		expect(qmuxes).toHaveLength(1);
		await vi.advanceTimersByTimeAsync(2000); // the hold is over
		qmuxes[0].t.resolveReady();
		const r = await p;
		expect(r).toEqual({ t: qmuxes[0].t, kind: "qmux-ws" });
		expect(wts[0].closeCalls).toBe(1);
		expect(qmuxes[0].t.closeCalls).toBe(0);
	});

	it("auto keeps webtransport when it wins after qmux started, closing qmux", async () => {
		const { wts, qmuxes, deps } = setup();
		const p = openTransport("auto", URL_, OPTS, deps);
		await vi.advanceTimersByTimeAsync(QMUX_FALLBACK_DELAY_MS);
		wts[0].resolveReady();
		expect((await p).kind).toBe("webtransport");
		expect(qmuxes[0].t.closeCalls).toBe(1);
		expect(wts[0].closeCalls).toBe(0);
	});

	it("auto rejects when both transports fail", async () => {
		const { wts, qmuxes, deps } = setup();
		const p = openTransport("auto", URL_, OPTS, deps);
		const settled = p.catch((e: Error) => e.message);
		wts[0].rejectReady(new Error("wt down"));
		await vi.advanceTimersByTimeAsync(0);
		qmuxes[0].t.rejectReady(new Error("ws down"));
		expect(await settled).toBe("ws down");
	});

	it("quic mode never constructs qmux", async () => {
		const { wts, deps } = setup();
		const p = openTransport("quic", URL_, OPTS, deps);
		const settled = p.catch((e: Error) => e.message);
		await vi.advanceTimersByTimeAsync(QMUX_FALLBACK_DELAY_MS * 2);
		wts[0].rejectReady(new Error("wt down"));
		expect(await settled).toBe("wt down");
		expect(deps.makeQmux).not.toHaveBeenCalled();
		expect(deps.makeWebTransport).toHaveBeenCalledWith(URL_, OPTS);
	});

	it("qmux mode never constructs webtransport", async () => {
		const { qmuxes, deps } = setup();
		const p = openTransport("qmux", URL_, OPTS, deps);
		qmuxes[0].t.resolveReady();
		expect((await p).kind).toBe("qmux-ws");
		await vi.advanceTimersByTimeAsync(QMUX_FALLBACK_DELAY_MS * 2);
		expect(deps.makeWebTransport).not.toHaveBeenCalled();
	});

	it("qmux offers QMUX_SUBPROTOCOL at the wss URL, without certificate hashes", async () => {
		const { qmuxes, deps } = setup();
		const pinned = {
			serverCertificateHashes: [
				{ algorithm: "sha-256", value: new ArrayBuffer(32) },
			],
		} as unknown as WebTransportOptions;
		void openTransport("qmux", URL_, pinned, deps);
		expect(QMUX_SUBPROTOCOL).toBe("qmux-02.moqt-23");
		expect(qmuxes[0].url).toBe("wss://hub.example:4433/");
		expect(qmuxes[0].opts).toEqual({
			protocols: [QMUX_SUBPROTOCOL],
			requireProtocol: true,
		});
	});
});

// Times are ms since WebTransport was started.
describe("openTransport auto: QMux from 750 ms, held until 1250 ms", () => {
	/** Auto with QMux ready at qmuxAt; `won` is the outcome so far. */
	async function qmuxReadyAt(qmuxAt: number) {
		const s = setup();
		const leave = new AbortController();
		const won = vi.fn();
		openTransport("auto", URL_, OPTS, s.deps, leave.signal).then(
			(o) => won(o.kind),
			(e: Error) => won(e.message),
		);
		await vi.advanceTimersByTimeAsync(749);
		expect(s.qmuxes).toHaveLength(0);
		await vi.advanceTimersByTimeAsync(1);
		expect(s.qmuxes).toHaveLength(1);
		await vi.advanceTimersByTimeAsync(qmuxAt - 750);
		s.qmuxes[0].t.resolveReady();
		await vi.advanceTimersByTimeAsync(0);
		return { wt: s.wts[0], qmux: s.qmuxes[0].t, won, leave };
	}

	it("UDP dead: a ready QMux wins at 1250 and not before", async () => {
		const { wt, qmux, won } = await qmuxReadyAt(800);
		await vi.advanceTimersByTimeAsync(449);
		expect(won).not.toHaveBeenCalled();
		expect(wt.closeCalls).toBe(0);
		await vi.advanceTimersByTimeAsync(1);
		expect(won).toHaveBeenCalledWith("qmux-ws");
		expect([wt.closeCalls, qmux.closeCalls]).toEqual([1, 0]);
	});

	it("UDP dead and a slow QMux: it wins as soon as it is ready", async () => {
		const { won } = await qmuxReadyAt(1400);
		expect(won).toHaveBeenCalledWith("qmux-ws");
	});

	it.each([900, 1200, 1249])(
		"webtransport ready at %i beats a QMux ready at 800",
		async (at) => {
			const { wt, qmux, won } = await qmuxReadyAt(800);
			await vi.advanceTimersByTimeAsync(at - 800);
			wt.resolveReady();
			await vi.advanceTimersByTimeAsync(5000);
			expect(won).toHaveBeenCalledExactlyOnceWith("webtransport");
			expect([wt.closeCalls, qmux.closeCalls]).toEqual([0, 1]);
		},
	);

	it.each([1251, 1300, 2500])(
		"webtransport ready at %i is too late for a QMux ready at 800",
		async (at) => {
			const { wt, qmux, won } = await qmuxReadyAt(800);
			await vi.advanceTimersByTimeAsync(at - 800);
			wt.resolveReady();
			await vi.advanceTimersByTimeAsync(5000);
			expect(won).toHaveBeenCalledExactlyOnceWith("qmux-ws");
			expect([wt.closeCalls, qmux.closeCalls]).toEqual([1, 0]);
		},
	);

	it.each([749, 751])(
		"webtransport ready at %i wins with QMux not ready",
		async (at) => {
			const { wts, qmuxes, deps } = setup();
			const p = openTransport("auto", URL_, OPTS, deps);
			await vi.advanceTimersByTimeAsync(at);
			wts[0].resolveReady();
			expect((await p).t).toBe(wts[0]);
			await vi.advanceTimersByTimeAsync(5000);
			expect(qmuxes.map((q) => q.t.closeCalls)).toEqual(at < 750 ? [] : [1]);
		},
	);

	it.each([900, 1300])(
		"both ready in the same tick at %i: webtransport wins",
		async (at) => {
			const { wts, qmuxes, deps } = setup();
			const p = openTransport("auto", URL_, OPTS, deps);
			await vi.advanceTimersByTimeAsync(at);
			qmuxes[0].t.resolveReady();
			wts[0].resolveReady();
			expect((await p).t).toBe(wts[0]);
			expect([wts[0].closeCalls, qmuxes[0].t.closeCalls]).toEqual([0, 1]);
		},
	);

	it("a QMux lost during the hold, then webtransport failing: the error names QMux's close reason", async () => {
		const { wt, qmux, won } = await qmuxReadyAt(800);
		qmux.resolveClosed({ closeCode: 0, reason: "server-busy" });
		wt.rejectReady(new Error("wt down"));
		await vi.advanceTimersByTimeAsync(0);
		expect(won).toHaveBeenCalledExactlyOnceWith("QMux closed: server-busy");
	});

	it("QMux failing first, then webtransport: QMux's error", async () => {
		const { wts, qmuxes, deps } = setup();
		const p = openTransport("auto", URL_, OPTS, deps);
		const settled = p.catch((e: Error) => e.message);
		await vi.advanceTimersByTimeAsync(800);
		qmuxes[0].t.rejectReady(new Error("ws down"));
		await vi.advanceTimersByTimeAsync(100);
		wts[0].rejectReady(new Error("wt down"));
		expect(await settled).toBe("ws down");
	});

	it("webtransport failing during the hold hands over to QMux at once", async () => {
		const { wt, won } = await qmuxReadyAt(800);
		wt.rejectReady(new Error("wt down"));
		await vi.advanceTimersByTimeAsync(0);
		expect(won).toHaveBeenCalledWith("qmux-ws");
	});

	it.each([
		["cleanly", (t: FakeQmux) => t.resolveClosed()],
		["with an error", (t: FakeQmux) => t.rejectClosed(new Error("ws gone"))],
	])("a QMux that closes %s during the hold does not win", async (_, end) => {
		const { wt, qmux, won } = await qmuxReadyAt(800);
		end(qmux);
		await vi.advanceTimersByTimeAsync(1000);
		expect(won).not.toHaveBeenCalled();
		wt.resolveReady();
		await vi.advanceTimersByTimeAsync(0);
		expect(won).toHaveBeenCalledWith("webtransport");
	});

	it("QMux failing first leaves webtransport to win late", async () => {
		const { wts, qmuxes, deps } = setup();
		const p = openTransport("auto", URL_, OPTS, deps);
		await vi.advanceTimersByTimeAsync(800);
		qmuxes[0].t.rejectReady(new Error("ws down"));
		await vi.advanceTimersByTimeAsync(1700);
		wts[0].resolveReady();
		expect((await p).kind).toBe("webtransport");
	});

	it("leaving during the hold closes both and installs neither", async () => {
		const { wt, qmux, won, leave } = await qmuxReadyAt(800);
		leave.abort();
		expect([wt.closeCalls, qmux.closeCalls]).toEqual([1, 1]);
		wt.rejectReady(new Error("closed")); // before the WebSocket's own close
		await vi.advanceTimersByTimeAsync(5000);
		expect(won).toHaveBeenCalledOnce();
		expect(won).not.toHaveBeenCalledWith("qmux-ws");
		expect([wt.closeCalls, qmux.closeCalls]).toEqual([1, 1]);
	});
});

describe("openTransport abort and late losers", () => {
	it("an abort mid-race starts no QMux and closes the attempt in flight", async () => {
		const { wts, deps } = setup();
		const leave = new AbortController();
		const p = openTransport("auto", URL_, OPTS, deps, leave.signal);
		const settled = p.then(
			() => "resolved",
			() => "rejected",
		);
		await vi.advanceTimersByTimeAsync(QMUX_FALLBACK_DELAY_MS / 2);
		leave.abort();
		expect(wts[0].closeCalls).toBe(1);
		await vi.advanceTimersByTimeAsync(QMUX_FALLBACK_DELAY_MS * 2);
		expect(deps.makeQmux).not.toHaveBeenCalled();
		wts[0].rejectReady(new Error("closed")); // a closed session's ready
		expect(await settled).toBe("rejected");
	});

	it("an abort after QMux started closes both attempts", async () => {
		const { wts, qmuxes, deps } = setup();
		const leave = new AbortController();
		void openTransport("auto", URL_, OPTS, deps, leave.signal).catch(() => {});
		await vi.advanceTimersByTimeAsync(QMUX_FALLBACK_DELAY_MS);
		leave.abort();
		expect(wts[0].closeCalls).toBe(1);
		expect(qmuxes[0].t.closeCalls).toBe(1);
	});

	it("an abort after the win leaves the winner open", async () => {
		const { wts, deps } = setup();
		const leave = new AbortController();
		const p = openTransport("quic", URL_, OPTS, deps, leave.signal);
		wts[0].resolveReady();
		await p;
		leave.abort();
		expect(wts[0].closeCalls).toBe(0);
	});

	it("a QMux that rejects after webtransport won leaks nothing", async () => {
		const { wts, qmuxes, deps } = setup();
		const p = openTransport("auto", URL_, OPTS, deps);
		await vi.advanceTimersByTimeAsync(QMUX_FALLBACK_DELAY_MS);
		wts[0].resolveReady();
		expect((await p).t).toBe(wts[0]);
		qmuxes[0].t.rejectReady(new Error("refused"));
		qmuxes[0].t.rejectClosed(new Error("refused"));
		await vi.advanceTimersByTimeAsync(0); // an unhandled rejection fails the run
		expect(qmuxes[0].t.closeCalls).toBe(1);
		expect(wts[0].closeCalls).toBe(0);
	});
});

describe("wssUrlFor", () => {
	it("wssUrlFor maps https, moqt and wss", () => {
		expect(wssUrlFor("https://h.example:4433/p?room=x")).toBe(
			"wss://h.example:4433/p?room=x",
		);
		expect(wssUrlFor("moqt://h.example:4433/p")).toBe("wss://h.example:4433/p");
		expect(wssUrlFor("wss://h.example:8443/ws")).toBe(
			"wss://h.example:8443/ws",
		);
	});
});

describe("track priorities", () => {
	it("chat, then voice, then camera, then screen (or level with it), then attachments; each fits the header's byte", () => {
		const p = TRACK_PRIORITY;
		expect(p.voice).toBeGreaterThan(p.chat);
		expect(p.camera).toBeGreaterThan(p.voice);
		expect(p.screen).toBeGreaterThanOrEqual(p.camera);
		expect(p.attachment).toBeGreaterThan(p.screen);
		expect(p.attachment).toBeLessThan(256);
	});

	// Both numbers must hold in a double and in the W3C API's long long.
	it("sendOrder: lower priority numbers first, then the newer Group, all below the default 0", () => {
		const kinds = Object.keys(TRACK_PRIORITY) as TrackKind[];
		const at = (k: TrackKind, g: bigint) => sendOrderOf(k, g).sendOrder;
		const lastGroup = 2n ** 44n - 1n;
		kinds.forEach((k, i) => {
			expect(at(k, 8n)).toBe(at(k, 7n) + 1);
			expect(at(k, lastGroup)).toBeLessThan(0);
			expect(Number.isSafeInteger(at(k, 0n))).toBe(true);
			for (const next of kinds.slice(i + 1))
				if (TRACK_PRIORITY[next] > TRACK_PRIORITY[k])
					expect(at(k, 0n)).toBeGreaterThan(at(next, lastGroup));
		});
		expect(at("attachment", 0n)).toBeLessThan(at("screen", 0n));
	});
});

describe("qmux adapter", () => {
	it("opens uni streams without a sendOrder, as before", async () => {
		const { qmuxes, deps } = setup();
		const p = openTransport("qmux", URL_, OPTS, deps);
		qmuxes[0].t.resolveReady();
		const { t } = await p;
		await t.createUnidirectionalStream(sendOrderOf("camera", 3n));
		expect(qmuxes[0].t.uniStreams).toEqual([
			{ sendOrder: undefined, written: [], closed: false, abortCalls: 0 },
		]);
	});

	it("voice datagram path does not throw over the qmux transport", async () => {
		const { qmuxes, deps } = setup();
		const p = openTransport("qmux", URL_, OPTS, deps);
		qmuxes[0].t.resolveReady();
		const { t } = await p;
		const chat = {
			localId: "user1",
			webTransport: t,
			publishTrack: vi.fn(async () => true),
		} as unknown as MoqtChatClient;
		const voice = new MoqtVoiceClient(chat, { onOpusFrame: vi.fn() });
		await voice.publishAudioTrack();
		await voice.sendOpusFrame(new Uint8Array([1, 2, 3]));
		expect(qmuxes[0].t.datagramWrites).toHaveLength(1);
		expect(t.datagrams.outgoingMaxAge).toBeNull();
	});
});

describe("MoqtChatClient over qmux", () => {
	beforeEach(() => {
		qmuxSessions.length = 0;
	});
	afterEach(() => vi.unstubAllGlobals());

	const roomSession = async (url: string) => ({
		url: `${url}?room=r1&host=h1`,
		token: "ev",
	});
	const client = (transport: "auto" | "quic" | "qmux") =>
		new MoqtChatClient(
			"user1",
			"room1",
			{ onStatusChange: () => {}, onMessage: () => {} },
			roomSession,
			transport,
		);

	it("dials the room session's URL with its query and sends the same token in every mode", async () => {
		const wtUrls: string[] = [];
		const wt = new FakeWebTransport();
		stubWebTransport((url) => {
			wtUrls.push(url);
			return wt;
		});
		const quic = client("quic").connect(URL_, []);
		await vi.advanceTimersByTimeAsync(0);
		wt.startControl();
		wt.resolveReady();
		await quic;
		const qmux = client("qmux").connect(URL_, []);
		await vi.advanceTimersByTimeAsync(0);
		const t = qmuxSessions[0].t as FakeQmux;
		t.startControl();
		t.resolveReady();
		await qmux;
		expect(wtUrls).toEqual(["https://hub.example:4433/?room=r1&host=h1"]);
		expect(qmuxSessions[0].url).toBe("wss://hub.example:4433/?room=r1&host=h1");
		const setup = (f: FakeWebTransport) =>
			bytesToHex(f.uniStreams[0].written[0]);
		expect(setup(t)).toBe(setup(wt));
		expect(setup(t)).toContain(bytesToHex(new TextEncoder().encode("ev")));
	});

	it("close() mid-race starts no QMux and closes the WebTransport attempt", async () => {
		const wt = new FakeWebTransport();
		stubWebTransport(() => wt);
		const c = client("auto");
		const done = c.connect(URL_, []).then(
			() => "resolved",
			() => "rejected",
		);
		await vi.advanceTimersByTimeAsync(QMUX_FALLBACK_DELAY_MS / 2);
		c.close();
		expect(wt.closeCalls).toBe(1);
		await vi.advanceTimersByTimeAsync(QMUX_FALLBACK_DELAY_MS * 2);
		expect(qmuxSessions).toHaveLength(0);
		wt.rejectReady(new Error("closed"));
		expect(await done).toBe("rejected");
	});

	it("a winner that becomes ready after close() is closed, not installed", async () => {
		const t = { wt: new FakeWebTransport() };
		stubWebTransport(() => t.wt);
		const c = client("quic");
		const done = c.connect(URL_, []).catch((e: Error) => e.message);
		await vi.advanceTimersByTimeAsync(0);
		c.close();
		t.wt.resolveReady(); // a fake ignores close(); a race in a real browser
		expect(await done).toBe("closed");
		expect(c.webTransport).toBeUndefined();
	});

	it("connects through QMux at the wss URL in qmux mode", async () => {
		const client = new MoqtChatClient(
			"user1",
			"room1",
			{ onStatusChange: () => {}, onMessage: () => {} },
			undefined,
			"qmux",
		);
		const done = client.connect(URL_, []);
		await vi.advanceTimersByTimeAsync(0);
		const t = qmuxSessions[0].t as FakeQmux;
		expect(qmuxSessions[0].url).toBe("wss://hub.example:4433/");
		t.startControl();
		t.resolveReady();
		await done;
		expect(client.webTransport).toBe(t);
	});
});
