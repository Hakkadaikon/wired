// S20 attachment-1mb: one image goes through the hub byte-exact. It travels
// as 15 KiB chunk Objects (moqtAttachmentWire.ts) on one stream in a Group
// of its own, under the hub's 16384-byte held-Object cap. The sender's page
// must also show the send progress (task 5): a MutationObserver installed
// before the send records every send-progress <progress> state, and the
// scenario checks the bar appeared, rose monotonically through at least 3
// distinct values up to max = the file size, carried a well-formed numbers
// line, and was gone after delivery. The default grew from 1 MB to 16 MB so
// the send takes a few seconds on loopback and the bar has samples to show;
// --bytes still goes up to the app's 50 MB cap.
//
//   just e2e-stability s20-attachment-1mb [--bytes=N]

import { closeClient, joinStabilityClient } from "../lib/stabilityClient.mjs";

const NUMBERS_LINE =
	/\d+(\.\d+)? \/ \d+(\.\d+)? [kMG]?B · \d+% · \d+(\.\d+)? [kMG]?bps/;

// Records every state of the sender's send-progress bar: on each DOM
// mutation, the <progress> value/max and the numbers line next to it.
function watchProgress() {
	window.__progress = { samples: [] };
	const record = () => {
		const el = document.querySelector('[data-testid="send-progress"]');
		if (!el) return;
		window.__progress.samples.push({
			t: Date.now(),
			value: el.value,
			max: el.max,
			text: el.parentElement.textContent,
		});
	};
	new MutationObserver(record).observe(document.body, {
		subtree: true,
		childList: true,
		attributes: true,
		characterData: true,
	});
}

function checkProgress(prog, bytes, failures, report) {
	const values = prog.samples.map((s) => s.value);
	const distinct = [...new Set(values)];
	report.progress = {
		samples: prog.samples.length,
		distinctValues: distinct.length,
		spanMs:
			prog.samples.length > 0 ? prog.samples.at(-1).t - prog.samples[0].t : 0,
		speeds: [...new Set(prog.samples.map((s) => s.text.split("·")[2]?.trim()))],
	};
	if (prog.samples.length === 0)
		failures.push("no <progress> appeared during the send");
	if (!prog.gone) failures.push("the <progress> is still shown after delivery");
	if (distinct.length < 3)
		failures.push(
			`the bar rose through ${distinct.length} distinct values (< 3): it jumped`,
		);
	if (values.some((v, i) => i > 0 && v < values[i - 1]))
		failures.push("the progress value went backwards");
	if (prog.samples.some((s) => s.max !== bytes))
		failures.push("a progress max differed from the file size");
	if (prog.samples.some((s) => !NUMBERS_LINE.test(s.text)))
		failures.push("a numbers line did not match the expected format");
}

export async function run({ pageUrl, serverUrl, server, arg, log }) {
	const bytes = Number(arg("bytes", "16000000"));
	const opts = (tag) => ({
		pageUrl,
		serverUrl,
		certHash: server.certHash,
		participantId: tag,
	});
	const failures = [];
	const report = { bytes };
	const clients = [];
	try {
		const sender = await joinStabilityClient(opts("user1"));
		clients.push(sender);
		const receiver = await joinStabilityClient(opts("user2"));
		clients.push(receiver);
		await receiver.page.waitForSelector('[data-testid="quality-user1"]', {
			timeout: 10000,
		});

		log(`user1 sends ${bytes} bytes`);
		// The bytes are generated and later checked inside the pages: shipping
		// them through CDP as base64 crashes the page target near 100 MB.
		await sender.page.evaluate((n) => {
			const data = new Uint8Array(n);
			for (let i = 0; i < n; i++) data[i] = (i * 37 + 11) & 0xff;
			const dt = new DataTransfer();
			dt.items.add(new File([data], "big.png", { type: "image/png" }));
			const input = document.querySelector(
				'input[data-testid="attachment-file"]',
			);
			input.files = dt.files;
			input.dispatchEvent(new Event("change", { bubbles: true }));
		}, bytes);
		await sender.page.waitForSelector('[data-testid="draft-remove"]', {
			timeout: 10000,
		});
		await sender.page.evaluate(watchProgress);
		const start = Date.now();
		await sender.page.evaluate(() =>
			document
				.querySelector('input[data-testid="text"]')
				.dispatchEvent(
					new KeyboardEvent("keydown", { key: "Enter", bubbles: true }),
				),
		);

		try {
			// Scaled so --bytes=50000000 (the app's ATTACHMENT_MAX_BYTES) still
			// has headroom at this machine's measured ~3.6 MiB/s: 60s floor plus
			// 1s per 256 KiB.
			const waitMs = 60_000 + (bytes / (256 * 1024)) * 1000;
			await receiver.page.waitForSelector('[data-testid="message-image"]', {
				timeout: waitMs,
			});
			report.deliveredMs = Date.now() - start;
			const got = await receiver.page.evaluate(async () => {
				const buf = new Uint8Array(
					await (
						await fetch(
							document.querySelector('[data-testid="message-image"]').src,
						)
					).arrayBuffer(),
				);
				let bad = -1;
				for (let i = 0; i < buf.length && bad < 0; i++)
					if (buf[i] !== ((i * 37 + 11) & 0xff)) bad = i;
				return { len: buf.length, bad };
			});
			report.receivedBytes = got.len;
			if (got.len !== bytes || got.bad >= 0)
				failures.push(
					`byte mismatch: sent ${bytes}, received ${got.len}, first bad offset ${got.bad}`,
				);
		} catch (err) {
			failures.push(`receiver never showed the image: ${err}`);
		}
		const prog = await sender.page.evaluate(() => ({
			samples: window.__progress.samples,
			gone: document.querySelector('[data-testid="send-progress"]') === null,
		}));
		checkProgress(prog, bytes, failures, report);
		for (const c of clients)
			if (c.errors.length)
				failures.push(`${c.tag} page errors: ${c.errors.join("; ")}`);
	} finally {
		for (const c of clients) await closeClient(c);
	}
	return { report, failures };
}
