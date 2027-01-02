// What the scenes of run-rtc-peer.mjs make of their counts. No I/O: each
// takes counts and returns what is wrong with them.

/** What is wrong with the counts of mediaFlows(): the sender makes 50 voice
 * packets a second and the camera at least 10 pictures, and the browser has
 * to get `share` of the pictures the endpoint got and sent back. */
export function mediaFailures(got, share) {
	const seconds = got.ms / 1000;
	const bad = [
		[got.serverVoicePackets < 25 * seconds, "too little voice arrived"],
		[
			got.voicePackets < 25 * seconds ||
				got.voicePackets < 0.8 * got.serverVoicePackets,
			"too little voice came back",
		],
		[got.serverPictures < 5 * seconds, "too few pictures arrived"],
		[
			got.picturesDecoded < share * got.serverPictures,
			"too few pictures came back",
		],
	];
	return bad.filter(([hit]) => hit).map(([, text]) => text);
}

/** What is wrong with what an endpoint sent while only checks came:
 * countDown()'s {"stun 0101, 64 octets": n}. */
export function idleFailures(quiet) {
	const answer = (k) => k.startsWith("stun 0101");
	const kinds = Object.keys(quiet);
	return [
		...(kinds.every(answer) ? [] : ["an idle endpoint sent more than answers"]),
		...(kinds.some(answer) ? [] : ["an idle endpoint answered no check"]),
	];
}

/** What is wrong with the use of several pairs. views: each relay's
 * `browser` since the start; settled: the RTP it carried {up, down} at the
 * end. A browser need not check the pairs left once it has nominated one
 * (RFC 8445 8.1.1), but a pair it checks has to answer. */
export function pairFailures(views, settled) {
	const checked = views.map((v) => v.sent["stun 0001"] > 0);
	const failures = views.flatMap((v, i) =>
		checked[i] && !v.got["stun 0101"] ? [`no answer on pair ${i + 1}`] : [],
	);
	if (checked.filter(Boolean).length < 2)
		failures.push("fewer than two pairs were checked");
	const used = (way) => settled.filter((s) => s[way] > 0).length;
	if (used("up") !== 1 || used("down") !== 1)
		failures.push(
			`media on ${used("up")} pairs up and ${used("down")} down, not one`,
		);
	const both = settled.some((s) => s.up > 0 && s.down > 0);
	if (!both) failures.push("no pair carries media both ways");
	return failures;
}
