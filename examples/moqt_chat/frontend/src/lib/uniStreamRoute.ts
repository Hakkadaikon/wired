// An incoming uni stream the chat client does not own goes to the camera,
// screen, signal or voice receiver by its Track Alias range. Video is matched
// first: MoqtVoiceClient cancels any stream whose alias it doesn't own, so
// a video stream routed there is eaten.

import { isCameraTrackAlias, isScreenTrackAlias } from "./moqtScreenClient";
import type { SubgroupHeader } from "./moqtWire";
import { signalOfAlias } from "./trackAlias";

type Sink = {
	handleIncomingStream(
		header: SubgroupHeader,
		firstChunk: Uint8Array,
		reader: ReadableStreamDefaultReader<Uint8Array>,
	): void;
} | null;

type Sinks = { camera: Sink; screen: Sink; signal: Sink; voice: Sink };

function sinkOf(alias: bigint, to: Sinks): Sink {
	if (isCameraTrackAlias(alias)) return to.camera;
	if (isScreenTrackAlias(alias)) return to.screen;
	return signalOfAlias(alias) ? to.signal : to.voice;
}

export function routeUniStream(
	header: SubgroupHeader,
	firstChunk: Uint8Array,
	reader: ReadableStreamDefaultReader<Uint8Array>,
	to: Sinks,
): void {
	const sink = sinkOf(header.trackAlias, to);
	// No receiver yet (session still starting): close the stream, don't leak it.
	if (!sink) return void reader.cancel().catch(() => {});
	sink.handleIncomingStream(header, firstChunk, reader);
}
