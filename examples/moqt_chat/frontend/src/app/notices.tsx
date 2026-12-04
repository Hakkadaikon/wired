"use client";

// The room's persistent error panels (moqt-chat-ux-plan.md section 2): the
// sources whose panel STAYS while noticeFeed mirrors them into the history.
// A failed send is NOT here -- it is event-like and reported by a toast,
// the history and the bubble's "Not sent" + Retry.

import { useMoqtChatStore } from "@/stores/moqtChatStore";
import { Icon } from "./icons";

/** Warning-sign panel: black panel, optional bold heading, light body. */
function Notice({
	title,
	message,
	children,
}: {
	title?: string;
	message: string | null;
	children?: React.ReactNode;
}) {
	if (!message) return null;
	return (
		<div className="notice" role="alert">
			<p>
				{title && <strong>{title}</strong>}
				{message}
			</p>
			{children}
		</div>
	);
}

export function RoomNotices({
	lost,
	onRejoin,
	connectError,
	micError,
}: {
	lost: boolean;
	onRejoin: () => void;
	connectError: string | null;
	micError: string | null;
}) {
	const screenShareError = useMoqtChatStore((s) => s.screenShareError);
	return (
		<>
			<Notice
				title="Connection lost"
				message={lost ? "The session to the hub was closed." : null}
			>
				<button type="button" className="sign sign--outline" onClick={onRejoin}>
					<Icon name="rejoin" />
					Rejoin
				</button>
			</Notice>
			<Notice title="Could not connect" message={connectError} />
			<Notice message={micError} />
			{/* Here, not in the stage: an auto-stop that removed the last share
			    tile also unmounts the share stage, and the message must stay. */}
			<Notice message={screenShareError} />
		</>
	);
}
