"use client";

import { type ReactNode, useEffect, useRef, useState } from "react";
import {
	certHashError,
	joinBlocker,
	relayLabel,
	shortHash,
	urlError,
} from "@/lib/joinForm";
import { saveDirect } from "@/lib/joinPrefs";
import { TRANSPORT_NAME, type TransportMode } from "@/lib/moqtTransport";
import {
	nicknameHint,
	nicknamePlaceholder,
	profileDisplayName,
} from "@/lib/nickname";
import { DEFAULT_NOSTR_RELAYS, nostrLogin, parseRelayList } from "@/lib/nostr";
import type { RoomLink } from "@/lib/roomLink";
import { CANDIDATE_PARTICIPANT_IDS } from "@/lib/trackAlias";
import { lookupNostrName, useMoqtChatStore } from "@/stores/moqtChatStore";
import { CopyButton } from "./copyButton";
import { Icon } from "./icons";
import { LobbyStats } from "./lobbyStats";
import { NostrAuthor } from "./rawNostrEvent";
import { RoomPicker } from "./roomPicker";
import { InfoTip, Tooltip } from "./tooltip";

export const DEFAULT_URL =
	process.env.NEXT_PUBLIC_DEFAULT_URL || "https://localhost:4433/";
export const DEFAULT_RELAYS_TEXT = DEFAULT_NOSTR_RELAYS.join("\n");
const LOGIN_TIMEOUT_MS = 30_000;

// NIP-07 login: the extension holds the key and signs; this page only learns
// the pubkey. Logged in, text messages go out as signed kind 1311 events.
// Lives in the join masthead's top right; errors sit under the button. The
// nickname field is NOT touched: the announced name is derived from the
// typed name and the profile (lib/nickname.ts), so a typed name survives
// login and logout.
export function NostrAccount() {
	const pubkey = useMoqtChatStore((s) => s.nostrPubkey);
	const [error, setError] = useState<string | null>(null);
	const [busy, setBusy] = useState(false);
	// An extension prompt that is closed without an answer never settles:
	// coming back to the window (or 30 s) frees the button again.
	useEffect(() => {
		if (!busy) return;
		const free = () => setBusy(false);
		const t = window.setTimeout(free, LOGIN_TIMEOUT_MS);
		window.addEventListener("focus", free);
		return () => {
			window.clearTimeout(t);
			window.removeEventListener("focus", free);
		};
	}, [busy]);
	const login = async () => {
		setBusy(true);
		try {
			const pk = await nostrLogin();
			useMoqtChatStore.getState().setNostrPubkey(pk);
			setError(null);
			lookupNostrName(pk);
		} catch (e) {
			setError(e instanceof Error ? e.message : String(e));
		}
		setBusy(false);
	};
	const logout = () => {
		useMoqtChatStore.getState().setNostrPubkey(null);
	};
	return (
		<div className="account">
			{pubkey ? (
				<>
					<span className="account__who" data-testid="nostr-user">
						<span className="account__state">
							<Icon name="check" />
							Logged in
						</span>
						<NostrAuthor pubkey={pubkey} />
					</span>
					<button type="button" className="link" onClick={logout}>
						Log out
					</button>
				</>
			) : (
				<button
					type="button"
					className="sign sign--nostr"
					data-testid="nostr-login"
					disabled={busy}
					onClick={() => void login()}
				>
					<Icon name={busy ? "spinner" : "login"} />
					{busy ? "Connecting…" : "Log in with Nostr"}
				</button>
			)}
			<span
				className="field__error account__error"
				aria-live="polite"
				data-testid="nostr-login-error"
			>
				{error}
			</span>
		</div>
	);
}

/** A labelled text field with a copy button and its inline error. */
function CopyField({
	id,
	label,
	info,
	value,
	onChange,
	error,
	placeholder,
}: {
	id: string;
	label: string;
	info?: ReactNode;
	value: string;
	onChange: (v: string) => void;
	error: string | null;
	placeholder: string;
}) {
	const errId = `${id}-error`;
	return (
		<div className="field">
			<span className="field__label">
				<label htmlFor={id}>{label}</label>
				{info}
			</span>
			<span className="field__row">
				<input
					id={id}
					placeholder={placeholder}
					value={value}
					spellCheck={false}
					autoComplete="off"
					aria-invalid={error !== null}
					aria-describedby={error ? errId : undefined}
					data-testid={id}
					onChange={(e) => onChange(e.target.value)}
				/>
				<CopyButton
					value={value}
					label={`Copy ${label}`}
					testId={`copy-${id}`}
				/>
			</span>
			{error && (
				<span className="field__error" id={errId}>
					{error}
				</span>
			)}
		</div>
	);
}

function NostrRelays({
	relaysText,
	setRelaysText,
}: {
	relaysText: string;
	setRelaysText: (v: string) => void;
}) {
	return (
		<div className="field">
			<span className="field__label">
				<label htmlFor="nostr-relays">Profile relays</label>
				<InfoTip
					label="About profile relays"
					tip="Read-only, one wss:// URL per line. Only names (kind 0) are read from these; chat stays on the hub."
				/>
			</span>
			<span className="field__row">
				<textarea
					id="nostr-relays"
					rows={5}
					value={relaysText}
					data-testid="nostr-relays"
					onChange={(e) => setRelaysText(e.target.value)}
					onBlur={() => setRelaysText(parseRelayList(relaysText).join("\n"))}
				/>
				<CopyButton
					value={relaysText}
					label="Copy profile relays"
					testId="copy-relays"
				/>
			</span>
			<button
				type="button"
				className="link"
				onClick={() => setRelaysText(DEFAULT_RELAYS_TEXT)}
			>
				Reset relays to defaults
			</button>
		</div>
	);
}

type Connection = {
	url: string;
	setUrl: (v: string) => void;
	certHash: string;
	setCertHash: (v: string) => void;
	relaysText: string;
	setRelaysText: (v: string) => void;
	transport: TransportMode;
	setTransport: (v: TransportMode) => void;
};

/** Auto tries QUIC first and falls back to QMux over WebSocket (TCP). A
 * WebSocket cannot pin a certificate hash, so the hint says so. */
function TransportField(
	c: Pick<Connection, "certHash" | "transport" | "setTransport"> & {
		busy?: boolean;
		note?: ReactNode;
	},
) {
	const hint = c.certHash.trim() !== "" && c.transport !== "quic";
	return (
		<div className="field">
			<span className="field__label">
				<label htmlFor="transport">Transport</label>
			</span>
			<select
				id="transport"
				value={c.transport}
				data-testid="transport"
				disabled={c.busy}
				aria-busy={c.busy}
				aria-describedby={hint ? "trust-hint" : undefined}
				onChange={(e) => c.setTransport(e.target.value as TransportMode)}
			>
				<option value="auto">Auto</option>
				<option value="quic">QUIC (WebTransport)</option>
				<option value="qmux">QMux over WebSocket</option>
			</select>
			{hint && (
				<span
					className="field__reason"
					id="trust-hint"
					data-testid="trust-hint"
				>
					QMux over WebSocket cannot use the certificate hash: the browser must
					already trust the server's certificate.
				</span>
			)}
		</div>
	);
}

/** Whether media may go straight between the participants. Read and applied
 * at once, in a call too. */
export function DirectField() {
	const enabled = useMoqtChatStore((s) => s.directEnabled);
	const setEnabled = useMoqtChatStore((s) => s.setDirectEnabled);
	return (
		<div className="field">
			<span className="field__label">
				<label className="check">
					<input
						type="checkbox"
						checked={enabled}
						data-testid="direct-toggle"
						onChange={(e) => {
							setEnabled(e.target.checked);
							saveDirect(window.location.search, e.target.checked);
						}}
					/>
					Direct connections
				</label>
				<InfoTip
					label="About direct connections"
					tip="Voice, camera and screen go straight to each participant where the network allows it, and through the server otherwise. Participants then see each other's IP address. Off: everything goes through the server."
				/>
			</span>
		</div>
	);
}

/** The transport selector during a call (the room's Settings): a choice
 * is kept for the next join and switched to now (useMoqtChat's
 * switchTransport; Auto keeps the transport in use). */
export function CallTransport(props: {
	certHash: string;
	onSwitch: (mode: TransportMode) => void;
}) {
	const transport = useMoqtChatStore((s) => s.transportMode);
	const busy = useMoqtChatStore((s) => s.transportSwitching);
	const active = useMoqtChatStore((s) => s.activeTransport);
	const setTransport = (mode: TransportMode) => {
		useMoqtChatStore.getState().setTransportMode(mode);
		props.onSwitch(mode);
	};
	return (
		<>
			<TransportField
				{...{ certHash: props.certHash, transport, setTransport, busy }}
			/>
			<span
				className="field__reason"
				data-testid="transport-in-use"
				aria-live="polite"
			>
				{busy ? "Switching…" : active && `In use: ${TRANSPORT_NAME[active]}`}
			</span>
		</>
	);
}

/** Server URL, certificate hash and relays: closed until wanted, but while
 * a value is invalid it stays open (a collapse re-opens) so the error is
 * never hidden; the summary counts the errors. */
function Advanced(c: Connection & { errors: number }) {
	const [open, setOpen] = useState(false);
	return (
		<details
			className="advanced"
			open={open || c.errors > 0}
			onToggle={(e) => {
				const el = e.currentTarget;
				if (!el.open && c.errors > 0) el.open = true;
				else setOpen(el.open);
			}}
		>
			<summary data-testid="advanced">
				Advanced
				{c.errors > 0 && (
					<span className="advanced__errors">
						{c.errors === 1 ? "1 error" : `${c.errors} errors`}
					</span>
				)}
				<span className="advanced__summary">
					{c.url}
					{c.certHash && ` · ${shortHash(c.certHash)}`}
				</span>
			</summary>
			<CopyField
				id="url"
				label="Server URL"
				placeholder={DEFAULT_URL}
				value={c.url}
				onChange={c.setUrl}
				error={urlError(c.url)}
			/>
			<CopyField
				id="certHash"
				label="Certificate hash (SHA-256)"
				info={
					<InfoTip
						label="About the certificate hash"
						tip="Server certificate fingerprint. Copy it from the server's startup log; leave it empty for a CA-signed certificate."
					/>
				}
				placeholder="hex fingerprint"
				value={c.certHash}
				onChange={c.setCertHash}
				error={certHashError(c.certHash)}
			/>
			<TransportField {...c} />
			<DirectField />
			<NostrRelays relaysText={c.relaysText} setRelaysText={c.setRelaysText} />
		</details>
	);
}

function SlotPicker({
	participantId,
	setParticipantId,
}: {
	participantId: string;
	setParticipantId: (v: string) => void;
}) {
	return (
		<div className="field">
			<span className="field__label" id="slot-label">
				Choose a participant slot (max 4)
			</span>
			<fieldset
				className="tiles"
				aria-labelledby="slot-label"
				data-testid="author"
			>
				{CANDIDATE_PARTICIPANT_IDS.map((id) => (
					<Tooltip key={id} tip="Join in this slot">
						<button
							type="button"
							className="tile"
							aria-pressed={id === participantId}
							data-testid={`participant-${id}`}
							onClick={() => setParticipantId(id)}
						>
							{id === participantId && <Icon name="check" />}
							{id}
						</button>
					</Tooltip>
				))}
			</fieldset>
		</div>
	);
}

const SAVED_ITEMS =
	"server URL, certificate hash, transport, direct connections setting, participant slot, display name and profile relays";

/** An in-page confirm (window.confirm's buttons are in the browser's
 * language): modal where showModal exists, Esc cancels. */
function ClearSaved({ onConfirm }: { onConfirm: () => void }) {
	const [asking, setAsking] = useState(false);
	const ref = useRef<HTMLDialogElement>(null);
	const opener = useRef<HTMLButtonElement>(null);
	useEffect(() => {
		if (asking) ref.current?.showModal?.();
	}, [asking]);
	// Focus goes back to the button that opened the dialog.
	const done = (confirmed: boolean) => {
		setAsking(false);
		opener.current?.focus();
		if (confirmed) onConfirm();
	};
	return (
		<>
			<button
				type="button"
				className="link"
				ref={opener}
				data-testid="clear-saved"
				onClick={() => setAsking(true)}
			>
				<Icon name="trash" />
				Delete saved connection info
			</button>
			{asking && (
				<dialog
					ref={ref}
					className="confirm"
					aria-labelledby="clear-saved-title"
					data-testid="clear-saved-dialog"
					onClose={() => done(false)}
				>
					<h2 id="clear-saved-title">Delete saved connection info?</h2>
					<p>This removes the {SAVED_ITEMS} saved in this browser.</p>
					<div className="confirm__actions">
						<button
							type="button"
							className="sign sign--outline"
							data-testid="clear-saved-cancel"
							onClick={() => done(false)}
						>
							Cancel
						</button>
						<button
							type="button"
							className="sign sign--danger"
							data-testid="clear-saved-confirm"
							onClick={() => done(true)}
						>
							<Icon name="trash" />
							Delete
						</button>
					</div>
				</dialog>
			)}
		</>
	);
}

/** The nickname input holds only what the user typed; a resolved profile
 * name shows through the placeholder (visible exactly while the field is
 * empty), and a typed name gets a hint that it wins over the profile. */
function NicknameField({
	nickname,
	setNickname,
}: {
	nickname: string;
	setNickname: (v: string) => void;
}) {
	const pubkey = useMoqtChatStore((s) => s.nostrPubkey);
	const profileName = useMoqtChatStore((s) =>
		s.nostrPubkey ? profileDisplayName(s.nostrProfiles[s.nostrPubkey]) : "",
	);
	const hint = nicknameHint(nickname, profileName);
	// The hint stays OUTSIDE the <label> (the CopyField structure): inside,
	// it would join the field's accessible name and be read twice on top of
	// aria-describedby.
	return (
		<div className="field">
			<span className="field__label">
				<label htmlFor="nickname">Nickname (optional)</label>
			</span>
			<input
				id="nickname"
				placeholder={nicknamePlaceholder(profileName, pubkey)}
				value={nickname}
				data-testid="nickname"
				aria-describedby={hint ? "nickname-hint" : undefined}
				onChange={(e) => setNickname(e.target.value)}
			/>
			{hint && (
				<span
					className="field__reason"
					id="nickname-hint"
					data-testid="nickname-hint"
				>
					{hint}
				</span>
			)}
		</div>
	);
}

function JoinButton({
	connecting,
	blocker,
}: {
	connecting: boolean;
	blocker: string | null;
}) {
	return (
		<>
			<button
				type="submit"
				className="sign sign--primary"
				disabled={connecting || blocker !== null}
				data-testid="connect"
			>
				{connecting && <Icon name="spinner" />}
				{connecting ? "Connecting…" : "Join"}
				{!connecting && <Icon name="chevron" />}
			</button>
			{blocker && (
				<span className="field__reason" data-testid="join-blocker">
					{blocker}
				</span>
			)}
		</>
	);
}

export function JoinScreen(
	props: Connection & {
		nickname: string;
		setNickname: (v: string) => void;
		participantId: string;
		setParticipantId: (v: string) => void;
		connecting: boolean;
		onJoin: () => void;
		onClearSaved: () => void;
		room: RoomLink | null;
		roomError: string | null;
		setRoom: (v: RoomLink) => void;
	},
) {
	const errors = [urlError(props.url), certHashError(props.certHash)].filter(
		(e) => e !== null,
	).length;
	const blocker = joinBlocker(props.room !== null, errors);
	const relay = relayLabel(props.url);
	return (
		<div className="cover">
			<div className="card">
				<h1>Join the room</h1>
				<p className="cover__lede">
					Voice, screen sharing and text over one MOQT session.
				</p>
				<LobbyStats formUrl={props.url} certHash={props.certHash} />
				<RoomPicker
					room={props.room}
					error={props.roomError}
					onRoom={props.setRoom}
					url={props.url}
				/>
				{relay && (
					<p className="caption" data-testid="relay">
						Relay: {relay}
					</p>
				)}
				<form
					className="form"
					noValidate
					onSubmit={(e) => {
						e.preventDefault();
						if (!props.connecting && !blocker) props.onJoin();
					}}
				>
					<NicknameField
						nickname={props.nickname}
						setNickname={props.setNickname}
					/>
					<SlotPicker
						participantId={props.participantId}
						setParticipantId={props.setParticipantId}
					/>
					<Advanced {...props} errors={errors} />
					<JoinButton connecting={props.connecting} blocker={blocker} />
					<ClearSaved onConfirm={props.onClearSaved} />
				</form>
			</div>
		</div>
	);
}
