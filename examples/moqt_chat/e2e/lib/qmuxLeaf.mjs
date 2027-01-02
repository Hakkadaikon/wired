// One self-signed ECDSA P-256 leaf for the QMux scenarios (s38..s40),
// SAN localhost and one IP address, 10 days: short enough for WebTransport to pin it by hash
// (serverCertificateHashes needs validity <= 14 days), and its SPKI sha-256
// is what Chrome's --ignore-certificate-errors-spki-list takes so the
// wss:// QMux dial — which cannot pin by hash — trusts the hub. The keys
// stay in the run's temp dir and go with the process.

import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";

/** @returns {{serverArgs: string[], spkiFlag: string}} the hub's
 * --cert/--key argv and the Chrome switch trusting the leaf's SPKI. */
export function makeQmuxLeaf(tag, ip = "127.0.0.1") {
	const dir = mkdtempSync(path.join(os.tmpdir(), `${tag}-pki-`));
	process.on("exit", () => rmSync(dir, { recursive: true, force: true }));
	process.on("SIGINT", () => process.exit(130));
	process.on("SIGTERM", () => process.exit(143));
	const cert = path.join(dir, "leaf.pem");
	const key = path.join(dir, "leaf.key");
	execFileSync(
		"openssl",
		[
			...["req", "-x509", "-newkey", "ec", "-pkeyopt"],
			...["ec_paramgen_curve:prime256v1", "-nodes", "-days", "10"],
			...["-subj", "/CN=localhost", "-sha256"],
			...["-addext", `subjectAltName=DNS:localhost,IP:${ip}`],
			...["-keyout", key, "-out", cert],
		],
		{ stdio: "ignore" },
	);
	// base64(sha256(SubjectPublicKeyInfo DER)), the flag's format.
	const spki = execFileSync(
		"sh",
		[
			"-c",
			`openssl x509 -in "$0" -pubkey -noout | ` +
				"openssl pkey -pubin -outform der | " +
				"openssl dgst -sha256 -binary | openssl base64",
			cert,
		],
		{ encoding: "utf8" },
	).trim();
	return {
		serverArgs: ["--cert", cert, "--key", key],
		spkiFlag: `--ignore-certificate-errors-spki-list=${spki}`,
	};
}
