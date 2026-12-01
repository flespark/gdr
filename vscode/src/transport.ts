/**
 * Transport for GDR's machine-readable API.
 *
 * DAP's `evaluate` with a `repl` context never returns command output to the
 * caller -- the adapter streams it to the debug console -- so GDR data arrives
 * through the one channel that does carry a result: a convenience function
 * whose value is a string. `$gdr_json` returns the JSON response while it fits one
 * result and a base64 chunk meta frame when it does not; this module owns both
 * command spellings, the reassembly, and the JSON schema.
 *
 * Nothing here imports `vscode`: the transport is pure so it can be unit
 * tested and driven from a plain GDB session (see `test/integration`).
 */

/// <reference types="node" />
// NOTE: this subproject keeps its own node_modules, so an editor or `tsc`
// invocation whose analysis root is the repository root would otherwise not
// resolve the Node builtins this file uses.

import { createHash } from 'node:crypto';

/** JSON schema version this client can read. */
export const GDR_SCHEMA_VERSION = 3;

export interface GdrError {
	code: string;
	message: string;
}

export interface GdrResponse {
	schema_version: number;
	ok: boolean;
	data: unknown;
	error?: GdrError;
	warnings?: string[];
	rtos?: string | null;
	rtos_version?: string | null;
	gdr_version?: string | null;
	generation?: number;
	/** Time GDR spent handling the request; lets the UI self-throttle. */
	elapsed_ms?: number;
}

export interface GdrBacktrace {
	task: string;
	address: number;
	/** Canonical ISA selected from ELF attributes and profile evidence. */
	architecture: string;
	abi: string | null;
	method: string;
	source: string;
	complete: boolean;
	stop_reason: string;
	truncated: boolean;
	max_depth: number;
	bounds: string;
	frames: Array<{
		index: number;
		pc: number;
		symbol: string | null;
		source: { fullname: string; file: string; line: number } | null;
		method: string;
	}>;
	messages: string[];
}

export interface ChunkMeta {
	kind: 'chunks';
	schema_version: number;
	total: number;
	chunk_size: number;
	sha256: string;
}

/** A `$gdr_json(operation, ...)` expression for the given operation name and arguments. */
export function evaluateExpression(operation: string, ...args: string[]): string {
	return `$gdr_json(${[operation, ...args].map(gdbString).join(', ')})`;
}

/** A `$gdr_json_chunk(index, operation, ...)` expression for one frame. */
export function chunkExpression(index: number, operation: string, ...args: string[]): string {
	return `$gdr_json_chunk(${index}, ${[operation, ...args].map(gdbString).join(', ')})`;
}

/**
 * A `$gdr_dump(path, operation, ...)` expression: write one JSON response to a file.
 *
 * The expression is evaluated in a watch context, where an adapter renders a
 * scalar result faithfully (see :func:`isArraySummary` for why a string may
 * not survive), so the answer is the byte count the caller compares against
 * the file it reads next.
 */
export function dumpExpression(path: string, operation: string, ...args: string[]): string {
	return `$gdr_dump(${[path, operation, ...args].map(gdbString).join(', ')})`;
}

/**
 * Read the byte count `$gdr_dump` answered with, or `null` for a value that is
 * not a number at all (an adapter that rendered it as something else).
 */
export function parseDumpSize(text: string): number | null {
	const trimmed = text.trim();
	if (!/^-?(?:0x[0-9a-fA-F]+|[0-9]+)$/.test(trimmed)) {
		return null;
	}
	return Number.parseInt(trimmed, trimmed.includes('0x') ? 16 : 10);
}

/**
 * Quote one argument for GDB's expression parser.
 *
 * GDR reads these with `read_cstring`, so a quote or backslash inside a name
 * would otherwise end the literal early -- object names may legitimately
 * contain both.
 */
function gdbString(value: string): string {
	return `"${value.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Parse a GDR JSON response, or return `null` for invalid responses. */
export function parseResponse(text: string): GdrResponse | null {
	let parsed: unknown;
	try {
		parsed = JSON.parse(text);
	} catch {
		return null;
	}
	if (!isRecord(parsed)) {
		return null;
	}
	const schema = parsed.schema_version;
	if (typeof schema !== 'number' || typeof parsed.ok !== 'boolean') {
		return null;
	}
	const response: GdrResponse = {
		schema_version: schema,
		ok: parsed.ok,
		data: parsed.data ?? null
	};
	const error = parsed.error;
	if (isRecord(error) && typeof error.code === 'string' && typeof error.message === 'string') {
		response.error = { code: error.code, message: error.message };
	}
	if (Array.isArray(parsed.warnings)) {
		response.warnings = parsed.warnings.filter((item): item is string => typeof item === 'string');
	}
	if (typeof parsed.rtos === 'string' || parsed.rtos === null) {
		response.rtos = parsed.rtos;
	}
	if (typeof parsed.rtos_version === 'string' || parsed.rtos_version === null) {
		response.rtos_version = parsed.rtos_version;
	}
	if (typeof parsed.gdr_version === 'string' || parsed.gdr_version === null) {
		response.gdr_version = parsed.gdr_version;
	}
	if (typeof parsed.generation === 'number') {
		response.generation = parsed.generation;
	}
	return response;
}

/** Parse a chunk meta frame, or `null` when the text is an inline JSON response. */
export function parseChunkMeta(text: string): ChunkMeta | null {
	let parsed: unknown;
	try {
		parsed = JSON.parse(text);
	} catch {
		return null;
	}
	if (!isRecord(parsed) || parsed.kind !== 'chunks') {
		return null;
	}
	if (
		typeof parsed.total !== 'number' ||
		typeof parsed.chunk_size !== 'number' ||
		typeof parsed.sha256 !== 'string'
	) {
		return null;
	}
	return {
		kind: 'chunks',
		schema_version: typeof parsed.schema_version === 'number' ? parsed.schema_version : 0,
		total: parsed.total,
		chunk_size: parsed.chunk_size,
		sha256: parsed.sha256
	};
}

/**
 * Reassemble the frames of one transfer and verify the checksum.
 *
 * Throws on a mismatch rather than returning a mixed payload: the frames come
 * from one frozen GDR snapshot, so a checksum failure means the transfer was
 * truncated or spliced, which the caller must not render as data.
 */
export function reassembleChunks(meta: ChunkMeta, slices: string[]): string {
	const payload = Buffer.from(slices.join(''), 'base64').toString('utf8');
	const actual = createHash('sha256').update(payload, 'utf8').digest('hex');
	if (actual !== meta.sha256) {
		throw new Error(
			`GDR chunk checksum mismatch (expected ${meta.sha256}, got ${actual}); ` +
				`the transfer was truncated or spliced`
		);
	}
	return payload;
}

export type TransportPlan =
	| { kind: 'inline'; payload: string }
	| { kind: 'chunked'; meta: ChunkMeta }
	| { kind: 'invalid'; payload: string };

/**
 * True when `evaluate` answered with the MI summary of an array.
 *
 * cortex-debug resolves an `evaluate` through an MI variable object, whose
 * value for the `char[N]` a GDB convenience function returns is only the
 * element count (`[405]`) -- the string itself never leaves GDB, so the caller
 * must read the payload another way instead of parsing that summary.
 */
export function isArraySummary(payload: string): boolean {
	return /^\[-?\d+\]$/.test(payload.trim());
}

/** Classify one `$gdr_json` result: an inline JSON response or a chunked transfer. */
export function transportPlan(text: string): TransportPlan {
	const meta = parseChunkMeta(text);
	if (meta !== null) {
		return { kind: 'chunked', meta };
	}
	if (parseResponse(text) !== null) {
		return { kind: 'inline', payload: text };
	}
	return { kind: 'invalid', payload: text };
}

/** A one-line failure message for the UI, including GDR's code. */
export function describeFailure(response: GdrResponse): string {
	if (!response.error) {
		return 'GDR reported a failure without a code';
	}
	return `${response.error.code}: ${response.error.message}`;
}
