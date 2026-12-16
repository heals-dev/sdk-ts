/** Public value types: remedies, signals, and their enums. */

import type { JsonObject, JsonValue } from "@bufbuild/protobuf";
import {
  BlastRadius as PbBlastRadius,
  Domain as PbDomain,
  Reversibility as PbReversibility,
} from "./gen/heals/v1/probe_pb.js";

export type { JsonObject, JsonValue };

/** Params arrive as JSON: string keys, strings, booleans, numbers, null,
 * lists and objects. */
export type Params = Readonly<JsonObject>;

/** Whether a remedy can be undone; the policy gate uses it with the level. */
export const Reversibility = {
  /** rollback restores the previous state */
  REVERSIBLE: PbReversibility.REVERSIBLE,
  /** another action restores the effect */
  COMPENSATABLE: PbReversibility.COMPENSATABLE,
  /** can't be undone */
  FORWARD_ONLY: PbReversibility.FORWARD_ONLY,
} as const;
export type Reversibility = (typeof Reversibility)[keyof typeof Reversibility];

/** How much a remedy touches. */
export const BlastRadius = {
  PROCESS: PbBlastRadius.PROCESS,
  SUBTREE: PbBlastRadius.SUBTREE,
  APPLICATION: PbBlastRadius.APPLICATION,
  NODE: PbBlastRadius.NODE,
  EXTERNAL: PbBlastRadius.EXTERNAL,
} as const;
export type BlastRadius = (typeof BlastRadius)[keyof typeof BlastRadius];

/** Which part of the estate a remedy acts on. */
export const Domain = {
  APP: PbDomain.APP,
  INFRA: PbDomain.INFRA,
  OPS: PbDomain.OPS,
} as const;
export type Domain = (typeof Domain)[keyof typeof Domain];

/** What a remedy function gets besides its argument: an AbortSignal that
 * fires at its deadline, and the milliseconds left. JavaScript can't stop a
 * running function, so a remedy that should stop at its deadline must watch
 * the signal. */
export interface RemedyContext {
  readonly signal: AbortSignal;
  readonly deadlineMs: number;
}

/**
 * One typed action the healer may ask this service for.
 *
 * `validate` throws (or rejects) to refuse params and must change nothing.
 * `apply` acts and returns what `rollback` needs to undo it. Each may be a
 * plain or an async function.
 */
export interface Remedy<U = unknown> {
  name: string;
  description: string;
  apply: (params: Params, ctx: RemedyContext) => U | Promise<U>;
  rollback?: (undo: U, ctx: RemedyContext) => unknown;
  validate?: (params: Params, ctx: RemedyContext) => unknown;
  /** 0 to 4; default 0. */
  level?: number;
  /** Default REVERSIBLE. */
  reversibility?: Reversibility;
  /** Default PROCESS. */
  blastRadius?: BlastRadius;
  /** Default APP. */
  domain?: Domain;
}

export type Severity = "debug" | "info" | "warning" | "error" | "critical";

/** Something that went wrong, or a vital worth knowing. */
export interface Signal {
  /** crash, vital, telemetry, log, ... */
  kind: string;
  /** what reports it, e.g. "worker": a name from the code, not a client's input */
  source: string;
  /** what it is about, e.g. "orders" */
  subject?: string;
  /** default "error" */
  severity?: Severity;
  /** JSON-like, small, no secrets. NaN and ±Infinity go as the strings
   * "NaN", "Infinity" and "-Infinity"; a Uint8Array as its base64. */
  data?: Record<string, unknown>;
  /** Default now; an invalid Date, or one outside years 1 to 9999 (what a
   * protobuf Timestamp holds), goes as now too. */
  at?: Date;
}

/** Where the probe logs. Text from the healer is quoted and bounded before it
 * gets here. */
export interface Logger {
  debug(message: string): void;
  info(message: string): void;
  warn(message: string): void;
}

/** Warnings to stderr; nothing else. */
export const defaultLogger: Logger = {
  debug() {},
  info() {},
  warn(message) {
    console.warn(message);
  },
};
