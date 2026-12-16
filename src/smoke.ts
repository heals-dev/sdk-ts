/** The remedy that does nothing, for `heals doctor --smoke`. */

import { BlastRadius, Domain, Reversibility, type Params, type Remedy } from "./types.js";

/**
 * The remedy `heals doctor --smoke` heals with, opt-in:
 *
 *     probe.remedy(heals.smokeNoop());
 *
 * A real heal, end to end (signal, incident, a signed step applied here,
 * verified, kept), that changes nothing in the service. It has the
 * descriptor every heals probe gives it: smoke_noop, level 0, reversible,
 * domain OPS, blast radius PROCESS. It takes no params, and its undo does
 * nothing either.
 */
export function smokeNoop(): Remedy<null> {
  return {
    name: "smoke_noop",
    description: "Do nothing: the heals doctor --smoke heal. Changes nothing.",
    validate: (params: Params) => {
      if (Object.keys(params).length > 0) {
        throw new Error("smoke_noop takes no params");
      }
    },
    apply: () => null,
    rollback: () => undefined,
    level: 0,
    reversibility: Reversibility.REVERSIBLE,
    blastRadius: BlastRadius.PROCESS,
    domain: Domain.OPS,
  };
}
