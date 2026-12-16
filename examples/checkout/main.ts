// checkout is a tiny service for the heals polyglot playground, the same as
// sdk-go's examples/checkout. Its FAULT environment variable makes it
// misbehave, so heals has something to heal:
//
//   FAULT=crash    throw a few seconds after starting (a crash loop on Kubernetes)
//   FAULT=oom      allocate memory until the process is OOM-killed
//   FAULT=gateway  the payment gateway fails; every order errors until the
//                  circuit is opened (healed through the TypeScript SDK)
//   (unset)        serve /healthz and /checkout normally (on PORT, default 8080)
//
// With HEALS_HEALER set, checkout runs the heals TypeScript SDK: it reports
// payment failures as signals and registers one remedy, open_circuit, which
// sends payments to the fallback queue. HEALS_HEALER_KEY pins the healer's
// public key; without it the probe reports but runs nothing.
//
// Run from the repository root, after `pnpm run build` (Node 22.20.0 or
// later strips the types itself):
//
//   FAULT=gateway HEALS_HEALER=127.0.0.1:7443 \
//     HEALS_HEALER_KEY=../app/tools/dev/keys/healer.pub.json \
//     node examples/checkout/main.ts
import { createServer } from "node:http";
import * as heals from "@heals-dev/sdk";

/** Open when payments go to the fallback queue instead of the gateway. */
let circuit = false;

const gatewayError = new Error("payment gateway: connection refused (injected fault)");

function log(msg: string): void {
  console.log(`${new Date().toISOString()} ${msg}`);
}

/** Charges through the gateway, or queues the payment when the circuit is open. */
function pay(gatewayDown: boolean): Error | undefined {
  if (circuit) return undefined; // queued for the fallback; settled later
  return gatewayDown ? gatewayError : undefined;
}

async function startProbe(): Promise<heals.Probe | undefined> {
  const addr = process.env.HEALS_HEALER;
  if (!addr) return undefined;
  const key = process.env.HEALS_HEALER_KEY;
  const probe = new heals.Probe({ patient: "checkout", healer: addr, healerKeys: key ? [key] : [] });
  probe.remedy<boolean>({
    name: "open_circuit",
    level: 2,
    reversibility: heals.Reversibility.REVERSIBLE,
    description: "Send payments to the fallback queue instead of the gateway.",
    apply: () => {
      const was = circuit;
      circuit = true;
      log(`heals: circuit opened (was open: ${was})`);
      return was;
    },
    rollback: (undo) => {
      circuit = undo;
      log(`heals: circuit restored to open=${undo}`);
    },
  });
  await probe.start();
  return probe;
}

/** Keeps memory reachable so the process hits its memory limit. */
function leak(): void {
  const hoard: Uint8Array[] = [];
  setInterval(() => {
    const chunk = new Uint8Array(8 << 20);
    for (let i = 0; i < chunk.length; i++) chunk[i] = i & 0xff;
    hoard.push(chunk);
  }, 100);
}

const fault = process.env.FAULT ?? "";
log(`checkout starting, fault=${JSON.stringify(fault)}`);
if (fault === "crash") {
  setTimeout(() => {
    throw new Error("checkout: cannot reach the order database (injected fault)");
  }, 3000);
} else if (fault === "oom") {
  leak();
}

const gatewayDown = fault === "gateway";
const probe = await startProbe();

// Background traffic: one order every 500 ms, failures reported.
setInterval(() => {
  const err = pay(gatewayDown);
  if (err && probe) probe.crash("payments-gateway", "checkout", err);
}, 500);

const server = createServer((req, res) => {
  if (req.url === "/healthz") {
    res.end("ok\n");
  } else if (req.url === "/checkout") {
    const err = pay(gatewayDown);
    if (err) {
      res.writeHead(502, { "Content-Type": "text/plain" }).end(err.message + "\n");
    } else {
      res.end('{"status":"paid"}\n');
    }
  } else {
    res.writeHead(404).end();
  }
});
server.listen(Number(process.env.PORT || 8080));

for (const sig of ["SIGINT", "SIGTERM"] as const) {
  process.once(sig, () => {
    server.close();
    void (probe?.stop() ?? Promise.resolve()).then(() => process.exit(0));
  });
}
