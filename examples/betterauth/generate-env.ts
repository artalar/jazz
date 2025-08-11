import * as fs from "fs";
import { createWorkerAccount } from "jazz-run/createWorkerAccount";

if (fs.existsSync(".env")) {
  process.exit(0);
}

async function main() {
  const account = await createWorkerAccount({
    name: "betterauth-worker",
    peer: "wss://cloud.jazz.tools/?key=betterauth-example@garden.co",
  });

  fs.writeFileSync(
    ".env",
    `
JAZZ_WORKER_ACCOUNT=${account.accountID}
JAZZ_WORKER_SECRET=${account.agentSecret}
BETTER_AUTH_SECRET=${Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("hex")}
`,
  );

  process.exit(0);
}

main();
