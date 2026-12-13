// RevokeCheck probe for matter.js: ask DclCertificateService whether two DACs are revoked,
// with the service pointed at the RevokeCheck mock DCL over real HTTP.
//
// Setup mirrors matter.js's own DclCrlAuthenticationTest (storage, crypto, updateInterval
// null, PAA added as a non-production certificate); only the transport differs.
//
// usage: node probe.mjs <input.json>
//   input: { base, paaDerHex, akid, issuerDnHex, revokedSerial, goodSerial }
// prints matter.js log lines, then one line: RESULT {...}
import { readFileSync } from "node:fs";
import { Bytes, Crypto, Environment, Logger, LogLevel, MockStorageService, StandardCrypto } from "@matter/general";
import { DclCertificateService } from "@matter/protocol";

const input = JSON.parse(readFileSync(process.argv[2], "utf8"));
const logs = [];
Logger.level = LogLevel.DEBUG;
for (const name of Object.keys(Logger.destinations ?? {})) {
    const dest = Logger.destinations[name];
    dest.write = (text, message) => logs.push(String(text));
}

const environment = new Environment("revokecheck");
new MockStorageService(environment);
environment.set(Crypto, new StandardCrypto());

const result = { revoked: null, good: null, errors: [] };
let service;
try {
    service = new DclCertificateService(environment, {
        updateInterval: null,
        dclConfig: { url: input.base },
        testDclConfig: { url: input.base },
        fetchGithubCertificates: false,
        fetchTestCertificates: false,
    });
    await service.construction;
    await service.addCertificate(Bytes.fromHex(input.paaDerHex), "PAA", { isProduction: false });
    for (const [key, serial] of [["revoked", input.revokedSerial], ["good", input.goodSerial]]) {
        try {
            result[key] = await service.isRevoked(input.akid, serial, input.issuerDnHex);
        } catch (e) {
            result[key] = "error";
            result.errors.push(`${key}: ${e?.constructor?.name}: ${e?.message}`);
        }
    }
} catch (e) {
    result.errors.push(`setup: ${e?.constructor?.name}: ${e?.message}`);
} finally {
    try { await service?.close(); } catch {}
}
for (const l of logs) console.log(l);
console.log("RESULT " + JSON.stringify(result));
