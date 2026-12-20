"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.PROBE_CONCURRENCY = void 0;
exports.withTimeout = withTimeout;
exports.mapPool = mapPool;
/** Rejects if `promise` has not settled within `ms`. The underlying work is abandoned, not cancelled. */
function withTimeout(promise, ms, message = `timed out after ${ms}ms`) {
    let timer;
    const timeout = new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(message)), ms); });
    return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}
/** Concurrent HTTP probes per check. */
exports.PROBE_CONCURRENCY = 6;
/** `items.map(fn)` with at most `limit` calls in flight; results keep the order of `items`. */
async function mapPool(items, limit, fn) {
    const out = new Array(items.length);
    let next = 0;
    const worker = async () => {
        while (next < items.length) {
            const i = next++;
            out[i] = await fn(items[i]);
        }
    };
    await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
    return out;
}
