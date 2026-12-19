import { MAX_SCRIPT_BYTES } from "@charpy/contracts";

const PREFIX = "https://jslib.k6.io/";
const MAX_TOTAL_BYTES = MAX_SCRIPT_BYTES * 4;
const MAX_REDIRECTS = 5;

export function jslibUrl(spec: string, base?: string): string {
  // Check the raw authority too: URL normalizes explicit :443 and empty credentials.
  if (
    /\s|\\|\0/.test(spec) ||
    spec.startsWith("//") ||
    (!spec.startsWith(PREFIX) && (!base || /^[a-z][a-z0-9+.-]*:/i.test(spec)))
  ) {
    throw new Error(`Unsupported URL '${spec}'. Only ${PREFIX} modules are allowed.`);
  }
  const url = new URL(spec, base);
  if (!url.href.startsWith(PREFIX)) throw new Error(`Unsafe jslib URL '${spec}'`);
  return url.href;
}

export function createJslibLoader(signal: AbortSignal) {
  let total = 0;
  let count = 0;
  let deadline: AbortSignal | undefined;

  return async (initial: string) => {
    if (++count > 128) throw new Error("Too many jslib modules");
    deadline ??= AbortSignal.any([signal, AbortSignal.timeout(10_000)]);
    let url = initial;
    for (let redirects = 0; redirects <= MAX_REDIRECTS; redirects++) {
      const response = await fetch(url, { redirect: "manual", signal: deadline });
      const location = response.headers.get("location");
      if (!response.ok || !response.body) {
        await response.body?.cancel();
        if ([301, 302, 303, 307, 308].includes(response.status) && location) {
          url = jslibUrl(location, url);
          continue;
        }
        throw new Error(`Failed to fetch ${url} (HTTP ${response.status})`);
      }
      const chunks: Uint8Array[] = [];
      let size = 0;
      for await (const chunk of response.body) {
        size += chunk.byteLength;
        total += chunk.byteLength;
        if (size > MAX_SCRIPT_BYTES || total > MAX_TOTAL_BYTES) {
          throw new Error(
            `jslib download exceeds maximum size (${MAX_SCRIPT_BYTES} bytes per module, ${MAX_TOTAL_BYTES} total)`,
          );
        }
        chunks.push(chunk);
      }
      return { contents: Buffer.concat(chunks), pluginData: url };
    }
    throw new Error(`Too many redirects fetching ${initial}`);
  };
}
