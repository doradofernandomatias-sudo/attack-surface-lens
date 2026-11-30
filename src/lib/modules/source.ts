export class SourceHttpError extends Error {
  constructor(readonly status: number) {
    super(`Source returned HTTP ${status}.`);
  }
}

export async function fetchJson(url: URL, signal: AbortSignal, maxBytes: number, accept?: string): Promise<unknown> {
  const response = await fetch(url, { signal, redirect: "error", headers: accept ? { accept } : undefined });
  if (!response.ok || !response.body) {
    await response.body?.cancel();
    throw new SourceHttpError(response.status);
  }
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let output = "";
  let bytes = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      bytes += value.byteLength;
      if (bytes > maxBytes) throw new Error("Source response exceeded the size limit.");
      output += decoder.decode(value, { stream: true });
    }
    return JSON.parse(output + decoder.decode());
  } finally {
    await reader.cancel().catch(() => {});
  }
}
