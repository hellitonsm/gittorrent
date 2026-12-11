export const PRIVATE_MEDIA = "application/octet-stream";

export class BodyTooLarge extends Error {}

// Transfer ownership of one bounded buffer. Each source chunk is cleared before
// waiting for another one, and a failed read clears the destination as well.
export async function readPrivateBytes(stream: ReadableStream<Uint8Array>, limit: number) {
  const reader = stream.getReader();
  const bytes = new Uint8Array(limit);
  let length = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) return bytes.subarray(0, length);
      try {
        if (value.length > limit - length) throw new BodyTooLarge();
        bytes.set(value, length);
        length += value.length;
      } finally { value.fill(0); }
    }
  } catch (error) {
    bytes.fill(0);
    await reader.cancel().catch(() => {});
    throw error;
  } finally { reader.releaseLock(); }
}
