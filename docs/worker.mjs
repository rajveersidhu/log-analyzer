import { decodeLog, parseAuthLog } from "./analysis.mjs";

self.addEventListener("message", async ({ data }) => {
  try {
    const bytes = data.input instanceof Blob ? await data.input.arrayBuffer() : new TextEncoder().encode(data.input);
    self.postMessage({ id: data.id, name: data.name, ...parseAuthLog(decodeLog(bytes)) });
  } catch (error) {
    self.postMessage({ id: data.id, error: error.message });
  }
});
