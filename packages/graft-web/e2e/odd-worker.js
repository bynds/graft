// The worker of the package in a browser that is made odd by the URL:
// - `limit`: writes fail once the files have grown by it, for browsers whose
//   quota cannot be set
// - `without`: an API that is missing, `locks` or `files`
const parameters = new URL(self.location.href).searchParams;

const limit = Number(parameters.get("limit") ?? Infinity);
let used = 0;
const { write } = FileSystemSyncAccessHandle.prototype;
FileSystemSyncAccessHandle.prototype.write = function (buffer, options) {
  const growth = Math.max(0, options.at + buffer.byteLength - this.getSize());
  if (used + growth > limit) throw new DOMException("the quota is used up", "QuotaExceededError");
  used += growth;
  return write.call(this, buffer, options);
};
if (parameters.get("without") === "locks") {
  Object.defineProperty(navigator, "locks", { value: undefined });
}
if (parameters.get("without") === "files") {
  delete FileSystemFileHandle.prototype.createSyncAccessHandle;
}

// Messages that arrive before the import is done would be lost.
const waiting = [];
self.onmessage = (event) => waiting.push(event);
await import("/dist/worker.js");
for (const event of waiting) self.onmessage(event);
