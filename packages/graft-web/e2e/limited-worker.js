// The worker of the package in a browser whose quota cannot be set: writes
// fail as in the others once the files have grown by the limit.
const limit = Number(new URL(self.location.href).searchParams.get("limit"));
let used = 0;
const { write } = FileSystemSyncAccessHandle.prototype;
FileSystemSyncAccessHandle.prototype.write = function (buffer, options) {
  const growth = Math.max(0, options.at + buffer.byteLength - this.getSize());
  if (used + growth > limit) throw new DOMException("the quota is used up", "QuotaExceededError");
  used += growth;
  return write.call(this, buffer, options);
};
// Messages that arrive before the import is done would be lost.
const waiting = [];
self.onmessage = (event) => waiting.push(event);
await import("/dist/worker.js");
for (const event of waiting) self.onmessage(event);
