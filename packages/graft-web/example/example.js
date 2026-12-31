import { Graft, GraftError, PAGE_SIZE } from "../dist/index.js";

const element = (id) => document.getElementById(id);
const status = (text) => (element("status").textContent = text);

let graft;
let volume;

/** Pages are raw bytes. This one holds a length and UTF-8 text. */
function encode(text) {
  const page = new Uint8Array(PAGE_SIZE);
  const { read, written } = new TextEncoder().encodeInto(text, page.subarray(2));
  if (read < text.length) throw new Error("The note does not fit in a page.");
  new DataView(page.buffer).setUint16(0, written);
  return page;
}

function decode(page) {
  const length = new DataView(page.buffer, page.byteOffset).getUint16(0);
  return new TextDecoder().decode(page.subarray(2, 2 + length));
}

async function show() {
  const { pages } = await graft.read(volume.vid, [1]);
  element("note").value = decode(pages[0]);
  const { text } = await graft.status(volume.vid);
  status(`Log ${volume.log}\n${text}`);
}

/** Runs an action and shows what went wrong. */
const run = (action) => async (event) => {
  event.preventDefault();
  try {
    await action();
    await show();
  } catch (error) {
    status(error instanceof GraftError ? `${error.code}: ${error.message}` : `${error}`);
  }
};

element("settings").onsubmit = run(async () => {
  const { endpoint, region, bucket, log, credentials, signer } = Object.fromEntries(
    new FormData(element("settings")),
  );
  if (signer.size > 16384) throw new Error("Expected a gs1 key file.");
  const signingKey = signer.size ? new Uint8Array(await signer.arrayBuffer()) : undefined;
  await graft?.close();
  graft = await Graft.open({
    name: "example",
    signingKey,
    remote: endpoint ? { type: "s3", endpoint, region, bucket } : { type: "memory" },
    // A real page asks its own server for new ones each time.
    credentials: async () => JSON.parse(credentials),
  });
  volume = await graft.openVolume(log ? { log } : { tag: "note" });
  const readOnly = Boolean(endpoint || log) && !signingKey;
  element("note").disabled = false;
  element("note").readOnly = readOnly;
  element("save").disabled = readOnly;
  element("push").disabled = !endpoint || !signingKey;
  element("pull").disabled = !endpoint;
});
element("save").onclick = run(() =>
  graft.write(volume.vid, [{ page: 1, data: encode(element("note").value) }]),
);
element("push").onclick = run(() => graft.push(volume.vid));
element("pull").onclick = run(() => graft.pull(volume.vid));
