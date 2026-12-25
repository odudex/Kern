const DATA_ROOT = "/data";
const SIZE_KEY = "kern-web-scale";
const RESOLUTION_KEY = "kern-web-resolution";
const RESOLUTIONS = [
  {id: "720x720", width: 720, height: 720, label: "720×720"},
  {id: "320x480", width: 320, height: 480, label: "320×480"},
  {id: "720x1280", width: 720, height: 1280, label: "720×1280"},
  {id: "480x800", width: 480, height: 800, label: "480×800"},
  {id: "1024x600", width: 1024, height: 600, label: "1024×600"},
];

const status = document.getElementById("status");
const panelWrap = document.getElementById("panel-wrap");
const canvas = document.getElementById("canvas");
const cameraVideo = document.getElementById("camera");

function makeStore(root, prefix) {
  return {
    root,
    here: "",
    pathEl: document.getElementById(prefix + "-path"),
    listEl: document.getElementById(prefix + "-list"),
    errorEl: document.getElementById(prefix + "-error"),
    dropEl: document.getElementById(prefix + "-drop"),
    nameInput: document.getElementById(prefix + "-name"),
    editor: document.getElementById(prefix + "-editor"),
    editorName: document.getElementById(prefix + "-editor-name"),
    editorText: document.getElementById(prefix + "-text"),
    nvsPanel: document.getElementById(prefix + "-nvs"),
    nvsRows: document.getElementById(prefix + "-nvs-rows"),
    editingPath: "",
    editorDirty: false,
    nvsOpen: false,
    nvsSnapshot: "",
  };
}

const NVS_MAX_KEY_LEN = 15;
const NVS_TYPES = [
  {id: 1, name: "u8"},
  {id: 2, name: "u16"},
  {id: 3, name: "blob"},
];
const NVS_BIN_ICON = '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M6 2h4l1 1h3v1H2V3h3l1-1zm-2 3h8l-.7 9H4.7L4 5zm2.2 1.5.3 6h1.1l-.2-6H6.2zm2.5 0-.2 6h1.1l.3-6H8.7z" fill="currentColor"/></svg>';

const dataStore = makeStore(DATA_ROOT, "data");

let Module = null;
let persistTimer = 0;
let scale = loadScale();
let resolution = loadResolution();
let cameraStream = null;
let cameraWanted = false;
let cameraFailed = false;
let cameraBusy = false;
let cameraTimer = 0;
const cameraCanvas = document.createElement("canvas");

function showStatus(text) {
  status.textContent = text || "";
}

function loadScale() {
  const saved = Number(localStorage.getItem(SIZE_KEY));
  return Number.isFinite(saved) && saved >= 0.5 && saved <= 1.8 ? saved : 1;
}

function loadResolution() {
  const saved = localStorage.getItem(RESOLUTION_KEY);
  return RESOLUTIONS.find((item) => item.id === saved) || RESOLUTIONS[0];
}

function applyScale() {
  panelWrap.style.width = Math.round(resolution.width * scale) + "px";
  panelWrap.style.aspectRatio = resolution.width + " / " + resolution.height;
  document.getElementById("size-label").textContent = Math.round(scale * 100) + "%";
  document.getElementById("size-note").textContent = "The picture uses the selected resolution. The current size is " + resolution.label + ".";
}

function setScale(next) {
  scale = Math.round(Math.min(1.8, Math.max(0.5, next)) * 100) / 100;
  localStorage.setItem(SIZE_KEY, String(scale));
  applyScale();
}

applyScale();
document.getElementById("smaller").addEventListener("click", () => setScale(scale - 0.05));
document.getElementById("larger").addEventListener("click", () => setScale(scale + 0.05));
document.getElementById("size-label").addEventListener("click", () => setScale(1));

function setCardOpen(toggleId, panelId, open) {
  const panel = document.getElementById(panelId);
  const button = document.getElementById(toggleId);
  panel.classList.toggle("collapsed", !open);
  button.setAttribute("aria-expanded", open ? "true" : "false");
}

document.getElementById("about-toggle").addEventListener("click", () => {
  setCardOpen("about-toggle", "about-panel", document.getElementById("about-panel").classList.contains("collapsed"));
});
document.getElementById("data-toggle").addEventListener("click", () => {
  setCardOpen("data-toggle", "data-panel", document.getElementById("data-panel").classList.contains("collapsed"));
});
document.getElementById("params-toggle").addEventListener("click", () => {
  setCardOpen("params-toggle", "params-panel", document.getElementById("params-panel").classList.contains("collapsed"));
});

const resolutionSelect = document.getElementById("params-resolution");
for (const item of RESOLUTIONS) {
  const option = document.createElement("option");
  option.value = item.id;
  option.textContent = item.label;
  resolutionSelect.append(option);
}
resolutionSelect.value = resolution.id;

document.getElementById("params-save").addEventListener("click", async () => {
  localStorage.setItem(RESOLUTION_KEY, resolutionSelect.value);
  try {
    await persist();
  } catch (err) {}
  location.reload();
});

function assetUrl(path) {
  return new URL(path, document.baseURI).href;
}

function loadKernScript() {
  return new Promise((resolve, reject) => {
    const script = document.createElement("script");
    script.src = assetUrl("generated/" + resolution.id + "/kern.js");
    script.onload = () => resolve();
    script.onerror = () => reject(new Error("The emulator build for " + resolution.label + " is missing. Run web_emulator/build.sh, then reload."));
    document.body.appendChild(script);
  });
}

function safeName(name) {
  return !!name && name !== "." && name !== ".." && !name.includes("/") && !name.includes("\\") && !name.includes("\0");
}

function joinPath(dir, name) {
  return dir ? dir + "/" + name : name;
}

function fsPath(store, rel) {
  return rel ? store.root + "/" + rel : store.root;
}

function errorText(err) {
  if (!err) return "Unknown error.";
  if (typeof err === "string") return err;
  if (err.message) return String(err.message);
  if (typeof err.errno === "number") return "Filesystem error " + err.errno + ".";
  return "The operation failed.";
}

function setStoreError(store, text, notice) {
  store.errorEl.classList.toggle("notice", !!notice);
  store.errorEl.textContent = text || "";
}

function syncfs(populate) {
  return new Promise((resolve, reject) => {
    Module.FS.syncfs(populate, (err) => (err ? reject(err) : resolve()));
  });
}

function schedulePersist() {
  clearTimeout(persistTimer);
  persistTimer = setTimeout(() => {
    persist().catch((err) => setStoreError(dataStore, errorText(err)));
  }, 250);
}

async function persist() {
  if (!Module) return;
  flushEditor(dataStore);
  await syncfs(false);
  renderStore(dataStore);
}

function listDir(store, rel) {
  const path = fsPath(store, rel);
  let names = [];
  try {
    names = Module.FS.readdir(path).filter((name) => name !== "." && name !== "..");
  } catch (err) {
    return [];
  }
  return names.map((name) => {
    const child = path + "/" + name;
    let isDir = false;
    try {
      isDir = Module.FS.isDir(Module.FS.stat(child).mode);
    } catch (err) {
      isDir = false;
    }
    return {name, isDir};
  }).sort((a, b) => Number(b.isDir) - Number(a.isDir) || a.name.localeCompare(b.name));
}

function isProtectedFolder(rel, isDir) {
  return isDir && !!rel && !rel.includes("/");
}

function renderStore(store) {
  if (!Module) return;
  store.pathEl.replaceChildren();
  const root = document.createElement("button");
  root.type = "button";
  root.className = "root";
  root.textContent = DATA_ROOT;
  root.addEventListener("click", () => {
    store.here = "";
    renderStore(store);
  });
  store.pathEl.append(root);
  const parts = store.here ? store.here.split("/") : [];
  parts.forEach((part, index) => {
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = part;
    button.addEventListener("click", () => {
      store.here = parts.slice(0, index + 1).join("/");
      renderStore(store);
    });
    store.pathEl.append(button);
  });

  store.listEl.replaceChildren();
  const entries = listDir(store, store.here);
  if (!entries.length) {
    const empty = document.createElement("li");
    empty.className = "empty";
    empty.textContent = "This folder is empty.";
    store.listEl.append(empty);
    syncEditor(store);
    return;
  }
  for (const entry of entries) {
    const item = document.createElement("li");
    const open = document.createElement("button");
    open.type = "button";
    open.className = entry.isDir ? "enter" : "file";
    if (!entry.isDir && joinPath(store.here, entry.name) === store.editingPath) open.classList.add("open");
    open.textContent = entry.isDir ? entry.name + "/" : entry.name;
    open.addEventListener("click", () => {
      if (entry.isDir) {
        store.here = joinPath(store.here, entry.name);
        renderStore(store);
      } else {
        openFile(store, joinPath(store.here, entry.name));
      }
    });
    const actions = document.createElement("div");
    actions.className = "row-actions";
    if (!entry.isDir) {
      const download = document.createElement("button");
      download.type = "button";
      download.className = "download";
      download.textContent = "Download";
      download.addEventListener("click", () => downloadFile(store, joinPath(store.here, entry.name)));
      actions.append(download);
    }
    const rel = joinPath(store.here, entry.name);
    if (!isProtectedFolder(rel, entry.isDir)) {
      const remove = document.createElement("button");
      remove.type = "button";
      remove.className = "delete";
      remove.textContent = "Delete";
      remove.addEventListener("click", () => deleteEntry(store, rel, entry.isDir));
      actions.append(remove);
    }
    item.append(open, actions);
    store.listEl.append(item);
  }
  syncEditor(store);
}

function isTextByte(byte) {
  return byte === 9 || byte === 10 || byte === 13 || (byte >= 32 && byte < 127);
}

function asciiText(bytes) {
  for (let i = 0; i < bytes.length; i++) {
    if (!isTextByte(bytes[i])) return null;
  }
  return new TextDecoder("utf-8").decode(bytes);
}

function isNvsFile(rel) {
  return /\.nvs$/i.test(rel.split("/").pop() || "");
}

function bytesToHex(bytes) {
  return [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function hexToBytes(text) {
  const hex = text.replace(/\s+/g, "");
  if (hex.length % 2) throw new Error("A blob value must have an even number of hex digits.");
  if (!/^[0-9a-fA-F]*$/.test(hex)) throw new Error("A blob value must be hex.");
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return bytes;
}

function parseNvs(bytes) {
  const entries = [];
  let offset = 0;
  while (offset < bytes.length) {
    const keyLen = bytes[offset++];
    if (keyLen === 0 || keyLen > NVS_MAX_KEY_LEN) throw new Error("This NVS file is not valid.");
    if (offset + keyLen + 3 > bytes.length) throw new Error("This NVS file is not valid.");
    const keyBytes = bytes.subarray(offset, offset + keyLen);
    offset += keyLen;
    const type = bytes[offset++];
    const valueLen = bytes[offset] | (bytes[offset + 1] << 8);
    offset += 2;
    if (offset + valueLen > bytes.length) throw new Error("This NVS file is not valid.");
    const value = bytes.subarray(offset, offset + valueLen);
    offset += valueLen;
    entries.push({
      key: new TextDecoder("utf-8").decode(keyBytes),
      type,
      value: nvsDisplayValue(type, value),
    });
  }
  return entries;
}

function nvsDisplayValue(type, value) {
  if (type === 1 && value.length === 1) return String(value[0]);
  if (type === 2 && value.length === 2) return String(value[0] | (value[1] << 8));
  return bytesToHex(value);
}

function encodeNvs(entries) {
  const parts = [];
  let size = 0;
  for (const entry of entries) {
    const keyBytes = new TextEncoder().encode(entry.key);
    if (!entry.key || keyBytes.length > NVS_MAX_KEY_LEN) throw new Error("A key must be 1 to 15 bytes.");
    const type = Number(entry.type);
    let value;
    if (type === 1) {
      const number = Number(entry.value);
      if (!Number.isInteger(number) || number < 0 || number > 255) throw new Error("A u8 value must be 0 to 255.");
      value = Uint8Array.of(number);
    } else if (type === 2) {
      const number = Number(entry.value);
      if (!Number.isInteger(number) || number < 0 || number > 65535) throw new Error("A u16 value must be 0 to 65535.");
      value = Uint8Array.of(number & 0xff, number >> 8);
    } else if (type === 3) {
      value = hexToBytes(entry.value);
    } else {
      throw new Error("A type must be u8, u16, or blob.");
    }
    if (value.length > 65535) throw new Error("A value is too long.");
    const row = new Uint8Array(1 + keyBytes.length + 1 + 2 + value.length);
    row[0] = keyBytes.length;
    row.set(keyBytes, 1);
    row[1 + keyBytes.length] = type;
    row[2 + keyBytes.length] = value.length & 0xff;
    row[3 + keyBytes.length] = value.length >> 8;
    row.set(value, 4 + keyBytes.length);
    parts.push(row);
    size += row.length;
  }
  const out = new Uint8Array(size);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function collectNvsRows(store) {
  return [...store.nvsRows.querySelectorAll("tr")].map((row) => ({
    key: row.querySelector(".nvs-key").value,
    type: Number(row.querySelector(".nvs-type").value),
    value: row.querySelector(".nvs-value").value,
  }));
}

function renderNvsTable(store, entries) {
  store.nvsRows.replaceChildren();
  for (const entry of entries) {
    const row = document.createElement("tr");
    const keyCell = document.createElement("td");
    const key = document.createElement("input");
    key.className = "nvs-key";
    key.value = entry.key;
    key.maxLength = NVS_MAX_KEY_LEN;
    key.spellcheck = false;
    key.autocomplete = "off";
    keyCell.append(key);
    const typeCell = document.createElement("td");
    const type = document.createElement("select");
    type.className = "nvs-type";
    for (const item of NVS_TYPES) {
      const option = document.createElement("option");
      option.value = String(item.id);
      option.textContent = item.name;
      type.append(option);
    }
    type.value = String(NVS_TYPES.some((item) => item.id === entry.type) ? entry.type : 3);
    typeCell.append(type);
    const valueCell = document.createElement("td");
    const value = document.createElement("textarea");
    value.className = "nvs-value";
    value.rows = entry.type === 3 ? 3 : 1;
    value.value = entry.value;
    value.spellcheck = false;
    value.autocomplete = "off";
    value.setAttribute("autocapitalize", "off");
    value.setAttribute("autocorrect", "off");
    valueCell.append(value);
    const actionCell = document.createElement("td");
    const remove = document.createElement("button");
    remove.type = "button";
    remove.className = "bin";
    remove.title = "Delete";
    remove.setAttribute("aria-label", "Delete");
    remove.innerHTML = NVS_BIN_ICON;
    remove.addEventListener("click", () => {
      const rows = collectNvsRows(store);
      const index = [...store.nvsRows.children].indexOf(row);
      rows.splice(index, 1);
      store.editorDirty = true;
      renderNvsTable(store, rows);
    });
    actionCell.append(remove);
    row.append(keyCell, typeCell, valueCell, actionCell);
    store.nvsRows.append(row);
  }
}

function showTextEditor(store) {
  store.nvsOpen = false;
  store.editorText.hidden = false;
  store.nvsPanel.hidden = true;
}

function showNvsEditor(store, bytes) {
  const entries = parseNvs(bytes);
  store.nvsOpen = true;
  store.nvsSnapshot = bytesToHex(bytes);
  store.editorText.hidden = true;
  store.editorText.value = "";
  store.nvsPanel.hidden = false;
  renderNvsTable(store, entries);
}

function closeEditor(store) {
  store.editingPath = "";
  store.editorDirty = false;
  store.nvsOpen = false;
  store.nvsSnapshot = "";
  store.editor.hidden = true;
  store.editorName.textContent = "";
  store.editorText.value = "";
  store.editorText.hidden = false;
  store.nvsPanel.hidden = true;
  store.nvsRows.replaceChildren();
}

function flushEditor(store) {
  if (!store.editingPath || !Module || store.nvsOpen) return;
  if (!store.editorDirty && document.activeElement !== store.editorText) return;
  try {
    Module.FS.writeFile(fsPath(store, store.editingPath), store.editorText.value);
    store.editorDirty = false;
  } catch (err) {
    closeEditor(store);
  }
}

function nvsEditorBusy(store) {
  return store.nvsOpen && store.editorDirty;
}

function syncEditor(store) {
  if (!store.editingPath || !Module) return;
  let bytes;
  try {
    bytes = Module.FS.readFile(fsPath(store, store.editingPath));
  } catch (err) {
    closeEditor(store);
    return;
  }
  if (store.nvsOpen) {
    store.editor.hidden = false;
    store.editorName.textContent = fsPath(store, store.editingPath);
    if (store.editorDirty) return;
    if (store.nvsPanel.contains(document.activeElement)) return;
    const snapshot = bytesToHex(bytes);
    if (snapshot === store.nvsSnapshot) return;
    try {
      showNvsEditor(store, bytes);
    } catch (err) {
      closeEditor(store);
      setStoreError(store, errorText(err));
    }
    return;
  }
  const text = asciiText(bytes);
  if (text === null) {
    closeEditor(store);
    return;
  }
  store.editor.hidden = false;
  store.editorName.textContent = fsPath(store, store.editingPath);
  if (document.activeElement === store.editorText) flushEditor(store);
  else if (store.editorText.value !== text) store.editorText.value = text;
}

function openFile(store, rel) {
  if (nvsEditorBusy(store) && store.editingPath !== rel) {
    setStoreError(store, "Save or cancel the NVS changes first.");
    return;
  }
  if (store.editingPath === rel) {
    if (nvsEditorBusy(store)) return;
    flushEditor(store);
    closeEditor(store);
    renderStore(store);
    return;
  }
  flushEditor(store);
  let bytes;
  try {
    bytes = Module.FS.readFile(fsPath(store, rel));
  } catch (err) {
    setStoreError(store, errorText(err));
    return;
  }
  if (isNvsFile(rel)) {
    try {
      setStoreError(store, "");
      store.editingPath = rel;
      store.editorDirty = false;
      store.editor.hidden = false;
      store.editorName.textContent = fsPath(store, rel);
      showNvsEditor(store, bytes);
      renderStore(store);
    } catch (err) {
      closeEditor(store);
      setStoreError(store, errorText(err));
    }
    return;
  }
  const text = asciiText(bytes);
  if (text === null) {
    downloadFile(store, rel);
    setStoreError(store, "Downloading a binary file.", true);
    return;
  }
  setStoreError(store, "");
  store.editingPath = rel;
  store.editorDirty = false;
  store.editor.hidden = false;
  store.editorName.textContent = fsPath(store, rel);
  showTextEditor(store);
  store.editorText.value = text;
  renderStore(store);
  store.editorText.focus();
}

async function saveNvsEditor(store) {
  if (!store.nvsOpen || !store.editingPath || !Module) return;
  try {
    const entries = collectNvsRows(store);
    const keys = new Set();
    for (const entry of entries) {
      if (keys.has(entry.key)) throw new Error("Each key can appear only once.");
      keys.add(entry.key);
    }
    const bytes = encodeNvs(entries);
    Module.FS.writeFile(fsPath(store, store.editingPath), bytes);
    store.editorDirty = false;
    store.nvsSnapshot = bytesToHex(bytes);
    await persist();
    location.reload();
  } catch (err) {
    setStoreError(store, errorText(err));
  }
}

function cancelNvsEditor(store) {
  if (!store.nvsOpen) return;
  closeEditor(store);
  setStoreError(store, "");
  renderStore(store);
}

function downloadFile(store, rel) {
  const data = Module.FS.readFile(fsPath(store, rel));
  const blob = new Blob([data]);
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = rel.split("/").pop();
  link.click();
  URL.revokeObjectURL(url);
}

function deleteTree(path) {
  const stat = Module.FS.stat(path);
  if (Module.FS.isDir(stat.mode)) {
    for (const name of Module.FS.readdir(path)) {
      if (name === "." || name === "..") continue;
      deleteTree(path + "/" + name);
    }
    Module.FS.rmdir(path);
  } else {
    Module.FS.unlink(path);
  }
}

function clearDir(path) {
  for (const name of Module.FS.readdir(path)) {
    if (name === "." || name === "..") continue;
    deleteTree(path + "/" + name);
  }
}

function initData() {
  ensureDir(DATA_ROOT);
  clearDir(DATA_ROOT);
  ensureDir(DATA_ROOT + "/nvs");
  ensureDir(DATA_ROOT + "/spiffs");
  ensureDir(DATA_ROOT + "/sdcard/kern/mnemonics");
  ensureDir(DATA_ROOT + "/sdcard/kern/descriptors");
}

function deleteEntry(store, rel, isDir) {
  if (isProtectedFolder(rel, isDir)) {
    setStoreError(store, "That folder cannot be deleted.");
    return;
  }
  try {
    deleteTree(fsPath(store, rel));
    if (store.editingPath === rel || (isDir && store.editingPath.startsWith(rel + "/"))) closeEditor(store);
    setStoreError(store, isDir ? "Folder deleted." : "File deleted.", true);
    schedulePersist();
    renderStore(store);
  } catch (err) {
    setStoreError(store, errorText(err));
  }
}

function ensureDir(path) {
  const parts = path.split("/").filter(Boolean);
  let current = "";
  for (const part of parts) {
    current += "/" + part;
    try {
      Module.FS.mkdir(current);
    } catch (err) {
      if (!Module.FS.analyzePath(current).exists) throw err;
    }
  }
}

async function writeUpload(store, file, relDir) {
  const name = file.name.split("/").pop();
  if (!safeName(name)) throw new Error("That file name is not allowed.");
  const dest = fsPath(store, joinPath(relDir, name));
  const bytes = new Uint8Array(await file.arrayBuffer());
  Module.FS.writeFile(dest, bytes);
}

function bindStore(store, prefix) {
  document.getElementById(prefix + "-new-folder").addEventListener("click", () => {
    const name = store.nameInput.value.trim();
    if (!safeName(name)) {
      setStoreError(store, "Enter a folder name.");
      return;
    }
    try {
      Module.FS.mkdir(fsPath(store, joinPath(store.here, name)));
      store.nameInput.value = "";
      setStoreError(store, "");
      schedulePersist();
      renderStore(store);
    } catch (err) {
      setStoreError(store, errorText(err));
    }
  });

  document.getElementById(prefix + "-new-file").addEventListener("click", () => {
    const name = store.nameInput.value.trim();
    if (!safeName(name)) {
      setStoreError(store, "Enter a file name.");
      return;
    }
    try {
      const rel = joinPath(store.here, name);
      Module.FS.writeFile(fsPath(store, rel), "");
      store.nameInput.value = "";
      setStoreError(store, "");
      schedulePersist();
      openFile(store, rel);
    } catch (err) {
      setStoreError(store, errorText(err));
    }
  });

  document.getElementById(prefix + "-files").addEventListener("change", async (event) => {
    const files = [...event.target.files];
    event.target.value = "";
    try {
      for (const file of files) await writeUpload(store, file, store.here);
      setStoreError(store, files.length ? "Files added." : "", true);
      schedulePersist();
      renderStore(store);
    } catch (err) {
      setStoreError(store, errorText(err));
    }
  });

  document.getElementById(prefix + "-new").addEventListener("submit", (event) => {
    event.preventDefault();
  });

  store.editorText.addEventListener("input", () => {
    store.editorDirty = true;
    flushEditor(store);
    schedulePersist();
  });

  store.nvsPanel.addEventListener("input", () => {
    if (store.nvsOpen) store.editorDirty = true;
  });
  store.nvsPanel.addEventListener("change", () => {
    if (store.nvsOpen) store.editorDirty = true;
  });
  document.getElementById(prefix + "-nvs-add").addEventListener("click", () => {
    if (!store.nvsOpen) return;
    const rows = collectNvsRows(store);
    rows.push({key: "", type: 1, value: "0"});
    store.editorDirty = true;
    renderNvsTable(store, rows);
    const last = store.nvsRows.querySelector("tr:last-child .nvs-key");
    if (last) last.focus();
  });
  document.getElementById(prefix + "-nvs-save").addEventListener("click", () => {
    saveNvsEditor(store);
  });
  document.getElementById(prefix + "-nvs-cancel").addEventListener("click", () => {
    cancelNvsEditor(store);
  });

  bindDrop(store.dropEl, async (files) => {
    try {
      for (const file of files) await writeUpload(store, file, store.here);
      setStoreError(store, files.length ? "Files added." : "", true);
      schedulePersist();
      renderStore(store);
    } catch (err) {
      setStoreError(store, errorText(err));
    }
  });
}

function isTypingTarget(target) {
  return target instanceof Element && !!target.closest("input, textarea, select, [contenteditable='true']");
}

function keepPageKeys(event) {
  if (isTypingTarget(event.target)) event.stopPropagation();
}

document.addEventListener("keydown", keepPageKeys);
document.addEventListener("keyup", keepPageKeys);
document.addEventListener("keypress", keepPageKeys);

canvas.addEventListener("pointerdown", () => {
  canvas.focus();
  primeCamera();
});

function bindDrop(element, onFiles) {
  element.addEventListener("dragover", (event) => {
    event.preventDefault();
    element.classList.add("over");
  });
  element.addEventListener("dragleave", () => element.classList.remove("over"));
  element.addEventListener("drop", (event) => {
    event.preventDefault();
    element.classList.remove("over");
    onFiles([...event.dataTransfer.files]);
  });
}

bindStore(dataStore, "data");

function stopCamera() {
  cameraWanted = false;
  if (cameraStream) {
    for (const track of cameraStream.getTracks()) track.stop();
    cameraStream = null;
  }
  cameraVideo.srcObject = null;
}

async function openCamera() {
  if (cameraStream) return true;
  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
    throw new Error("This browser cannot open a camera.");
  }
  const attempts = [
    {audio: false, video: {facingMode: {ideal: "environment"}, width: {ideal: 1280}, height: {ideal: 720}}},
    {audio: false, video: true},
  ];
  let lastError = null;
  for (const constraints of attempts) {
    try {
      cameraStream = await navigator.mediaDevices.getUserMedia(constraints);
      cameraVideo.srcObject = cameraStream;
      await cameraVideo.play();
      cameraFailed = false;
      return true;
    } catch (err) {
      lastError = err;
    }
  }
  throw lastError || new Error("The camera could not be opened.");
}

function primeCamera() {
  if (cameraStream || cameraFailed) return;
  openCamera().then(() => {
    if (!cameraWanted) stopCamera();
  }).catch(() => {});
}

function rgb565FromImageData(image) {
  const pixels = image.data;
  const out = new Uint8Array(image.width * image.height * 2);
  for (let i = 0, p = 0; i < pixels.length; i += 4, p += 2) {
    const value = ((pixels[i] >> 3) << 11) | ((pixels[i + 1] >> 2) << 5) | (pixels[i + 2] >> 3);
    out[p] = value & 0xff;
    out[p + 1] = value >> 8;
  }
  return out;
}

function drawCameraFrame(width, height) {
  cameraCanvas.width = width;
  cameraCanvas.height = height;
  const context = cameraCanvas.getContext("2d", {willReadFrequently: true});
  const videoWidth = cameraVideo.videoWidth;
  const videoHeight = cameraVideo.videoHeight;
  const scale = Math.max(width / videoWidth, height / videoHeight);
  const sourceWidth = width / scale;
  const sourceHeight = height / scale;
  const sourceX = (videoWidth - sourceWidth) / 2;
  const sourceY = (videoHeight - sourceHeight) / 2;
  context.drawImage(cameraVideo, sourceX, sourceY, sourceWidth, sourceHeight, 0, 0, width, height);
  return rgb565FromImageData(context.getImageData(0, 0, width, height));
}

async function pumpCamera() {
  if (!Module || cameraBusy) return;
  cameraBusy = true;
  try {
    await pumpCameraFrame();
  } finally {
    cameraBusy = false;
  }
}

async function pumpCameraFrame() {
  const streaming = Module.ccall("kern_web_camera_streaming", "number", [], []) === 1;
  if (!streaming) {
    if (cameraWanted) stopCamera();
    return;
  }
  cameraWanted = true;
  try {
    if (!(await openCamera())) return;
  } catch (err) {
    if (!cameraFailed) {
      cameraFailed = true;
      showStatus(String(err && err.message ? err.message : err));
    }
    return;
  }
  if (!cameraVideo.videoWidth || !cameraVideo.videoHeight) return;
  const width = Module.ccall("kern_web_camera_width", "number", [], []);
  const height = Module.ccall("kern_web_camera_height", "number", [], []);
  if (!width || !height) return;
  const frame = drawCameraFrame(width, height);
  Module.ccall("kern_web_set_camera_frame", "number", ["array", "number", "number"], [frame, width, height]);
  if (status.textContent && cameraFailed === false && status.textContent !== "Loading the emulator…") {
    if (/camera/i.test(status.textContent)) showStatus("");
  }
}

document.getElementById("reset").addEventListener("click", async () => {
  if (!confirm("Erase /data and reload the emulator?")) return;
  try {
    initData();
    await persist();
    location.reload();
  } catch (err) {
    setStoreError(dataStore, errorText(err));
  }
});

async function boot() {
  if (location.protocol === "file:") {
    showStatus("Open this page from a local web server.");
    return;
  }
  if (!window.crossOriginIsolated) {
    showStatus("This page needs a server that sends Cross-Origin-Opener-Policy and Cross-Origin-Embedder-Policy. Use web_emulator/serve.py.");
    return;
  }

  showStatus("Loading the emulator…");
  await loadKernScript();
  if (typeof createKernModule !== "function") {
    showStatus("The emulator build is missing. Run web_emulator/build.sh, then reload.");
    return;
  }
  const options = {
    canvas,
    locateFile: (path) => assetUrl("generated/" + resolution.id + "/" + path),
    print: (text) => console.log(text),
    printErr: (text) => console.warn(text),
    preRun: [
      function () {
        try { options.FS.mkdir(DATA_ROOT); } catch (err) {}
        options.FS.mount(options.IDBFS, {}, DATA_ROOT);
      },
    ],
  };
  Module = await createKernModule(options);

  await syncfs(true);
  ensureDir(DATA_ROOT + "/nvs");
  ensureDir(DATA_ROOT + "/spiffs");
  ensureDir(DATA_ROOT + "/sdcard/kern/mnemonics");
  ensureDir(DATA_ROOT + "/sdcard/kern/descriptors");
  Module.callMain();
  panelWrap.classList.add("ready");
  showStatus("");
  renderStore(dataStore);
  setInterval(() => {
    persist().catch(() => {});
  }, 2000);
  cameraTimer = setInterval(() => {
    pumpCamera().catch((err) => showStatus(String(err && err.message ? err.message : err)));
  }, 33);
}

boot().catch((err) => {
  showStatus(errorText(err));
});
