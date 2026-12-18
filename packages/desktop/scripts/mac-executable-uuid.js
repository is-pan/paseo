// Give the packaged macOS executables their own Mach-O UUIDs.
//
// macOS Local Network privacy looks an app up by its main executable's LC_UUID when it cannot
// settle on a bundle id. Every app built on the same Electron release ships the same, unmodified
// executable and helpers, so the system can take this app for another Electron app on the
// machine: it never asks, never lists the app under Privacy & Security → Local Network, and
// refuses the LAN connections of the app and of the agents it runs. This runs after packing and
// before signing; the signature covers the new bytes. Each UUID comes from the app id and the
// file's name, so rebuilds keep it, and the permission macOS remembers keeps applying.

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const LC_UUID = 0x1b;
const MH_MAGIC_64 = 0xfeedfacf;
const MH_MAGIC = 0xfeedface;
const FAT_MAGIC = 0xcafebabe;
const FAT_MAGIC_64 = 0xcafebabf;

function uuidCommandOffsets(buffer) {
  const magic = buffer.readUInt32BE(0);
  if (magic === FAT_MAGIC || magic === FAT_MAGIC_64) {
    const count = buffer.readUInt32BE(4);
    const entrySize = magic === FAT_MAGIC_64 ? 32 : 20;
    const offsets = [];
    for (let index = 0; index < count; index += 1) {
      const entry = 8 + index * entrySize;
      const sliceOffset =
        magic === FAT_MAGIC_64
          ? Number(buffer.readBigUInt64BE(entry + 8))
          : buffer.readUInt32BE(entry + 8);
      offsets.push(...uuidCommandOffsetsInSlice(buffer, sliceOffset));
    }
    return offsets;
  }
  return uuidCommandOffsetsInSlice(buffer, 0);
}

function uuidCommandOffsetsInSlice(buffer, base) {
  const magic = buffer.readUInt32LE(base);
  if (magic !== MH_MAGIC_64 && magic !== MH_MAGIC) {
    throw new Error(`Not a little-endian Mach-O slice at ${base}`);
  }
  const headerSize = magic === MH_MAGIC_64 ? 32 : 28;
  const commandCount = buffer.readUInt32LE(base + 16);
  const offsets = [];
  let cursor = base + headerSize;
  for (let index = 0; index < commandCount; index += 1) {
    const command = buffer.readUInt32LE(cursor);
    const size = buffer.readUInt32LE(cursor + 4);
    if (command === LC_UUID) offsets.push(cursor + 8);
    cursor += size;
  }
  return offsets;
}

function derivedUuid(seed, original) {
  const bytes = crypto
    .createHash("sha256")
    .update(`${seed}\0`)
    .update(original)
    .digest()
    .subarray(0, 16);
  bytes[6] = (bytes[6] & 0x0f) | 0x50; // version 5 style: name-based
  bytes[8] = (bytes[8] & 0x3f) | 0x80; // RFC 4122 variant
  return bytes;
}

function formatUuid(bytes) {
  const hex = Buffer.from(bytes).toString("hex").toUpperCase();
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

/** Rewrites every LC_UUID in the file; returns the old and new UUIDs. */
function rewriteMachOUuid(filePath, seed) {
  const buffer = fs.readFileSync(filePath);
  const offsets = uuidCommandOffsets(buffer);
  if (offsets.length === 0) throw new Error(`No LC_UUID in ${filePath}`);
  const changes = offsets.map((offset) => {
    const original = Buffer.from(buffer.subarray(offset, offset + 16));
    const next = derivedUuid(seed, original);
    next.copy(buffer, offset);
    return { from: formatUuid(original), to: formatUuid(next) };
  });
  fs.writeFileSync(filePath, buffer);
  return changes;
}

function readMachOUuids(filePath) {
  const buffer = fs.readFileSync(filePath);
  return uuidCommandOffsets(buffer).map((offset) =>
    formatUuid(buffer.subarray(offset, offset + 16)),
  );
}

/** The app's main executable and its Electron helpers. */
function macExecutables(appPath, executableName) {
  const files = [path.join(appPath, "Contents", "MacOS", executableName)];
  const frameworks = path.join(appPath, "Contents", "Frameworks");
  for (const entry of fs.existsSync(frameworks) ? fs.readdirSync(frameworks) : []) {
    if (!entry.startsWith(`${executableName} Helper`) || !entry.endsWith(".app")) continue;
    const name = entry.slice(0, -".app".length);
    const file = path.join(frameworks, entry, "Contents", "MacOS", name);
    if (fs.existsSync(file)) files.push(file);
  }
  return files;
}

function giveMacExecutablesOwnUuids({ appPath, executableName, appId, log = console.log }) {
  for (const file of macExecutables(appPath, executableName)) {
    const seed = `${appId}/${path.basename(file)}`;
    for (const change of rewriteMachOUuid(file, seed)) {
      log(`Mach-O UUID ${path.basename(file)}: ${change.from} -> ${change.to}`);
    }
  }
}

module.exports = {
  giveMacExecutablesOwnUuids,
  macExecutables,
  readMachOUuids,
  rewriteMachOUuid,
};
