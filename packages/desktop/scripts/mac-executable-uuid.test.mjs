import { mkdtempSync, rmSync, writeFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRequire } from "node:module";
import { afterEach, describe, expect, it } from "vitest";

const require = createRequire(import.meta.url);
const {
  giveMacExecutablesOwnUuids,
  macExecutables,
  readMachOUuids,
  rewriteMachOUuid,
} = require("./mac-executable-uuid.js");

const ELECTRON_UUID = "4C4C4428-5555-3144-A152-74CABC62B3B9";

// A thin 64-bit Mach-O: header, an LC_SEGMENT_64 stand-in, then LC_UUID.
function thinMachO(uuidHex) {
  const header = Buffer.alloc(32);
  header.writeUInt32LE(0xfeedfacf, 0);
  header.writeUInt32LE(2, 16); // ncmds
  header.writeUInt32LE(16 + 24, 20);
  const other = Buffer.alloc(16);
  other.writeUInt32LE(0x19, 0);
  other.writeUInt32LE(16, 4);
  const uuid = Buffer.alloc(24);
  uuid.writeUInt32LE(0x1b, 0);
  uuid.writeUInt32LE(24, 4);
  Buffer.from(uuidHex.replaceAll("-", ""), "hex").copy(uuid, 8);
  return Buffer.concat([header, other, uuid, Buffer.from("rest of the binary")]);
}

function fatMachO(uuidHex) {
  const slice = thinMachO(uuidHex);
  const header = Buffer.alloc(8 + 20 * 2);
  header.writeUInt32BE(0xcafebabe, 0);
  header.writeUInt32BE(2, 4);
  const offsets = [64, 64 + slice.length];
  offsets.forEach((offset, index) => {
    header.writeUInt32BE(offset, 8 + index * 20 + 8);
    header.writeUInt32BE(slice.length, 8 + index * 20 + 12);
  });
  return Buffer.concat([header, Buffer.alloc(64 - header.length), slice, slice]);
}

const dirs = [];
afterEach(() => dirs.splice(0).forEach((dir) => rmSync(dir, { recursive: true, force: true })));
function tempDir() {
  const dir = mkdtempSync(join(tmpdir(), "paseo-macho-"));
  dirs.push(dir);
  return dir;
}

describe("Mach-O UUIDs of the packaged app", () => {
  it("replaces Electron's shared UUID with one that depends only on the seed", () => {
    const dir = tempDir();
    const a = join(dir, "a");
    const b = join(dir, "b");
    writeFileSync(a, thinMachO(ELECTRON_UUID));
    writeFileSync(b, thinMachO(ELECTRON_UUID));

    const [first] = rewriteMachOUuid(a, "sh.paseo.desktop/Paseo");
    rewriteMachOUuid(b, "sh.paseo.desktop/Paseo");

    expect(first.from).toBe(ELECTRON_UUID);
    expect(first.to).not.toBe(ELECTRON_UUID);
    expect(first.to).toMatch(
      /^[0-9A-F]{8}-[0-9A-F]{4}-5[0-9A-F]{3}-[89AB][0-9A-F]{3}-[0-9A-F]{12}$/,
    );
    expect(readMachOUuids(b)).toEqual([first.to]);

    const other = join(dir, "other");
    writeFileSync(other, thinMachO(ELECTRON_UUID));
    rewriteMachOUuid(other, "com.example.other/Other");
    expect(readMachOUuids(other)).not.toEqual([first.to]);
  });

  it("rewrites every slice of a universal binary and leaves the rest of the file alone", () => {
    const dir = tempDir();
    const file = join(dir, "fat");
    const before = fatMachO(ELECTRON_UUID);
    writeFileSync(file, before);

    rewriteMachOUuid(file, "sh.paseo.desktop/Paseo");

    const uuids = readMachOUuids(file);
    expect(uuids).toHaveLength(2);
    expect(uuids.every((uuid) => uuid !== ELECTRON_UUID)).toBe(true);
    const after = require("node:fs").readFileSync(file);
    expect(after.length).toBe(before.length);
    expect(after.subarray(after.length - 18).toString()).toBe("rest of the binary");
  });

  it("covers the main executable and every Electron helper", () => {
    const app = join(tempDir(), "Paseo.app");
    const write = (relative) => {
      const file = join(app, relative);
      mkdirSync(join(file, ".."), { recursive: true });
      writeFileSync(file, thinMachO(ELECTRON_UUID));
    };
    write("Contents/MacOS/Paseo");
    for (const suffix of ["", " (GPU)", " (Plugin)", " (Renderer)"]) {
      write(`Contents/Frameworks/Paseo Helper${suffix}.app/Contents/MacOS/Paseo Helper${suffix}`);
    }
    mkdirSync(join(app, "Contents/Frameworks/Electron Framework.framework"), { recursive: true });

    expect(macExecutables(app, "Paseo")).toHaveLength(5);
    const lines = [];
    giveMacExecutablesOwnUuids({
      appPath: app,
      executableName: "Paseo",
      appId: "sh.paseo.desktop",
      log: (line) => lines.push(line),
    });
    const uuids = macExecutables(app, "Paseo").flatMap(readMachOUuids);
    expect(new Set(uuids).size).toBe(5);
    expect(uuids).not.toContain(ELECTRON_UUID);
    expect(lines).toHaveLength(5);
  });
});
