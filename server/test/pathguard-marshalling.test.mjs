import assert from "node:assert/strict";
import { test } from "node:test";
import { decodeDirectoryInformation, PathGuardError } from "../dist/pathguard.js";

// Independent FILE_FULL_DIR_INFO fixture: fixed fields through EaSize (68 bytes),
// followed by counted UTF-16LE bytes; only linked records need 8-byte padding.
function encodeRecords(entries) {
  const records = entries.map(({ name, attributes = 0 }, index) => {
    const text = Buffer.from(name, "utf16le");
    const used = 68 + text.length;
    const linked = index < entries.length - 1;
    const record = Buffer.alloc(linked ? Math.ceil(used / 8) * 8 : used, 0xa5);
    record.writeUInt32LE(linked ? record.length : 0, 0);
    record.writeUInt32LE(attributes, 56);
    record.writeUInt32LE(text.length, 60);
    text.copy(record, 68);
    return record;
  });
  return Buffer.concat(records);
}

function isStaticDecodeError(error) {
  assert.ok(error instanceof PathGuardError);
  assert.ok(!(error instanceof RangeError));
  assert.equal(error.name, "PathGuardError");
  assert.equal(error.message, "invalid directory information");
  assert.equal(error.code, "INTERNAL");
  assert.equal(error.statusCode, 500);
  return true;
}

test("golden aligned chain decodes counted Unicode names, attributes and dot records without mutation", () => {
  const expected = [
    { name: ".", attributes: 0x10 },
    { name: "..", attributes: 0x10 },
    { name: "資料-😀.txt", attributes: 0x20 },
    { name: "café", attributes: 0x410 },
    { name: "terminal", attributes: 0xffffffff },
  ];
  const buffer = encodeRecords(expected);
  const before = Buffer.from(buffer);
  assert.deepEqual([...decodeDirectoryInformation(buffer)], expected);
  assert.deepEqual(buffer, before);
});

test("terminal record ignores remaining allocation bytes and needs no null terminator", () => {
  const record = encodeRecords([{ name: "x", attributes: 0 }]);
  assert.deepEqual([...decodeDirectoryInformation(Buffer.concat([record, Buffer.alloc(91, 0xff)]))],
    [{ name: "x", attributes: 0 }]);
});

for (const length of [0, 1, 3, 55, 59, 63, 67]) {
  test(`rejects truncated fixed header (${length} bytes) with static error`, () => {
    assert.throws(() => [...decodeDirectoryInformation(Buffer.alloc(length))], isStaticDecodeError);
  });
}

for (const [label, nameBytes, next] of [
  ["empty name", 0, 0],
  ["odd name length", 1, 0],
  ["name past buffer", 4, 0],
  ["maximum name length", 0xffffffff, 0],
  ["misaligned next", 2, 71],
  ["overlapping next", 2, 64],
  ["next without complete header", 2, 72],
  ["maximum next", 2, 0xffffffff],
  ["aligned next past buffer", 2, 0xfffffff8],
]) {
  test(`rejects ${label} with static error`, () => {
    const buffer = encodeRecords([{ name: "x" }]);
    buffer.writeUInt32LE(nameBytes, 60);
    buffer.writeUInt32LE(next, 0);
    assert.throws(() => [...decodeDirectoryInformation(buffer)], isStaticDecodeError);
  });
}

test("rejects a name overlapping an otherwise in-range aligned successor", () => {
  const buffer = encodeRecords([{ name: "abcde" }, { name: "ok" }]);
  buffer.writeUInt32LE(72, 0);
  assert.throws(() => [...decodeDirectoryInformation(buffer)], isStaticDecodeError);
});

test("valid prefix remains lazy before malformed trailing record, allowing caller budget stop", () => {
  const buffer = encodeRecords([{ name: "first", attributes: 0x20 }, { name: "bad" }]);
  const second = buffer.readUInt32LE(0);
  buffer.writeUInt32LE(0, second + 60);
  const records = decodeDirectoryInformation(buffer);
  assert.deepEqual(records.next(), { value: { name: "first", attributes: 0x20 }, done: false });
  assert.deepEqual(records.return(), { value: undefined, done: true });
  const fullyConsumed = decodeDirectoryInformation(buffer);
  fullyConsumed.next();
  assert.throws(() => fullyConsumed.next(), isStaticDecodeError);
});

test("construction does not inspect a malformed first record", () => {
  const records = decodeDirectoryInformation(Buffer.alloc(0));
  assert.throws(() => records.next(), isStaticDecodeError);
});

test("seeded bounded byte corpus terminates without RangeError or non-static errors", { timeout: 5000 }, () => {
  let state = 0x53a9b71d;
  const random = () => {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    return state >>> 0;
  };
  let accepted = 0;
  let rejected = 0;
  for (let trial = 0; trial < 1200; trial++) {
    let buffer;
    if (trial % 3 === 0) {
      buffer = Buffer.alloc(random() % 513);
      for (let i = 0; i < buffer.length; i++) buffer[i] = random() & 0xff;
    } else {
      buffer = encodeRecords(Array.from({ length: 1 + random() % 6 }, (_, index) => ({
        name: `entry-${index}-${random()}-語😀`,
        attributes: random(),
      })));
      if (trial % 3 === 1) {
        const offsets = [0];
        while (buffer.readUInt32LE(offsets.at(-1)) !== 0) {
          offsets.push(offsets.at(-1) + buffer.readUInt32LE(offsets.at(-1)));
        }
        const offset = offsets[random() % offsets.length];
        buffer.writeUInt32LE(random(), offset + (random() % 2 === 0 ? 0 : 60));
      }
    }
    const before = Buffer.from(buffer);
    const records = decodeDirectoryInformation(buffer);
    let yielded = 0;
    try {
      while (true) {
        const record = records.next();
        if (record.done) break;
        yielded++;
        assert.ok(yielded <= Math.floor(buffer.length / 68));
        assert.equal(typeof record.value.name, "string");
        assert.ok(record.value.name.length > 0);
        assert.ok(Number.isInteger(record.value.attributes));
      }
      accepted++;
    } catch (error) {
      isStaticDecodeError(error);
      rejected++;
    }
    assert.deepEqual(buffer, before);
  }
  assert.ok(accepted >= 400);
  assert.ok(rejected >= 400);
});
