import assert from "node:assert/strict";
import { test } from "node:test";
import { Samples } from "../src/samples.ts";

const paths = entries => entries.map(entry => entry.path).sort();

test("samples start fresh, list direct children and search all filenames literally", () => {
  const s = new Samples();
  assert.deepEqual(s.folders(), ["", "Fieldwork", "Meeting notes"]);
  assert.deepEqual(paths(s.list("")), ["Budget.csv", "Fieldwork", "Itinerary.md", "Meeting notes", "Read me.txt"]);
  assert.match(s.list("", "Read me")[0].text, /sample/i);
  assert.deepEqual(paths(s.list("Fieldwork")), ["Fieldwork/Packing list.txt"]);
  assert.deepEqual(paths(s.list("Fieldwork", ".MD")), ["Itinerary.md", "Meeting notes/Planning.md"]);
  assert.deepEqual(s.list("", "Fieldwork"), []);
  s.create("Fieldwork", "Maps", "folder");
  s.create("Fieldwork/Maps", "[A].txt", "file");
  assert.deepEqual(paths(s.list("", "[a]")), ["Fieldwork/Maps/[A].txt"]);
  assert.deepEqual(new Samples().list("", "[a]"), []);
});

test("blank file, UTF-8 edit, rename, move and restore retain exact text and expose only snapshots", () => {
  const s = new Samples();
  const created = s.create("", "Draft", "file");
  assert.equal(created.text, "");
  created.path = "forged";
  const text = "\ufeffHello 🌲\r\n";
  const saved = s.save("Draft", text);
  assert.ok(saved.modified >= created.modified && saved.modified <= Date.now());
  saved.text = "forged";
  assert.equal(s.rename("Draft", "draft").path, "draft");
  s.rename("draft", "Final.txt");
  const moved = s.move("Final.txt", "Fieldwork");
  assert.equal(moved.path, "Fieldwork/Final.txt");
  assert.equal(moved.text, text);
  assert.throws(() => s.save("Final.txt", ""));
  s.recycle(moved.path);
  assert.deepEqual(s.list("", "Final"), []);
  assert.throws(() => s.save(moved.path, ""));
  s.trash()[0].text = "forged";
  assert.deepEqual(s.restore(moved.path), moved);
  assert.deepEqual(s.trash(), []);
  assert.throws(() => s.restore(moved.path));
  assert.equal(s.move(moved.path, "").path, "Final.txt");
});

test("only files can change; paths must resolve to existing folders", () => {
  const s = new Samples();
  for (const path of ["", "Fieldwork", "missing", "../Budget.csv"]) {
    assert.throws(() => s.save(path, "edit"));
    assert.throws(() => s.rename(path, "new"));
    assert.throws(() => s.move(path, "Meeting notes"));
    assert.throws(() => s.recycle(path));
  }
  for (const path of ["missing", "Budget.csv", "/", "/Fieldwork", "Fieldwork/", "Fieldwork//Maps", "Fieldwork/.."]) {
    assert.throws(() => s.list(path));
    assert.throws(() => s.create(path, "new", "file"));
    assert.throws(() => s.move("Budget.csv", path));
  }
  assert.throws(() => s.create("", "new", "link"));
  let folder = "";
  for (let i = 0; i < 4; i++) folder = s.create(folder, "a".repeat(255), "folder").path;
  assert.throws(() => s.create(folder, "xx", "file"), /shorter/);
  assert.deepEqual(s.trash(), []);
});

test("create and rename use the same Windows name checks", () => {
  const s = new Samples();
  const original = s.list("");
  for (const name of ["", ".", "..", "  ", " a", "a ", "a.", "a/b", "a\\b", "C:x", "a\0", "\x1f", "\x7f",
    "<", ">", '"', "|", "?", "*", "nul", "PRN.txt", "con .txt", "cOnIn$", "CONOUT$.log", "aux.",
    "LPT1.csv", "com9", "COM².txt", "A~1", "\ud800", "a".repeat(256)]) {
    assert.throws(() => s.create("", name, "folder"), Error);
    assert.throws(() => s.rename("Budget.csv", name), Error);
  }
  assert.deepEqual(s.list(""), original);
});

test("case-insensitive conflicts never overwrite live or recycled entries", () => {
  const s = new Samples();
  assert.throws(() => s.create("", "FIELDWORK", "file"));
  assert.throws(() => s.rename("Budget.csv", "itinerary.MD"));
  const other = s.create("Fieldwork", "budget.CSV", "file");
  assert.throws(() => s.move("Budget.csv", "Fieldwork"));
  const original = s.list("", "Budget").find(file => file.path === "Budget.csv");
  s.recycle(original.path);
  assert.throws(() => s.create("", "budget.csv", "folder"), /recycled/);
  const replacement = s.move(other.path, "");
  assert.throws(() => s.restore(original.path));
  assert.throws(() => s.recycle(replacement.path));
  assert.deepEqual(s.trash(), [original]);
  assert.deepEqual(s.list("", "budget"), [replacement]);
  s.rename(replacement.path, "New.csv");
  assert.deepEqual(s.restore(original.path), original);
});

test("UTF-8 byte caps include trash, allow replacement and reject edits atomically", () => {
  const s = new Samples();
  const full = "é".repeat(512 * 1024);
  s.save("Budget.csv", full);
  s.save("Budget.csv", full);
  assert.throws(() => s.save("Budget.csv", full + "a"), /1 MiB/);
  assert.throws(() => s.save("Budget.csv", "a".repeat(1024 * 1024 + 1)), /1 MiB/);
  assert.throws(() => s.save("Budget.csv", "\ud800"));
  assert.equal(s.list("", "Budget")[0].text, full);
  s.recycle("Budget.csv");
  s.save("Read me.txt", full);
  s.save("Itinerary.md", full);
  const draft = s.create("", "Draft", "file");
  assert.throws(() => s.save(draft.path, full), /4 MiB/);
  assert.deepEqual(s.list("", "Draft"), [draft]);
  s.save("Itinerary.md", "");
  assert.equal(s.save(draft.path, full).text, full);
});

test("entry limit includes trash and still permits restores", () => {
  const s = new Samples();
  s.recycle("Budget.csv");
  for (let i = 7; i < 128; i++) s.create("", String(i), "folder");
  assert.throws(() => s.create("", "extra", "file"), /128/);
  assert.equal(s.restore("Budget.csv").path, "Budget.csv");
});
