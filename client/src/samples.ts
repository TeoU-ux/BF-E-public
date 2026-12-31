export type Sample = { path: string; kind: "file" | "folder"; text: string; modified: number };

const MiB = 1024 * 1024;
const encoder = new TextEncoder();
const device = /^(?:con|prn|aux|nul|conin\$|conout\$|(?:com|lpt)[1-9¹²³]) *(?:\.|$)/i;
const filename = (path: string) => path.slice(path.lastIndexOf("/") + 1);
const parent = (path: string) => path.substring(0, path.lastIndexOf("/"));

function occupied(entries: Sample[], path: string, except?: Sample) {
  const key = path.toUpperCase();
  return entries.some(entry => entry !== except && entry.path.toUpperCase() === key);
}

export class Samples {
  #active: Sample[] = [];
  #bin: Sample[] = [];
  #bytes = 0;

  constructor() {
    this.create("", "Fieldwork", "folder");
    this.create("", "Meeting notes", "folder");
    const seed = (folder: string, name: string, text: string) =>
      this.save(this.create(folder, name, "file").path, text);
    seed("", "Read me.txt", "Welcome to sample mode.\n\nTry editing a file or moving it into Fieldwork. You can restore recycled files here, too.\n\nChanges stay in memory and disappear when the app reloads. Your PC files are untouched.");
    seed("", "Itinerary.md", "# Saturday field trip\n\n08:30 Meet at the station\n09:15 Walk the ridge trail\n12:00 Picnic by the lake\n15:30 Train home");
    seed("", "Budget.csv", "Item,Cost\nTrain tickets,24\nLunch,16\nTrail map,5\n");
    seed("Fieldwork", "Packing list.txt", "Water bottle\nTrail map\nRain jacket\nNotebook and pencil\n");
    seed("Meeting notes", "Planning.md", "# Field trip planning\n\n- Confirm train times\n- Check the weather on Friday\n- Share the packing list");
  }

  #folder(path: string) {
    if (path !== "" && !this.#active.some(entry => entry.path === path && entry.kind === "folder")) {
      throw new Error("Choose an existing folder.");
    }
  }

  #file(path: string, entries = this.#active) {
    const file = entries.find(entry => entry.path === path && entry.kind === "file");
    if (!file) throw new Error("Choose an existing file.");
    return file;
  }

  #destination(folder: string, name: string, except?: Sample) {
    this.#folder(folder);
    if (typeof name !== "string" || !name || name.length > 255 || name.trim() !== name ||
        name.endsWith(".") || /[\\/:*?"<>|\p{Cc}\p{Cs}\p{Cf}]|~\d/u.test(name) || device.test(name)) {
      throw new Error("Enter a valid Windows file or folder name.");
    }
    const path = folder ? `${folder}/${name}` : name;
    if (path.length > 1024) throw new Error("Choose a shorter path.");
    if (occupied(this.#active, path, except)) throw new Error("That name is already in use.");
    return path;
  }

  list(folder: string, query = ""): Sample[] {
    this.#folder(folder);
    const needle = query.toUpperCase();
    return this.#active.filter(entry => needle
      ? entry.kind === "file" && filename(entry.path).toUpperCase().includes(needle)
      : parent(entry.path) === folder)
      .sort((a, b) => b.kind.localeCompare(a.kind) || a.path.localeCompare(b.path))
      .map(entry => ({ ...entry }));
  }

  folders(): string[] {
    return ["", ...this.#active.filter(entry => entry.kind === "folder").map(entry => entry.path).sort()];
  }

  create(folder: string, name: string, kind: Sample["kind"]): Sample {
    if (kind !== "file" && kind !== "folder") throw new Error("Choose a file or folder.");
    if (this.#active.length + this.#bin.length >= 128) throw new Error("Sample mode allows 128 items including recycled files.");
    const path = this.#destination(folder, name);
    // Folders cannot be renamed or moved to free a recycled file's path.
    if (kind === "folder" && occupied(this.#bin, path)) throw new Error("A recycled file needs that name. Choose another.");
    const entry = { path, kind, text: "", modified: Date.now() };
    this.#active.push(entry);
    return { ...entry };
  }

  save(path: string, text: string): Sample {
    const file = this.#file(path);
    if (typeof text !== "string" || /\p{Cs}/u.test(text)) throw new Error("Enter valid Unicode text.");
    const size = text.length > MiB ? text.length : encoder.encode(text).length;
    if (size > MiB) throw new Error("Keep the file at or below 1 MiB.");
    const total = this.#bytes - encoder.encode(file.text).length + size;
    if (total > 4 * MiB) throw new Error("Sample files and recycled files share a 4 MiB limit.");
    this.#bytes = total;
    file.text = text;
    file.modified = Date.now();
    return { ...file };
  }

  rename(path: string, name: string): Sample {
    const file = this.#file(path);
    file.path = this.#destination(parent(path), name, file);
    return { ...file };
  }

  move(path: string, folder: string): Sample {
    const file = this.#file(path);
    file.path = this.#destination(folder, filename(path), file);
    return { ...file };
  }

  recycle(path: string): void {
    const file = this.#file(path);
    if (occupied(this.#bin, path)) throw new Error("Rename this file first. A recycled file already has that path.");
    this.#active.splice(this.#active.indexOf(file), 1);
    this.#bin.unshift(file);
  }

  trash(): Sample[] {
    return this.#bin.map(file => ({ ...file }));
  }

  restore(path: string): Sample {
    const file = this.#file(path, this.#bin);
    if (occupied(this.#active, path)) throw new Error("That name is in use. Rename the existing file first.");
    this.#bin.splice(this.#bin.indexOf(file), 1);
    this.#active.push(file);
    return { ...file };
  }
}
