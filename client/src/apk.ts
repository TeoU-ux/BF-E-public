import { Samples, type Sample } from "./samples";
import { icon } from "./icons";
import { button, el, size } from "./ui";
import "./apk.css";

const nameOf = (path: string) => path.slice(path.lastIndexOf("/") + 1);
const parent = (path: string) => path.slice(0, Math.max(0, path.lastIndexOf("/")));
const bytes = new TextEncoder();

function dialog(title: string, style = "sheet") {
  const box = el("dialog", style);
  box.setAttribute("aria-label", title);
  box.append(el("h2", "", title));
  box.onclose = () => box.remove();
  document.body.append(box);
  return box;
}

function promptAction(title: string, label: string, field: HTMLInputElement | HTMLSelectElement | string,
                      action: (value: string) => void, cancel = "Cancel") {
  const box = dialog(title);
  const form = el("form");
  const error = el("p", "error");
  error.setAttribute("role", "alert");
  const controls = el("div", "actions");
  const submit = el("button", "primary", label);
  controls.append(button(cancel, () => box.close()), submit);
  if (typeof field === "string") {
    form.append(el("p", "", field));
  } else {
    field.setAttribute("aria-label", title);
    form.append(field);
  }
  form.append(error, controls);
  form.onsubmit = event => {
    event.preventDefault();
    try {
      action(typeof field === "string" ? "" : field.value);
      box.close();
    } catch (e) {
      error.textContent = e instanceof Error ? e.message : "Couldn’t update this sample.";
    }
  };
  box.append(form);
  box.showModal();
  if (field instanceof HTMLInputElement) field.select();
}

export function openSamples(app: HTMLElement) {
  const samples = new Samples();
  let folder = "";
  let inBin = false;
  document.body.classList.add("apk");
  const toolbar = el("div", "sample-title");
  const up = button("Up one folder", () => browse(parent(folder)), "compact", "back");
  const heading = el("h1");
  heading.tabIndex = -1;
  const add = button("New", newItem, "primary", "add");
  toolbar.append(up, heading, add);
  const search = el("input");
  search.type = "search";
  search.autocomplete = "off";
  search.placeholder = "Search all sample files";
  search.setAttribute("aria-label", search.placeholder);
  search.oninput = () => render();
  const filter = el("label", "sample-filter");
  filter.append(icon("search"), search);
  const results = el("ul", "rows results");
  const status = el("p", "sample-count");
  status.setAttribute("role", "status");
  const nav = el("nav");
  const files = button("Files", () => browse(""), "", "drive");
  const bin = button("Recycle bin", () => browse("", true), "", "bin");
  nav.append(files, bin);
  app.replaceChildren(toolbar, el("p", "sample-hint", "Changes reset when the app reloads."), filter, status, results, nav);

  function browse(path: string, trash = false) {
    folder = path;
    inBin = trash;
    search.value = "";
    render();
    heading.focus();
  }

  function render(notice = "", focusPath = "") {
    const query = search.value.trim();
    const items = inBin ? samples.trash() : samples.list(folder, query);
    heading.textContent = inBin ? "Recycle bin" : nameOf(folder) || "Sample files";
    files.setAttribute("aria-current", String(!inBin));
    bin.setAttribute("aria-current", String(inBin));
    add.hidden = inBin || !!query;
    up.hidden = !folder;
    filter.hidden = inBin;
    status.textContent = notice || `${items.length} ${items.length === 1 ? "item" : "items"}`;
    results.replaceChildren();
    results.scrollTop = 0;
    if (!items.length) {
      results.append(el("li", "empty", inBin ? "Your sample bin is empty." : query
        ? "No matches. Try another name." : "This folder is empty. Tap New to add a file."));
    }
    for (const item of items) {
      const { path, kind } = item;
      const row = el("li", "sample-row");
      const open = button("", () => {
        if (inBin) restore(item);
        else if (kind === "folder") browse(path);
        else edit(item);
      }, "sample-open", kind);
      const label = el("span", "name", nameOf(path));
      const detail = inBin || query ? "/" + parent(path)
        : kind === "folder" ? "Folder" : `${size(bytes.encode(item.text).length)} · ${new Date(item.modified).toLocaleDateString()}`;
      label.append(el("small", "", detail));
      open.append(label);
      row.append(open);
      if (inBin) row.append(button("Restore", () => restore(item)));
      else if (kind === "file") row.append(button(`Actions for ${nameOf(path)}`, () => actions(item), "compact", "more"));
      else open.append(icon("next"));
      results.append(row);
      if (path === focusPath) open.focus();
    }
  }

  function restore({ path }: Sample) {
    promptAction("Restore file?", "Restore", `Return ${path} to its original folder.`, () => {
      samples.restore(path);
      browse(parent(path));
    });
  }

  function newItem() {
    const menu = dialog("Create in /" + folder);
    for (const kind of ["file", "folder"] as const) {
      const title = `New ${kind}`;
      menu.append(button(title, () => {
        menu.close();
        const field = el("input");
        field.placeholder = kind === "file" ? "Notes.txt" : "Folder name";
        promptAction(title, "Create", field, name => {
          const item = samples.create(folder, name, kind);
          render("Created " + name);
          if (kind === "file") edit(item);
        });
      }, "", kind));
    }
    menu.append(button("Cancel", () => menu.close()));
    menu.showModal();
  }

  function actions({ path }: Sample) {
    const menu = dialog(nameOf(path));
    menu.append(button("Rename", () => {
      menu.close();
      const field = el("input");
      field.value = nameOf(path);
      promptAction("Rename file", "Rename", field, value => {
        const updated = samples.rename(path, value);
        browse(parent(updated.path));
      });
    }, "", "edit"), button("Move", () => {
      menu.close();
      const select = el("select");
      for (const target of samples.folders()) {
        if (target !== parent(path)) select.add(new Option("/" + target, target));
      }
      promptAction("Move to folder", "Move", select, target => {
        samples.move(path, target);
        browse(target);
      });
    }, "", "folder"), button("Move to recycle bin", () => {
      menu.close();
      promptAction("Recycle file?", "Recycle", `You can restore ${path} until the app reloads.`, () => {
        samples.recycle(path);
        render("Moved to recycle bin");
      });
    }, "error", "bin"), button("Cancel", () => menu.close()));
    menu.showModal();
  }

  function edit({ path, text }: Sample) {
    const editor = dialog(nameOf(path), "sample-editor");
    const area = el("textarea");
    area.value = text;
    area.setAttribute("aria-label", "File contents");
    area.spellcheck = false;
    area.autocapitalize = "off";
    const original = area.value;
    const info = el("p", "sample-hint");
    info.setAttribute("role", "status");
    const close = () => {
      if (original === area.value) editor.close();
      else promptAction("Discard changes?", "Discard", "Your last save will be kept for this session.",
        () => editor.close(), "Keep editing");
    };
    editor.oncancel = event => { event.preventDefault(); close(); };
    const header = el("div", "sample-title");
    const save = button("Save", () => {
      try {
        const value = text.includes("\r\n") ? area.value.replaceAll("\n", "\r\n") : area.value;
        samples.save(path, value);
        editor.close();
        render("Saved for this session", path);
      } catch (e) {
        info.className = "error";
        info.textContent = e instanceof Error ? e.message : "Couldn’t save changes.";
      }
    }, "primary");
    header.append(button("Close editor", close, "compact", "back"), editor.firstChild!, save);
    area.oninput = () => {
      save.disabled = original === area.value;
      info.className = "sample-hint";
      info.textContent = save.disabled ? "Sample file · This session only" : "Unsaved changes · This session only";
    };
    area.dispatchEvent(new Event("input"));
    editor.append(header, info, area);
    editor.showModal();
  }

  window.addEventListener("bfeBack", event => {
    const top = document.querySelectorAll<HTMLDialogElement>("dialog[open]");
    const box = top[top.length - 1];
    if (box) {
      if (box.dispatchEvent(new Event("cancel", { cancelable: true }))) box.close();
    } else if (search.value) browse(folder);
    else if (folder || inBin) browse(parent(folder));
    else return;
    event.preventDefault();
  });
  render();
}
