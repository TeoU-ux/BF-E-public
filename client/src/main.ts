/// <reference types="vite/client" />
import "./style.css";
import { icon } from "./icons";
import { el, button, size } from "./ui";
import type { Root, Entry, SearchResult } from "./api/generated/index";

const app = document.querySelector<HTMLElement>("#app")!;
const connection = document.querySelector<HTMLElement>("#connection")!;
const welcome = document.querySelector<HTMLTemplateElement>("#welcome")!;

function access(title: string, description: string) {
  app.replaceChildren(welcome.content.cloneNode(true));
  const panel = app.querySelector<HTMLElement>(".access")!;
  panel.append(el("h1", "", title), el("p", "", description));
  return panel;
}

// Keep browser credentials and networking out of both the APK bundle and native runtime.
const capacitor = (window as Window & {
  Capacitor?: { isNativePlatform?: () => boolean; getPlatform?: () => string };
}).Capacitor;
if (import.meta.env.BASE_URL === "./") {
  void import("./apk").then(({ openSamples }) => openSamples(app)).catch(() => {
    access("Couldn’t open sample files", "Restart BF&E to try again.");
  });
} else if (capacitor?.isNativePlatform?.() ||
    (capacitor?.getPlatform && capacitor.getPlatform() !== "web")) {
  access("Pair from the top bar",
    "Use Pair PC above to connect this phone to your PC with a one-time invite. Credentials stay in native storage and never reach this page. The samples below remain available offline.");
} else {
  document.querySelector<HTMLElement>(".masthead")!.hidden = false;
  access("Opening BF&E…", "Checking this tab for a saved session.");
  void browser().catch(() => {
    const panel = access("Couldn’t open BF&E", "Check your connection to the PC and reload this page.");
    panel.append(button("Reload", () => location.reload(), "primary", "refresh"));
  });
}

// Display only. The API and bridge always receive the exact original path.
function display(value: string) {
  return value.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, "");
}

const modified = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });
const incompatible = "BF&E versions are incompatible. Update the client and server.";

function message(error: unknown, fallback: string) {
  const { status, code } = (error ?? {}) as { status?: number; code?: string };
  if (status === 429) return "Too many requests. Wait a minute and try again.";
  if (status === 426) return incompatible;
  if (status === 403) return "Access denied. Check the permissions on your PC.";
  if (status === 404) return "This item is no longer available. Refresh its folder.";
  if (status === 413) return "This file exceeds the preview size limit.";
  if (code === "BINARY") return "Binary files can’t be previewed as text.";
  if (status === 415) return "Only UTF-8 text files can be previewed.";
  return fallback;
}

async function browser() {
  const [session, { createClient }, { connectBridge }] = await Promise.all([
    import("./session"), import("./api/generated/index"), import("./bridge"),
  ]);
  const api = createClient(session.requestToken);
  const readOnly = el("span", "permission", "Read-only");
  readOnly.prepend(icon("lock"));
  connection.replaceChildren(readOnly);

  function connect(notice = "", previousName = "") {
    const panel = access("Connect to your PC",
      "Paste the pairing JSON from your PC to browse shared folders and preview text files.");
    const form = el("form", "pair");
    form.autocomplete = "off";
    const device = el("input");
    device.id = "device-name";
    device.value = previousName;
    device.maxLength = 32;
    device.placeholder = "e.g. My phone";
    device.enterKeyHint = "next";
    const payload = el("textarea");
    payload.id = "payload";
    payload.rows = 3;
    payload.maxLength = 2048;
    payload.placeholder = "Paste the pairing JSON here";
    payload.autocapitalize = "none";
    payload.setAttribute("autocorrect", "off");
    payload.spellcheck = false;
    for (const field of [device, payload]) {
      field.required = true;
      field.autocomplete = "off";
      const label = el("label", "", field === device ? "Device name" : "Pairing JSON");
      label.htmlFor = field.id;
      form.append(label, field);
    }
    const submit = el("button", "primary", "Connect");
    submit.prepend(icon("link"));
    const error = el("p", "error", notice);
    error.role = "alert";
    form.append(error, submit);
    const help = el("details");
    const instructions = el("p");
    instructions.append("On the PC, run ", el("code", "", "bfe pair --browser --root <id>:read"),
      " with your shared folder’s ID. Copy the full JSON within two minutes. Keep it private.");
    help.append(el("summary", "", "Where do I find the pairing JSON?"), instructions);
    panel.append(form, help, el("p", "privacy",
      "This page handles the pairing secret. Read-only access is stored in this tab for up to 12 hours."));
    form.onsubmit = async (event) => {
      event.preventDefault();
      const name = display(device.value).trim();
      if (!name || !payload.value.trim()) {
        error.textContent = "Enter a device name and the full pairing JSON.";
        (name ? payload : device).focus();
        return;
      }
      const controller = new AbortController();
      const { signal } = controller;
      const pending = access("Connecting…", "Sending the pairing request to your PC.");
      const code = el("output", "code");
      code.setAttribute("aria-label", "Correlation code");
      const cancel = button("Cancel", () => {
        controller.abort();
        session.disconnect();
        connect("", name);
      }, "outlined");
      pending.append(code, cancel);
      cancel.focus();
      try {
        const pairing = session.pair(payload.value.trim(), name, (value) => {
          if (signal.aborted) return;
          pending.querySelector("h1")!.textContent = "Waiting for approval";
          pending.querySelector("p")!.textContent =
            `Enter this code on your PC to approve ${name}. If the PC shows a different code, cancel pairing.`;
          code.textContent = value;
        }, signal);
        payload.value = "";
        await pairing;
      } catch (reason) {
        if (!signal.aborted) {
          session.disconnect();
          connect(message(reason, "Pairing failed. Check this PC’s address and use fresh pairing JSON."), name);
        }
        return;
      }
      if (!signal.aborted) explore();
    };
  }

  function explore() {
    const workspace = el("section", "workspace");
    const sidebar = el("aside");
    const picker = el("select");
    picker.setAttribute("aria-label", "Shared folder");
    const rootsNav = el("nav", "roots");
    rootsNav.setAttribute("aria-label", "Shared folders");
    sidebar.append(el("h2", "", "Shared folders"), rootsNav, picker);

    const pane = el("section", "files");
    const heading = el("h1", "", "Files");
    heading.tabIndex = -1;
    const tools = el("div", "tools");
    const form = el("form", "searchbar");
    form.role = "search";
    const input = el("input");
    input.type = "search";
    input.autocomplete = "off";
    input.autocapitalize = "none";
    input.spellcheck = false;
    input.minLength = 2;
    input.placeholder = "Search file names";
    input.setAttribute("aria-label", "Search file names in the shared folder");
    const submit = el("button", "compact");
    submit.title = "Search";
    submit.setAttribute("aria-label", "Search");
    submit.append(icon("search"));
    form.append(input, submit);
    const crumbs = el("nav", "crumbs");
    crumbs.setAttribute("aria-label", "Breadcrumbs");
    const notice = el("div", "notice");
    notice.role = "status";
    const columns = el("div", "columns");
    columns.append(el("span", "", "Name"), el("span", "", "Modified"), el("span", "", "Size"));
    const rows = el("ul", "rows");
    const results = el("div", "results");
    const footer = el("div", "summary");
    footer.role = "status";
    results.append(rows, footer);
    tools.append(heading, form, button("Refresh", () => load(), "compact outlined", "refresh"));
    pane.append(tools, crumbs, notice, columns, results);
    workspace.append(sidebar, pane);
    const live = el("span", "live", "Connecting");
    live.role = "status";
    connection.replaceChildren(readOnly, live, button("Disconnect", () => end(), "disconnect", "disconnect"));
    app.replaceChildren(workspace);
    let active: Root;
    let path = "";
    let query = "";
    let request = 0;
    let openFile: { rootId: string; path: string; hash: string } | null = null;
    const dialog = el("dialog");
    dialog.setAttribute("aria-labelledby", "filename");
    app.append(dialog);
    const changed = el("div", "notice");
    changed.role = "status";
    const previewStatus = el("p", "notice");
    previewStatus.role = "status";

    const stop = connectBridge({
      getOpenFile: () => openFile?.hash ? openFile : null,
      onStatus(state) {
        if (!workspace.isConnected) return;
        if (state === "revoked") return end("Access has ended. Pair again to reconnect.");
        if (state === "incompatible") return end(incompatible);
        if (state === "offline") previewStatus.textContent = "Offline. This preview may be out of date. Reconnecting…";
        if (state === "online") previewStatus.textContent = "";
        live.dataset.state = state;
        live.textContent = state === "online" ? "Live" : state === "offline" ? "Offline" : "Connecting";
      },
      onChange(rootId, file) {
        if (!workspace.isConnected || active?.rootId !== rootId) return;
        if (query || file.slice(0, Math.max(0, file.lastIndexOf("/"))) === path) {
          notice.replaceChildren("Folder changed on your PC.", button("Refresh", () => load()));
        }
        if (openFile?.path === file) {
          changed.replaceChildren("File changed on your PC.", button("Refresh preview", () => preview(file)));
        }
      },
    });

    function end(reason = "") {
      if (!workspace.isConnected) return;
      dialog.close();
      app.replaceChildren();
      connection.replaceChildren(readOnly);
      stop();
      session.disconnect();
      connect(reason);
    }

    function expired(reason: unknown) {
      if ((reason as { status?: number })?.status !== 401) return false;
      end("Session expired. Pair again to reconnect.");
      return true;
    }

    async function preview(file: string) {
      const target = { rootId: active.rootId, path: file, hash: "" };
      openFile = target;
      changed.replaceChildren();
      const title = el("h2", "", display(file.split("/").at(-1)!));
      title.id = "filename";
      const top = el("div", "preview-head");
      top.append(icon("file"), title, button("Refresh preview", () => preview(file), "compact", "refresh"),
        button("Close preview", () => dialog.close(), "compact", "close"));
      const meta = el("div", "meta", `${display(active.label)} / ${display(file)}`);
      const body = el("div", "preview-body", "Loading preview…");
      body.role = "status";
      dialog.replaceChildren(top, meta, previewStatus, changed, body);
      if (!dialog.open) dialog.showModal();
      dialog.onclose = () => {
        if (dialog.open) return;
        openFile = null;
        dialog.replaceChildren();
      };
      top.querySelectorAll("button")[1]!.focus();
      try {
        const data = await api.file(target.rootId, file);
        if (!dialog.open || target !== openFile) return;
        target.hash = data.hash;
        meta.append(el("p", "", [
          "Read-only", size(data.size), modified.format(new Date(data.modifiedAt)),
          data.bomPresent ? "UTF-8 with BOM" : "UTF-8", data.newline.toUpperCase(),
        ].join("  ·  ")));
        const text = el("pre", "", data.content);
        text.tabIndex = 0;
        text.setAttribute("aria-label", "File contents");
        body.removeAttribute("role");
        body.replaceChildren(data.content ? text : el("p", "empty", "This file is empty."));
      } catch (reason) {
        if (!dialog.open || target !== openFile || expired(reason)) return;
        body.replaceChildren(el("p", "error", message(reason, "Couldn’t open this file.")));
      }
    }

    function navigate(folder: string, search = "", keepFocus = false) {
      path = folder;
      query = search;
      input.value = search;
      heading.textContent = query ? "Search results" : "Files";
      if (!keepFocus) heading.focus({ preventScroll: true });
      crumbs.replaceChildren(button(display(active.label), () => navigate(""), "", "drive"));
      if (query) {
        crumbs.append(icon("next"), el("bdi", "", `“${display(query)}”`),
          button("Clear search", () => navigate(path), "compact", "close"));
      } else if (path) {
        let parent = "";
        for (const segment of path.split("/")) {
          const current = parent ? `${parent}/${segment}` : segment;
          crumbs.append(icon("next"), button(display(segment), () => navigate(current)));
          parent = current;
        }
      }
      crumbs.lastElementChild?.setAttribute("aria-current", "location");
      crumbs.scrollLeft = crumbs.scrollWidth;
      void load();
    }

    form.onsubmit = (event) => {
      event.preventDefault();
      navigate(path, input.value);
    };
    input.oninput = () => {
      if (query && !input.value) navigate(path, "", true);
    };

    function row(entry: Entry | SearchResult) {
      const folder = "type" in entry && entry.type === "dir";
      const file = "path" in entry ? entry.path : path ? `${path}/${entry.name}` : entry.name;
      const name = el("span", "name");
      name.append(el("bdi", "", display(file.split("/").at(-1)!)));
      if (query && file.includes("/")) name.append(el("small", "", display(file.slice(0, file.lastIndexOf("/")))));
      const item = el("li");
      const select = button("", () => folder ? navigate(file) : preview(file), "row");
      select.append(icon(folder ? "folder" : "file"), name,
        el("span", "modified", modified.format(new Date(entry.modifiedAt))),
        el("span", "size", folder ? "Folder" : size(entry.size)), icon("next"));
      item.append(select);
      return item;
    }

    async function load(cursor?: string) {
      const id = ++request;
      if (!cursor) {
        rows.replaceChildren();
        notice.replaceChildren();
        results.scrollTop = 0;
      }
      footer.replaceChildren(query ? "Searching…" : "Loading files…");
      try {
        const page = query ? await api.search(active.rootId, query, cursor)
          : await api.list(active.rootId, path, cursor);
        if (request !== id || !workspace.isConnected) return;
        const batch = ("entries" in page ? page.entries : page.results).map(row);
        rows.append(...batch);
        const count = rows.childElementCount;
        footer.replaceChildren(count ? `${count.toLocaleString()} ${count === 1 ? "item" : "items"} shown`
          : query ? "No matching files found." : "This folder is empty.");
        if ("partial" in page && page.partial) {
          footer.append(el("span", "", `Partial results · ${page.visited.toLocaleString()} items checked. Try a more specific name.`));
        }
        const next = page.nextCursor;
        if (next) footer.append(button("Load more", () => load(next), "outlined"));
        if (cursor) batch[0]?.querySelector("button")?.focus({ preventScroll: true });
      } catch (reason) {
        if (request !== id || !workspace.isConnected || expired(reason)) return;
        footer.replaceChildren(el("p", "error", message(reason, "Couldn’t load files. Check your connection.")),
          button("Retry", () => load(cursor), "outlined", "refresh"));
      }
    }

    async function roots() {
      sidebar.hidden = tools.hidden = columns.hidden = true;
      footer.textContent = "Loading shared folders…";
      try {
        const { roots } = await api.roots();
        if (!workspace.isConnected) return;
        if (!roots.length) {
          footer.replaceChildren("No folders shared. Check access on your PC.", button("Refresh", () => void rootsReload(), "outlined", "refresh"));
          return;
        }
        sidebar.hidden = tools.hidden = columns.hidden = false;
        function choose(index: number) {
          active = roots[index]!;
          picker.selectedIndex = index;
          Array.from(rootsNav.children).forEach((node, i) => node.setAttribute("aria-current", String(i === index)));
          input.placeholder = `Search in ${display(active.label)}`;
          navigate("");
        }
        picker.onchange = () => choose(picker.selectedIndex);
        roots.forEach((root, index) => {
          const label = display(root.label);
          picker.add(new Option(label, root.rootId));
          rootsNav.append(button(label, () => choose(index), "", "drive"));
        });
        choose(0);
      } catch (reason) {
        if (!workspace.isConnected || expired(reason)) return;
        footer.replaceChildren(el("p", "error", message(reason, "Couldn’t load shared folders.")),
          button("Retry", roots, "outlined", "refresh"));
      }
    }
    const rootsReload = roots;
    void roots();
  }

  async function restore() {
    try {
      if (await session.resume()) explore();
      else connect();
    } catch (reason) {
      const panel = access("Couldn’t resume this session", message(reason, "Check your connection to the PC and try again."));
      panel.append(button("Retry", () => { panel.replaceChildren("Checking session…"); void restore(); }, "primary", "refresh"),
        button("Disconnect", () => { session.disconnect(); connect(); }, "outlined", "disconnect"));
    }
  }
  await restore();
}
