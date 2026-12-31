import { icon } from "./icons.ts";

export function el<K extends keyof HTMLElementTagNameMap>(tag: K, classes = "", text = "") {
  const node = document.createElement(tag);
  node.className = classes;
  node.textContent = text;
  return node;
}

export function button(label: string, action: () => void, classes = "", glyph?: Parameters<typeof icon>[0]) {
  const node = el("button", classes, label);
  node.type = "button";
  node.onclick = action;
  if (glyph) node.prepend(icon(glyph));
  if (node.classList.contains("compact")) {
    node.title = label;
    node.setAttribute("aria-label", label);
    node.lastChild?.remove();
  }
  return node;
}

export function size(bytes: number) {
  if (bytes < 1024) return `${bytes} B`;
  const unit = Math.min(4, Math.floor(Math.log(bytes) / Math.log(1024)));
  return `${(bytes / 1024 ** unit).toFixed(1)} ${["B", "KiB", "MiB", "GiB", "TiB"][unit]}`;
}
