const paths = {
  folder: "M2 7V5a2 2 0 0 1 2-2h6l3 3h7a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V7Zm0 2h20",
  file: "M5 3a1 1 0 0 1 1-1h8l5 5v14a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1ZM14 2v6h5M9 13h6m-6 4h4",
  drive: "M2 14l3-9h14l3 9v5H2Zm0 0h20m-16 2.5h1m3 0h1",
  lock: "M5 10h14v11H5Zm3 0V7a4 4 0 1 1 8 0v3m-4 5v2",
  link: "M10 13a5 5 0 0 0 7 0l3-3a5 5 0 0 0-7-7l-2 2m3 6a5 5 0 0 0-7 0l-3 3a5 5 0 0 0 7 7l2-2",
  disconnect: "M10 4H4v16h6m-1-8h12m-5-5 5 5-5 5",
  search: "M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0Zm-2 5 6 6",
  next: "m9 6 6 6-6 6",
  close: "M6 6l12 12M18 6 6 18",
  refresh: "M21 4v6h-6M3 20v-6h6M4 9a8.5 8.5 0 0 1 14-3l3 4m-1 5a8.5 8.5 0 0 1-14 3l-3-4",
  add: "M12 5v14M5 12h14",
  back: "M20 12H4m7-7-7 7 7 7",
  more: "M11 5a1 1 0 1 0 2 0 1 1 0 1 0-2 0m0 7a1 1 0 1 0 2 0 1 1 0 1 0-2 0m0 7a1 1 0 1 0 2 0 1 1 0 1 0-2 0",
  bin: "M3 6h18M9 6V3h6v3m-10 0 1 15h12l1-15M10 10v7m4-7v7",
  edit: "m15 6 3-3 3 3-3 3m-3-3L4 17l-1 4 4-1L18 9Zm0 0 3 3",
};

export function icon(name: keyof typeof paths) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("class", `icon ${name}`);
  const path = document.createElementNS(ns, "path");
  path.setAttribute("d", paths[name]);
  svg.append(path);
  return svg;
}
