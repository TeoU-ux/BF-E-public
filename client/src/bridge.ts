import { createClient, PROTOCOL_VERSION } from "./api/generated/index.ts";
import { getToken, resume } from "./session.ts";

type FileRef = { rootId: string; path: string };
type BridgeOptions = {
  getOpenFile: () => (FileRef & { hash: string }) | null;
  onChange: (rootId: string, path: string) => void;
  onStatus: (status: "connecting" | "online" | "offline" | "revoked" | "incompatible") => void;
};

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function fileRef(value: unknown): value is FileRef {
  return record(value) && typeof value.rootId === "string" && typeof value.path === "string";
}

/** Browser sessions only. The APK's native plugin owns its socket and tickets. */
export function connectBridge({ getOpenFile, onChange, onStatus }: BridgeOptions): () => void {
  const api = createClient(getToken);
  let stopped = false;
  let initial = true;
  let delay = 500;
  let retry: ReturnType<typeof setTimeout> | undefined;
  let disconnect = () => {};

  function stop() {
    stopped = true;
    clearTimeout(retry);
    disconnect();
  }

  function failed(code?: number) {
    if (stopped) return;
    if (code === 4401 || code === 4426) {
      stop();
      onStatus(code === 4401 ? "revoked" : "incompatible");
      return;
    }
    disconnect();
    retry = setTimeout(connect, delay);
    delay = Math.min(delay * 2, 10_000);
    onStatus("offline");
  }

  async function connect() {
    if (stopped) return;
    onStatus("connecting");
    try {
      const url = new URL("/bridge", location.origin);
      if (url.protocol === "https:") url.protocol = "wss:";
      else if (url.protocol === "http:" && ["127.0.0.1", "localhost", "[::1]"].includes(url.hostname)) {
        url.protocol = "ws:";
      } else {
        stop();
        return onStatus("offline");
      }

      const reuseVerified = initial;
      initial = false;
      const verified = await resume({ reuseVerified });
      if (stopped) return;
      if (!getToken()) return failed(4401);
      if (!verified) return failed();
      const { ticket } = await api.ticket();
      if (stopped) return;
      url.searchParams.set("ticket", ticket);
      attach(new WebSocket(url.href));
    } catch (error) {
      if (record(error) && (error.status === 401 || error.code === "EPOCH_REVOKED" || error.code === "AUTH_REQUIRED")) {
        return failed(4401);
      }
      if (record(error) && (error.status === 426 || error.code === "VERSION_MISMATCH")) return failed(4426);
      failed();
    }
  }

  function attach(ws: WebSocket) {
    let bootId: string | undefined;
    let seq: number | undefined;
    let online = false;
    let syncing = false;
    let syncAgain = false;
    let ping: ReturnType<typeof setInterval> | undefined;
    let silence: ReturnType<typeof setTimeout> | undefined;
    let deadline = setTimeout(failed, 10_000);

    disconnect = () => {
      disconnect = () => {};
      clearInterval(ping);
      clearTimeout(silence);
      clearTimeout(deadline);
      document.removeEventListener("visibilitychange", foreground);
      ws.onopen = ws.onmessage = ws.onclose = null;
      ws.close();
    };

    function send(frame: object) {
      try {
        ws.send(JSON.stringify(frame));
      } catch {
        failed();
      }
    }

    function sync() {
      // Stale replies have no request ID. Serialize syncs and retain any newer gap.
      if (syncing) {
        syncAgain = true;
        return;
      }
      syncing = true;
      clearTimeout(deadline);
      deadline = setTimeout(failed, 10_000);
      const file = getOpenFile();
      const openFiles = file ? [{ rootId: file.rootId, path: file.path, hash: file.hash }] : [];
      send({ type: "sync", openFiles });
    }

    function foreground() {
      if (document.visibilityState === "visible") sync();
    }

    ws.onclose = event => failed(event.code);
    ws.onopen = () => send({ type: "hello", protocolVersion: PROTOCOL_VERSION, appVersion: "0.1.0" });
    ws.onmessage = ({ data }) => {
      if (typeof data !== "string" || new TextEncoder().encode(data).length > 65_536) return failed();
      let frame: unknown;
      try {
        frame = JSON.parse(data);
      } catch {
        return failed();
      }
      if (!record(frame)) return failed();
      if (frame.type === "error") {
        if (frame.code === "VERSION_MISMATCH") return failed(4426);
        if (frame.code === "AUTH_REQUIRED" || frame.code === "EPOCH_REVOKED") return failed(4401);
        return failed();
      }
      if (frame.type === "welcome") {
        const version = frame.protocolVersion;
        if (!record(version) || version.major !== PROTOCOL_VERSION.major ||
            typeof version.minor !== "number" || !Number.isSafeInteger(version.minor) ||
            version.minor < PROTOCOL_VERSION.minor) return failed(4426);
        if (bootId || typeof frame.bootId !== "string" || !frame.bootId) return failed();
        bootId = frame.bootId;
        document.addEventListener("visibilitychange", foreground);
        ping = setInterval(() => send({ type: "ping" }), 20_000);
        silence = setTimeout(failed, 90_000);
        return sync();
      }
      if (!bootId) return;
      if (frame.type === "pong") {
        clearTimeout(silence);
        silence = setTimeout(failed, 90_000);
      } else if (frame.type === "stale") {
        if (!syncing || !Array.isArray(frame.files) || !frame.files.every(fileRef)) return failed();
        clearTimeout(deadline);
        syncing = false;
        for (const { rootId, path } of frame.files) {
          onChange(rootId, path);
          if (stopped) return;
        }
        if (syncAgain) {
          syncAgain = false;
          return sync();
        }
        if (!online) {
          online = true;
          delay = 500;
          onStatus("online");
        }
      } else if (frame.type === "event") {
        if (typeof frame.bootId !== "string" || !frame.bootId ||
            typeof frame.seq !== "number" || !Number.isSafeInteger(frame.seq)) return failed();
        const gap = frame.bootId !== bootId || (seq !== undefined && frame.seq !== seq + 1);
        bootId = frame.bootId;
        seq = frame.seq;
        if (gap) sync();
        if (frame.event === "file.changed" && fileRef(frame)) onChange(frame.rootId, frame.path);
      }
    };
  }

  void connect();
  return stop;
}
