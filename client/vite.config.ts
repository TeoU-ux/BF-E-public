import { defineConfig } from "vite";

export default defineConfig({
  server: {
    // Dev only: proxy API calls to the loopback dev server (no prod CORS).
    proxy: {
      "/api": "http://127.0.0.1:4700",
    },
  },
});
