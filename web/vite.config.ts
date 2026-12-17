import { defineConfig } from "vite";

export default defineConfig({
  server: {
    host: "127.0.0.1",
    // Keep the browser's Host so the server's same-origin check passes.
    proxy: { "/api": { target: "http://127.0.0.1:8700", changeOrigin: false } },
  },
});
